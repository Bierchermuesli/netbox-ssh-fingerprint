"""
Approve, revoke and fetch: shared by the UI views and the REST API.
"""
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction

from .choices import HostKeyStatusChoices
from .jobs import BulkFetchJob, FetchHostKeysJob
from .models import APPROVE_PERMISSION, FETCH_PERMISSION, HostKey
from .scan import scan_host

CHANGE_PERMISSION = 'netbox_ssh_fingerprint.change_hostkey'


def require(user, perm, key, message):
    """
    The permission for this key: object permissions with constraints (site, tenant, ...) are evaluated
    against it, not only whether the user has the permission somewhere.
    """
    if not user.has_perm(perm, key):
        raise PermissionDenied(message)


def _save(key, status):
    key.snapshot()
    key.status = status
    key.full_clean()
    key.save()


@transaction.atomic
def approve(key, user):
    """
    Make the key the active one of its type. The previously active key of that type is revoked, so a
    host that presents it again is refused (re-install, RMA).
    """
    message = 'Approving host keys requires the approve permission.'
    require(user, APPROVE_PERMISSION, key, message)
    replaced = []
    for old in key.same_slot().filter(status=HostKeyStatusChoices.ACTIVE).select_for_update(of=('self',)):
        require(user, APPROVE_PERMISSION, old, message)
        _save(old, HostKeyStatusChoices.REVOKED)
        replaced.append(old)
    key = HostKey.objects.select_for_update(of=('self',)).get(pk=key.pk)
    _save(key, HostKeyStatusChoices.ACTIVE)
    return key, replaced


def same_key(key):
    """
    This key and the same key on other hosts (HA pairs, VIPs, clones), revoked ones left out.
    """
    return HostKey.objects.filter(fingerprint_sha256=key.fingerprint_sha256).exclude(
        status=HostKeyStatusChoices.REVOKED)


@transaction.atomic
def mark_shared(key, user):
    """
    Mark the key as shared on every host that has it: an intended duplicate (HA pair, VIP).
    Returns the number of keys changed.
    """
    group = list(same_key(key).select_for_update(of=('self',)))
    for other in group:
        require(user, CHANGE_PERMISSION, other, 'Marking keys as shared requires the change permission.')
    changed = 0
    for other in group:
        if not other.shared:
            # No full_clean here: each key alone fails the shared check until all are marked
            other.snapshot()
            other.shared = True
            other.save()
            changed += 1
    return changed


@transaction.atomic
def approve_shared(key, user):
    """
    Mark the key as shared on every host and approve it where it is pending: one step for an HA pair,
    also when one side is already active. Pending keys that would replace another active key of their
    host (mismatch) are left pending. Returns the approved keys.
    """
    mark_shared(key, user)
    pending = same_key(key).filter(status=HostKeyStatusChoices.PENDING)
    # A pending key that would replace an active key on its own host is a mismatch: decided separately
    return [approve(other, user)[0] for other in pending
            if not other.same_slot().filter(status=HostKeyStatusChoices.ACTIVE).exists()]


def classify_for_approval(keys):
    """
    Sort keys for a bulk approval: new (no active key of that type yet), mismatch (would replace an
    active key), conflict (several selected keys for the same host, endpoint and type) and not_pending.
    """
    groups = {'new': [], 'mismatch': [], 'conflict': [], 'not_pending': []}
    pending = [k for k in keys if k.status == HostKeyStatusChoices.PENDING]
    groups['not_pending'] = [k for k in keys if k.status != HostKeyStatusChoices.PENDING]
    slots = {}
    for key in pending:
        slots.setdefault((key.device_id, key.virtual_machine_id, key.endpoint, key.key_type), []).append(key)
    for selected in slots.values():
        if len(selected) > 1:
            groups['conflict'] += selected
        elif selected[0].same_slot().filter(status=HostKeyStatusChoices.ACTIVE).exists():
            groups['mismatch'].append(selected[0])
        else:
            groups['new'].append(selected[0])
    return groups


def bulk_approve(keys, user, include_mismatches=False):
    """
    Approve new keys; keys that replace an active one only with include_mismatches. Each key is
    approved on its own, so one failure (e.g. the same key active on another host) does not stop the rest.
    Returns (groups, approved, errors).
    """
    if not user.has_perm(APPROVE_PERMISSION):
        raise PermissionDenied('Approving host keys requires the approve permission.')
    groups = classify_for_approval(keys)
    approved, errors = [], []
    for key in groups['new'] + (groups['mismatch'] if include_mismatches else []):
        try:
            approved.append(approve(key, user)[0])
        except PermissionDenied as e:
            errors.append((key, str(e)))
        except ValidationError as e:
            errors.append((key, '; '.join(e.messages)))
    return groups, approved, errors


def host_pending(host, user):
    """
    The pending keys of a host the user may view, all endpoints.
    """
    field = 'device' if host._meta.model_name == 'device' else 'virtual_machine'
    return list(HostKey.objects.restrict(user, 'view').filter(
        **{field: host}, status=HostKeyStatusChoices.PENDING).select_related('device', 'virtual_machine'))


def approve_host(host, user):
    """
    Approve the new pending keys of a host in one step (typically all types after the first fetch).
    Mismatches and several pending keys for one slot are left for a separate decision.
    """
    return bulk_approve(host_pending(host, user), user)


@transaction.atomic
def revoke(key, user):
    require(user, CHANGE_PERMISSION, key, 'Revoking host keys requires the change permission.')
    _save(key, HostKeyStatusChoices.REVOKED)
    return key


@transaction.atomic
def replace_hardware(host, user):
    """
    RMA or re-install: revoke all active keys of the host. A following scan records the new keys as
    pending; they need approval unless the host is in a setup status (planned, staged).
    """
    if not user.has_perm(CHANGE_PERMISSION):
        raise PermissionDenied('Revoking host keys requires the change permission.')
    keys = list(host.ssh_host_keys.filter(status=HostKeyStatusChoices.ACTIVE))
    for key in keys:
        require(user, CHANGE_PERMISSION, key, f'Revoking the keys of {host} requires the change permission.')
        _save(key, HostKeyStatusChoices.REVOKED)
    return keys


def can_fetch(user):
    return user.has_perm(FETCH_PERMISSION)


def fetch_now(host, user):
    """
    Fetch and verify in the current request. A reachable host takes well under a second; an unreachable
    one up to fetch_timeout per address.
    """
    if not can_fetch(user):
        raise PermissionDenied('Fetching host keys requires the fetch permission.')
    return scan_host(host, user=user)


def enqueue_fetch(host, user):
    if not can_fetch(user):
        raise PermissionDenied('Fetching host keys requires the fetch permission.')
    return FetchHostKeysJob.enqueue_for(host, user)


def enqueue_bulk_fetch(hosts, user, label):
    if not can_fetch(user):
        raise PermissionDenied('Fetching host keys requires the fetch permission.')
    return BulkFetchJob.enqueue_for(hosts, user, label)
