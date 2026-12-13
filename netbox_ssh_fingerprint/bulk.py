"""
Scan many hosts in parallel: for the scheduled rescan and the "Fetch these hosts" button of the report.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext

from django.contrib.contenttypes.models import ContentType
from django.db import connections
from django.db.models import F, Max, Q

from dcim.models import Device
from netbox.plugins import get_plugin_config
from utilities.request import apply_request_processors
from virtualization.models import VirtualMachine

from .probe import SIGNATURE_INVALID
from .scan import scan_host
from .scope import scope_filter

PROGRESS_EVERY = 500


def _config(name):
    return get_plugin_config('netbox_ssh_fingerprint', name)


def rescan_hosts():
    """
    Hosts the scheduled rescan covers: in scope, with an address to connect to, stack members left out
    (the master answers for the stack). Those scanned longest ago (or never) first.
    """
    hosts = []
    for model in (Device, VirtualMachine):
        addresses = Q(primary_ip4__isnull=False) | Q(primary_ip6__isnull=False)
        if model is Device:
            addresses |= Q(oob_ip__isnull=False)
        qs = model.objects.filter(addresses, scope_filter(model))
        if model is Device:
            qs = qs.filter(Q(virtual_chassis__isnull=True) | Q(vc_master_for__isnull=False))
        qs = qs.annotate(last_scan=Max('ssh_endpoint_scans__scanned_at'))
        hosts += list(qs.order_by(F('last_scan').asc(nulls_first=True), 'pk'))
    hosts.sort(key=lambda h: (h.last_scan is not None, h.last_scan or 0))
    return hosts


def targets(hosts):
    """
    Hosts as JSON-safe job arguments.
    """
    return [[ContentType.objects.get_for_model(h).pk, h.pk] for h in hosts]


def resolve(target_list):
    by_type = {}
    for ct_id, pk in target_list:
        by_type.setdefault(ct_id, []).append(pk)
    hosts = []
    for ct_id, pks in by_type.items():
        model = ContentType.objects.get_for_id(ct_id).model_class()
        if model in (Device, VirtualMachine):
            hosts += list(model.objects.filter(pk__in=pks))
    return hosts


def _scan_one(host, user, request, thread=True):
    """
    One host, in a worker thread with its own database connection and request context.
    """
    try:
        with apply_request_processors(request()) if request else nullcontext():
            return host, scan_host(host, user=user), None
    except Exception as e:
        return host, None, e
    finally:
        if thread:
            connections.close_all()


def scan_many(hosts, logger, user=None, request=None):
    """
    Scan the hosts with scan_workers threads. Problems are logged per host (mismatch, revoked key,
    invalid signature, failure); unreachable hosts and new keys only as totals, the report lists them.
    user: check the keys against the user's fetch permission. request: a callable returning the request
    the changes are logged under. Returns the totals, plus under 'problem_hosts' the IDs of the hosts with a
    problem per category (unreachable, mismatched, ...) and under 'problem_keys' the IDs of the keys of the
    key categories (new, mismatched, revoked), for the lists on the scan runs page.
    """
    totals = Counter(hosts=len(hosts))
    problems = {}
    keys = {}

    def note(category, host):
        model = 'device' if isinstance(host, Device) else 'virtual_machine'
        problems.setdefault(category, {}).setdefault(model, set()).add(host.pk)

    workers = max(1, int(_config('scan_workers')))
    logger.info(f'Scanning {len(hosts)} host(s) with {workers} parallel connections')
    if workers == 1:  # in this thread, e.g. inside a transaction other connections cannot see
        outcomes = (_scan_one(host, user, request, thread=False) for host in hosts)
    else:
        pool = ThreadPoolExecutor(max_workers=workers)
        outcomes = (f.result() for f in as_completed([pool.submit(_scan_one, h, user, request) for h in hosts]))
    try:
        for done, (host, results, error) in enumerate(outcomes, 1):
            if error is not None:
                totals['failed'] += 1
                note('failed', host)
                logger.error(f'{host}: {error.__class__.__name__}: {error}')
            for out in results or []:
                for category in _count(totals, host, out, logger):
                    note(category, host)
                for category in KEY_CATEGORIES:
                    keys.setdefault(category, set()).update(k.pk for k in getattr(out, category))
            if done % PROGRESS_EVERY == 0:
                logger.info(f'{done} of {len(hosts)} hosts scanned')
    finally:
        if workers != 1:
            pool.shutdown(cancel_futures=True)
    logger.info('Done: ' + ', '.join(f'{k} {v}' for k, v in totals.items()))
    problem_hosts = {c: {m: sorted(ids) for m, ids in by_model.items()} for c, by_model in problems.items()}
    problem_keys = {c: sorted(ids) for c, ids in keys.items() if ids}
    return {**totals, 'problem_hosts': problem_hosts, 'problem_keys': problem_keys}


# Categories listed as keys on the scan runs page (attributes of the scan result)
KEY_CATEGORIES = ('new_active', 'new_pending', 'mismatched', 'revoked_seen')


def _count(totals, host, out, logger):
    """
    Add one endpoint result to the totals; returns the problem categories it falls in.
    """
    label = f'{host} ({out.endpoint}, {out.address})'
    totals['endpoints'] += 1
    if not out.reachable:
        totals['unreachable'] += 1
        return ['unreachable']
    categories = []
    totals['reachable'] += 1
    totals['matched'] += len(out.matched)
    totals['new_active'] += len(out.new_active)
    totals['new_pending'] += len(out.new_pending)
    if out.new_active:
        categories.append('new_active')
    if out.new_pending:
        categories.append('new_pending')
    if SIGNATURE_INVALID in out.error:
        totals['signature_invalid'] += 1
        categories.append('signature_invalid')
        logger.error(f'{label}: {out.error}')
    for key in out.mismatched:
        totals['mismatched'] += 1
        logger.error(f'{label}: {key.key_type} does NOT match the active key; the new key waits for approval')
    if out.mismatched:
        categories.append('mismatched')
    for key in out.revoked_seen:
        totals['revoked_seen'] += 1
        logger.error(f'{label}: presents the REVOKED {key.key_type} key {key.fingerprint_sha256}')
    if out.revoked_seen:
        categories.append('revoked_seen')
    return categories
