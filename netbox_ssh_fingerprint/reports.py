"""
Report queries: hosts without keys, stale keys, mismatches, weak keys, duplicates and the algorithms
the hosts offer (post-quantum readiness).
"""
from collections import Counter
from datetime import timedelta

from django.db.models import Case, Count, Exists, OuterRef, Q, Value, When
from django.utils import timezone

from dcim.models import Device
from netbox.plugins import get_plugin_config
from virtualization.models import VirtualMachine

from .choices import HostKeyEndpointChoices, HostKeyStatusChoices
from .models import EndpointScan, HostKey
from .scope import keys_in_scope, scope_filter

LIMIT = 10


HOST_KINDS = {
    'without-key': 'without approved SSH host key',
    'no-pq': 'without post-quantum key exchange',
    'weak-algorithms': 'offering weak algorithms',
    'unreachable': 'not reachable by SSH',
    'unreachable-known': 'not reachable by SSH, with host keys (SSH ran there: down, firewall, wrong IP?)',
    'unreachable-never': 'never reached by SSH, no host keys (no SSH, or filtered?)',
    'kex': 'by best key exchange offered',
    'software': 'by SSH software',
    'run': 'from a scan run',
}

# Why a host in scope has no active host key, in this order (the first that applies)
WITHOUT_KEY_REASONS = {
    'pending': ('waiting for approval', 'yellow'),
    'unreachable': ('not reachable', 'red'),
    'not-scanned': ('not scanned yet', 'secondary'),
    'other': ('reachable, no key accepted', 'orange'),  # e.g. only revoked keys presented
}

# Problem categories a scan run records hosts for (job.data['problem_hosts'])
RUN_CATEGORIES = {
    'unreachable': 'not reachable', 'new_active': 'with new keys (accepted)',
    'new_pending': 'with new keys (pending)', 'mismatched': 'with a mismatch',
    'signature_invalid': 'with an invalid signature', 'revoked_seen': 'presenting a revoked key',
    'failed': 'that failed',
}


def run_title(job_id, category):
    """
    "with a mismatch in Rescan SSH host keys, 2026-12-12 09:00" for a run's host list.
    """
    from core.models import Job

    job = Job.objects.filter(pk=job_id).only('name', 'created').first() if str(job_id).isdigit() else None
    what = RUN_CATEGORIES.get(category, category or '')
    if job is None:
        return f'{what} in a scan run'
    return f'{what} in {job.name}, {timezone.localtime(job.created):%Y-%m-%d %H:%M}'


def _run_data(job_id):
    from core.models import Job

    job = Job.objects.filter(pk=job_id).only('data').first() if str(job_id).isdigit() else None
    return job.data if job and isinstance(job.data, dict) else {}


def run_hosts(model, job_id, category):
    """
    IDs of the hosts a scan run recorded for a problem category.
    """
    field = 'device' if model is Device else 'virtual_machine'
    return _run_data(job_id).get('problem_hosts', {}).get(category, {}).get(field, [])


def run_keys(job_id, category):
    """
    IDs of the keys a scan run recorded for a key category (new, mismatched, revoked).
    """
    return _run_data(job_id).get('problem_keys', {}).get(category, [])


# For the open metrics endpoint: every object, no user to restrict to
EVERYTHING = object()


def visible(queryset, user):
    """
    The objects the user may view; all of them for EVERYTHING.
    """
    return queryset.all() if user is EVERYTHING else queryset.restrict(user, 'view')


def host_list_config(name):
    """
    NetBox's own filterset, filter form and table for the host lists of the report.
    """
    from dcim import filtersets as dcim_filtersets, forms as dcim_forms, tables as dcim_tables
    from virtualization import filtersets as vm_filtersets, forms as vm_forms, tables as vm_tables

    return {
        'devices': {'model': Device, 'label': 'Devices', 'filterset': dcim_filtersets.DeviceFilterSet,
                    'filterset_form': dcim_forms.DeviceFilterForm, 'table': dcim_tables.DeviceTable},
        'virtual-machines': {'model': VirtualMachine, 'label': 'Virtual machines',
                             'filterset': vm_filtersets.VirtualMachineFilterSet,
                             'filterset_form': vm_forms.VirtualMachineFilterForm,
                             'table': vm_tables.VirtualMachineTable},
    }.get(name)


def host_kind_queryset(model, kind, algorithm=None, params=None):
    """
    Hosts of one report section, as a queryset of the model so NetBox's own list view can show it.
    params: the query string, for the run kind (run=<job id>, category=...).
    """
    field = 'device' if model is Device else 'virtual_machine'
    if kind == 'run':  # as recorded by the run, scope rules of today left aside
        params = params or {}
        return model.objects.filter(pk__in=run_hosts(model, params.get('run'), params.get('category')))
    qs = model.objects.filter(scope_filter(model))  # role and platform rules, for every section
    if kind == 'without-key':
        qs = without_key(qs, model)
        reason = (params or {}).get('reason')
        return qs.filter(ssh_reason=reason) if reason in WITHOUT_KEY_REASONS else qs
    scans = EndpointScan.objects.filter(**{field: OuterRef('pk')})
    if kind == 'no-pq':
        scans = scans.filter(reachable=True, pq_ready=False)
    elif kind.startswith('unreachable'):
        scans = scans.filter(reachable=False)
        if kind != 'unreachable':
            # Any recorded key, revoked ones included, shows SSH ran on the host at some point
            keys = Exists(HostKey.objects.filter(**{field: OuterRef('pk')}))
            qs = qs.filter(keys) if kind == 'unreachable-known' else qs.exclude(keys)
    elif kind == 'weak-algorithms':
        scans = scans.filter(reachable=True).exclude(weak_algorithms=[])
        if algorithm:
            scans = scans.filter(weak_algorithms__contains=[algorithm])
    elif kind == 'kex':
        scans = scans.filter(pk__in=[pk for pk, offered in EndpointScan.objects.filter(reachable=True).values_list(
            'pk', 'kex') if kex_class(offered) == algorithm])
    elif kind == 'software':
        reachable = EndpointScan.objects.filter(reachable=True)
        top = {label for label, _ in Counter(map(_software, reachable.values_list('banner', flat=True)))
               .most_common(SOFTWARE_TOP)}
        scans = scans.filter(pk__in=[pk for pk, banner in reachable.values_list('pk', 'banner') if (
            _software(banner) not in top if algorithm == OTHER else _software(banner) == algorithm)])
    return qs.filter(Exists(scans))


def without_key(qs, model):
    """
    The hosts of qs with a primary IP but no active host key, annotated with ssh_reason (WITHOUT_KEY_REASONS).
    """
    field = 'device' if model is Device else 'virtual_machine'
    host = {field: OuterRef('pk'), 'endpoint': HostKeyEndpointChoices.HOST}
    keys = HostKey.objects.filter(**host)
    scans = EndpointScan.objects.filter(**host)
    qs = qs.filter(Q(primary_ip4__isnull=False) | Q(primary_ip6__isnull=False)).exclude(
        Exists(keys.filter(status=HostKeyStatusChoices.ACTIVE)))
    if model is Device:  # stack members are covered by the master's keys
        qs = qs.filter(Q(virtual_chassis__isnull=True) | Q(vc_master_for__isnull=False))
    return qs.annotate(ssh_reason=Case(
        When(Exists(keys.filter(status=HostKeyStatusChoices.PENDING)), then=Value('pending')),
        When(~Exists(scans), then=Value('not-scanned')),
        When(~Exists(scans.filter(reachable=True)), then=Value('unreachable')),
        default=Value('other'),
    ))


def hosts_without_key(user):
    """
    Devices and VMs in scope (role and platform rules) with a primary IP but no active host key:
    (label, count, first hosts, [(reason, label, color, count)]).
    """
    out = []
    for model in (Device, VirtualMachine):
        qs = without_key(visible(model.objects, user).filter(scope_filter(model)), model).order_by('name')
        counts = dict(qs.order_by().values_list('ssh_reason').annotate(n=Count('pk')))
        reasons = [(reason, label, color, counts[reason])
                   for reason, (label, color) in WITHOUT_KEY_REASONS.items() if counts.get(reason)]
        hosts = list(qs[:LIMIT])
        for host in hosts:
            host.ssh_reason_label, host.ssh_reason_color = WITHOUT_KEY_REASONS[host.ssh_reason]
        out.append((model._meta.verbose_name_plural, sum(counts.values()), hosts, reasons))
    return out


def stale_keys(user):
    days = get_plugin_config('netbox_ssh_fingerprint', 'stale_days')
    cutoff = timezone.now() - timedelta(days=days)
    qs = HostKey.objects.restrict(user, 'view').filter(keys_in_scope(), status=HostKeyStatusChoices.ACTIVE)
    never = qs.filter(last_seen__isnull=True)
    old = qs.filter(last_seen__lt=cutoff).order_by('last_seen')
    return days, never.count(), old.count(), list(old[:LIMIT])


def mismatches(user):
    """
    Pending keys of a type for which the host already has an active key: the host presented a different
    key than the one on record.
    """
    active = HostKey.objects.filter(
        Q(device=OuterRef('device'), device__isnull=False)
        | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False),
        endpoint=OuterRef('endpoint'), key_type=OuterRef('key_type'), status=HostKeyStatusChoices.ACTIVE,
    )
    qs = HostKey.objects.restrict(user, 'view').filter(keys_in_scope(), status=HostKeyStatusChoices.PENDING).filter(
        Exists(active)).order_by('-last_seen')
    return qs.count(), list(qs[:LIMIT])


def weak_keys(user):
    qs = HostKey.objects.restrict(user, 'view').filter(keys_in_scope()).filter(
        Q(key_type='ssh-dss') | Q(key_type='ssh-rsa', bits__lt=2048),
    ).exclude(status=HostKeyStatusChoices.REVOKED)
    by_type = Counter(f'{k} {b}' for k, b in qs.values_list('key_type', 'bits'))
    return qs.count(), sorted(by_type.items(), key=lambda x: -x[1]), list(qs[:LIMIT])


def _duplicate_keys(user):
    return HostKey.objects.restrict(user, 'view').filter(keys_in_scope()).exclude(status=HostKeyStatusChoices.REVOKED)


def _duplicate_group_qs(keys):
    return (
        keys.values('fingerprint_sha256', 'key_type')
        .annotate(hosts=Count('device', distinct=True) + Count('virtual_machine', distinct=True),
                  unshared=Count('pk', filter=Q(shared=False)),
                  pending=Count('pk', filter=Q(status=HostKeyStatusChoices.PENDING)))
        .filter(hosts__gt=1)
        .order_by('-hosts', 'fingerprint_sha256')
    )


def duplicate_groups(user, open_only=False, limit=None):
    """
    The same key on more than one host, one entry per fingerprint, largest groups first.
    Shared keys (HA pairs, VIPs) are included but marked as intended unless open_only.
    """
    qs = _duplicate_keys(user)
    groups = _duplicate_group_qs(qs)
    if open_only:
        groups = groups.filter(unshared__gt=0)
    groups = list(groups[:limit] if limit else groups)
    keys = {}
    for key in qs.filter(fingerprint_sha256__in=[g['fingerprint_sha256'] for g in groups]).select_related(
            'device', 'virtual_machine').order_by('device__name', 'virtual_machine__name', 'endpoint'):
        keys.setdefault(key.fingerprint_sha256, []).append(key)
    return [{**g, 'intended': g['unshared'] == 0, 'keys': keys.get(g['fingerprint_sha256'], [])} for g in groups]


def duplicates(user):
    """
    Count of unintended duplicate groups, and the largest of them for the report card.
    """
    count = _duplicate_group_qs(_duplicate_keys(user)).filter(unshared__gt=0).count()
    return count, duplicate_groups(user, open_only=True, limit=LIMIT)


def _host_counts(user, kind, algorithm=None):
    """
    (devices, VMs) in a host report section, for the links to the lists.
    """
    return tuple(
        host_kind_queryset(model, kind, algorithm).restrict(user, 'view').count()
        for model in (Device, VirtualMachine)
    )


def algorithms(user):
    """
    What the scanned endpoints offer: post-quantum key exchange and weak algorithms.
    """
    scans = scans_in_scope(user).select_related('device', 'virtual_machine')
    reachable = scans.filter(reachable=True)
    weak_counter = Counter()
    for algs in reachable.values_list('weak_algorithms', flat=True):
        weak_counter.update(algs)
    software = Counter(reachable.values_list('banner', flat=True))
    return {
        'not_pq_hosts': _host_counts(user, 'no-pq'),
        'unreachable_hosts': _host_counts(user, 'unreachable'),
        'unreachable_known': _host_counts(user, 'unreachable-known'),
        'unreachable_never': _host_counts(user, 'unreachable-never'),
        'weak_hosts': _host_counts(user, 'weak-algorithms'),
        'scanned': scans.count(),
        'reachable': reachable.count(),
        'unreachable': list(scans.filter(reachable=False).annotate(had_keys=Exists(HostKey.objects.filter(
            Q(device=OuterRef('device'), device__isnull=False)
            | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False))))
            .order_by('-had_keys', '-scanned_at')[:LIMIT]),
        'pq_ready': reachable.filter(pq_ready=True).count(),
        'not_pq': list(reachable.filter(pq_ready=False).order_by('device__name', 'virtual_machine__name')[:LIMIT]),
        'not_pq_count': reachable.filter(pq_ready=False).count(),
        'with_weak': reachable.exclude(weak_algorithms=[]).count(),
        'weak_algorithms': weak_counter.most_common(),
        'software': software.most_common(15),
    }


SOFTWARE_TOP = 5
OTHER = 'other'
KEX_PQ, KEX_CLASSIC, KEX_WEAK = 'post-quantum', 'classic', 'weak only (SHA-1, 1024 bit)'


def kex_class(offered):
    """
    The best key exchange an endpoint offers: post-quantum, classic or weak only.
    """
    from .policy import PQ_KEX, weak_reason

    offered = [k for k in offered if not k.startswith(('ext-info-', 'kex-strict-'))]
    if any(k in PQ_KEX for k in offered):
        return KEX_PQ
    if any(not weak_reason('kex', k) for k in offered):
        return KEX_CLASSIC
    return KEX_WEAK


def _software(banner):
    """
    "SSH-2.0-OpenSSH_10.0p2 Debian-7" -> "OpenSSH 10.0"; "SSH-2.0-Cisco-1.25" -> "Cisco-1.25".
    """
    soft = banner.split('-', 2)[-1].split(' ')[0] if banner.startswith('SSH-') else banner
    if soft.startswith('OpenSSH_'):
        version = soft[len('OpenSSH_'):].split('p')[0]
        return f'OpenSSH {version}'
    return soft.replace('_', ' ')


TYPE_LABELS = {'ssh-mldsa44-ed25519': 'ML-DSA-44 + Ed25519 (post-quantum)', 'ssh-ed25519': 'Ed25519',
               'ssh-ed448': 'Ed448', 'ssh-rsa': 'RSA'}


def scans_in_scope(user):
    """
    Scan results of the hosts the user may view and the role and platform rules cover.
    """
    device_ids = visible(Device.objects, user).filter(scope_filter(Device)).values('pk')
    vm_ids = visible(VirtualMachine.objects, user).filter(scope_filter(VirtualMachine)).values('pk')
    return EndpointScan.objects.filter(Q(device__in=device_ids) | Q(virtual_machine__in=vm_ids))


def charts(user):
    """
    Data for the donut charts: active key types, best key exchange offered, SSH software.
    """
    from django.urls import reverse
    from django.utils.http import urlencode

    from .charts import donut, top_n

    keys_url = reverse('plugins:netbox_ssh_fingerprint:hostkey_list')

    def key_link(**params):
        return [('', f'{keys_url}?{urlencode({"status": "active", "in_scope": "true", **params}, doseq=True)}')]

    def host_links(kind, value):
        """
        Legend link to the host list of a report section (devices, or VMs when there are no devices).
        """
        query = urlencode({'algorithm': value})
        return [('', reverse('plugins:netbox_ssh_fingerprint:report_hosts', args=['hosts', kind]) + f'?{query}')]

    keys = HostKey.objects.restrict(user, 'view').filter(keys_in_scope(), status=HostKeyStatusChoices.ACTIVE)
    types = Counter()
    for key_type, bits in keys.values_list('key_type', 'bits'):
        if key_type == 'ssh-dss' or (key_type == 'ssh-rsa' and bits < 2048):
            types['weak (DSA, RSA < 2048)'] += 1
        elif key_type.startswith('ecdsa-'):
            types['ECDSA'] += 1
        else:
            types[TYPE_LABELS.get(key_type, key_type)] += 1
    ecdsa = ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521']
    type_slices = [
        ('ML-DSA-44 + Ed25519 (post-quantum)', 'teal', key_link(key_type='ssh-mldsa44-ed25519')),
        ('Ed25519', 'green', key_link(key_type='ssh-ed25519')),
        ('Ed448', 'cyan', key_link(key_type='ssh-ed448')),
        ('ECDSA', 'blue', key_link(key_type=ecdsa)),
        ('RSA', 'purple', key_link(key_type='ssh-rsa', weak='false')),
        ('weak (DSA, RSA < 2048)', 'red', key_link(weak='true')),
    ]

    scans = scans_in_scope(user).filter(reachable=True)
    kex = Counter()
    software = Counter()
    for offered, banner in scans.values_list('kex', 'banner'):
        kex[kex_class(offered)] += 1
        software[_software(banner)] += 1

    # Endpoints with an active key but no scan result (imported or added by hand, never fetched, or
    # unreachable): shown so the charts do not look like the whole fleet was assessed
    unknown = ('no scan result', _endpoints_without_scan(keys), 'lightgray')
    software_slices = [(label, value, color, host_links('software', label))
                       for label, value, color in top_n(software, SOFTWARE_TOP, other=OTHER)]
    return [
        ('Active host keys', donut([(label, types[label], color, links) for label, color, links in type_slices])),
        ('Best key exchange offered', donut([
            (KEX_PQ, kex[KEX_PQ], 'green', host_links('kex', KEX_PQ)),
            (KEX_CLASSIC, kex[KEX_CLASSIC], 'orange', host_links('kex', KEX_CLASSIC)),
            (KEX_WEAK, kex[KEX_WEAK], 'red', host_links('kex', KEX_WEAK)),
            unknown,
        ])),
        ('SSH software', donut(software_slices + [unknown])),
    ]


def _endpoints_without_scan(active_keys):
    scanned = EndpointScan.objects.filter(
        Q(device=OuterRef('device'), device__isnull=False)
        | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False),
        endpoint=OuterRef('endpoint'), reachable=True,
    )
    return (active_keys.exclude(Exists(scanned)).order_by()
            .values_list('device', 'virtual_machine', 'endpoint').distinct().count())
