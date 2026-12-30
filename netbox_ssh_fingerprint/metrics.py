"""
Prometheus metrics of the host keys and scans, computed at scrape time from the database, so every pod
and process gives the same numbers. Not in NetBox's /metrics, which in multi-process mode ignores custom
collectors. Two endpoints:

- /plugins/ssh-fingerprint/metrics/: all hosts, for scraping the pod directly. Open unless metrics_token
  is set (then "Authorization: Bearer <token>"); counts only, no host names unless metrics_host_problems
  is set. Cached metrics_cache_seconds.
- /api/plugins/ssh-fingerprint/metrics/: limited to what the API token's user may view.
"""
import time

from datetime import timedelta

from collections import Counter

from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone

from netbox.plugins import get_plugin_config

from .choices import HostKeyStatusChoices
from .filtersets import HostKeyFilterSet
from .models import WEAK_Q, EndpointScan, HostKey
from .probe import SIGNATURE_INVALID
from .scope import keys_in_scope
from .reports import EVERYTHING, hosts_without_key, scans_in_scope, visible

PREFIX = 'netbox_ssh'
# Problems metrics_host_problems can list: one series per host (and endpoint) that has the problem
HOST_PROBLEMS = {
    'mismatch': 'a pending key differs from the active key of its type',
    'signature_invalid': 'the host key signature was invalid at the last scan',
    'revoked_seen': 'presented a revoked key at the last scan',
    'unreachable': 'not reachable at the last scan, with host keys recorded (SSH ran there)',
    'pending': 'a new key waits for approval (mismatches not included)',
    'weak_key': 'an active DSA key or RSA key below 2048 bit',
    'duplicate': 'a key also on other hosts, not marked as shared',
    'stale': 'an active key not seen by a scan for stale_days',
}
RESCAN_JOB = 'Rescan SSH host keys'


def collect(user):
    from prometheus_client.core import GaugeMetricFamily

    metrics = []

    def gauge(name, doc, labels=(), samples=()):
        family = GaugeMetricFamily(f'{PREFIX}_{name}', doc, labels=list(labels))
        for label_values, value in samples:
            family.add_metric(list(label_values), value)
        metrics.append(family)

    all_keys = visible(HostKey.objects, user)
    rows = all_keys.order_by().values_list('status', 'key_type', 'endpoint').annotate(n=Count('pk'))
    gauge('host_keys', 'Host keys by status, key type and endpoint', ('status', 'key_type', 'endpoint'),
          [((s, t, e), n) for s, t, e, n in rows])
    # Everything else: keys of hosts in scope only (hosts taken out keep their keys)
    keys = all_keys.filter(keys_in_scope())
    active = keys.filter(status=HostKeyStatusChoices.ACTIVE)
    gauge('host_keys_weak', 'Active weak keys (DSA, RSA below 2048 bit)', samples=[((), active.filter(WEAK_Q).count())])
    mismatched = HostKeyFilterSet({'mismatch': 'true'}, keys).qs.count()
    gauge('host_keys_mismatched', 'Pending keys that differ from the active key of their type',
          samples=[((), mismatched)])
    cutoff = timezone.now() - timedelta(days=get_plugin_config('netbox_ssh_fingerprint', 'stale_days'))
    gauge('host_keys_stale', 'Active keys a scan has not seen for stale_days',
          samples=[((), active.filter(last_seen__lt=cutoff).count())])
    gauge('host_keys_never_seen', 'Active keys no scan has seen', samples=[((), active.filter(last_seen__isnull=True).count())])
    duplicates = (keys.exclude(status=HostKeyStatusChoices.REVOKED).order_by().values('fingerprint_sha256')
                  .annotate(hosts=Count('device', distinct=True) + Count('virtual_machine', distinct=True),
                            unshared=Count('pk', filter=Q(shared=False)))
                  .filter(hosts__gt=1, unshared__gt=0).count())
    gauge('duplicate_keys', 'Keys on several hosts not all marked as shared', samples=[((), duplicates)])
    gauge('hosts_without_key', 'Hosts in scope with an address but no active (approved) host key', ('model',),
          [((str(name),), count) for name, count, _, _ in hosts_without_key(user)])

    scans = scans_in_scope(user)
    reachable = scans.filter(reachable=True)
    gauge('endpoints', 'Scanned SSH endpoints by reachability', ('reachable',),
          [(('true',), reachable.count()), (('false',), scans.filter(reachable=False).count())])
    gauge('endpoints_pq_ready', 'Reachable endpoints offering a post-quantum key exchange',
          samples=[((), reachable.filter(pq_ready=True).count())])
    gauge('endpoints_weak_algorithms', 'Reachable endpoints offering weak algorithms',
          samples=[((), reachable.exclude(weak_algorithms=[]).count())])
    gauge('endpoints_signature_invalid', 'Endpoints whose host key signature was invalid at the last scan',
          samples=[((), scans.filter(error__contains=SIGNATURE_INVALID).count())])
    scanned = EndpointScan.objects.filter(
        Q(device=OuterRef('device'), device__isnull=False)
        | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False),
        endpoint=OuterRef('endpoint'), reachable=True,
    )
    without_scan = (active.exclude(Exists(scanned)).order_by()
                    .values_list('device', 'virtual_machine', 'endpoint').distinct().count())
    gauge('endpoints_without_scan', 'Endpoints with an active key but no successful scan',
          samples=[((), without_scan)])

    problems = [p for p in get_plugin_config('netbox_ssh_fingerprint', 'metrics_host_problems') or []
                if p in HOST_PROBLEMS]
    if problems:
        gauge('host_problem', 'Hosts with a problem (one series per problem, host and endpoint; value: how many keys)',
              ('problem', 'device', 'host_id', 'model', 'site', 'endpoint'), _host_problems(keys, scans, problems, cutoff))

    _rescan(gauge)
    return metrics


HOST_VALUES = ('device_id', 'device__name', 'device__site__slug',
               'virtual_machine_id', 'virtual_machine__name', 'virtual_machine__site__slug', 'endpoint')


def _host_problems(keys, scans, problems, cutoff):
    """
    Samples of netbox_ssh_host_problem: ((problem, device, host_id, model, site, endpoint), count); device is the device or VM name.
    """
    counts = Counter()

    def add(problem, rows):
        for dev_id, dev_name, dev_site, vm_id, vm_name, vm_site, endpoint in rows:
            if dev_id:
                labels = (dev_name or f'device {dev_id}', str(dev_id), 'device', dev_site or '')
            else:
                labels = (vm_name or f'vm {vm_id}', str(vm_id), 'virtual_machine', vm_site or '')
            counts[(problem, *labels, endpoint)] += 1

    active = keys.filter(status=HostKeyStatusChoices.ACTIVE)
    mismatched = HostKeyFilterSet({'mismatch': 'true'}, keys).qs
    same_scan = EndpointScan.objects.filter(
        Q(device=OuterRef('device'), device__isnull=False)
        | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False),
        endpoint=OuterRef('endpoint'),
    )
    key_problems = {
        'mismatch': lambda: mismatched,
        'pending': lambda: keys.filter(status=HostKeyStatusChoices.PENDING).exclude(pk__in=mismatched.values('pk')),
        'weak_key': lambda: active.filter(WEAK_Q),
        'duplicate': lambda: HostKeyFilterSet({'duplicate': 'true'}, keys).qs.filter(shared=False),
        'stale': lambda: active.filter(last_seen__lt=cutoff),
        # last_seen is set to the scan time when a scan sees the key
        'revoked_seen': lambda: keys.filter(status=HostKeyStatusChoices.REVOKED).filter(
            Exists(same_scan.filter(scanned_at__lte=OuterRef('last_seen')))),
    }
    for problem in problems:
        if problem in key_problems:
            add(problem, key_problems[problem]().order_by().values_list(*HOST_VALUES))
    if 'signature_invalid' in problems:
        add('signature_invalid', scans.filter(error__contains=SIGNATURE_INVALID).order_by().values_list(*HOST_VALUES))
    if 'unreachable' in problems:
        known = HostKey.objects.filter(
            Q(device=OuterRef('device'), device__isnull=False)
            | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False))
        add('unreachable', scans.filter(reachable=False).filter(Exists(known)).order_by().values_list(*HOST_VALUES))
    return sorted(counts.items())


def _rescan(gauge):
    """
    The schedule (interval, next run) and the last finished scheduled rescan: when, how long, and its totals.
    """
    from core.choices import JobStatusChoices
    from core.models import Job
    from .jobs import repair_rescan, rescan_interval

    interval = rescan_interval()
    if interval:
        repair_rescan(every=300)
        gauge('rescan_interval_seconds', 'rescan_interval_hours in seconds (only while rescans are on)',
              samples=[((), interval * 60)])
        waiting = (Job.objects.filter(name=RESCAN_JOB, status__in=JobStatusChoices.ENQUEUED_STATE_CHOICES,
                                      scheduled__isnull=False).order_by('scheduled').first())
        if waiting is not None:
            gauge('rescan_next_run_timestamp_seconds', 'When the waiting rescan is scheduled to run',
                  samples=[((), waiting.scheduled.timestamp())])
    # started: not a run lost in Redis, which never ran
    job = (Job.objects.filter(name=RESCAN_JOB, status__in=JobStatusChoices.TERMINAL_STATE_CHOICES,
                              completed__isnull=False, started__isnull=False).order_by('-completed').first())
    if job is None:
        return
    gauge('rescan_last_completed_timestamp_seconds', 'When the last rescan finished',
          samples=[((), job.completed.timestamp())])
    if job.started:
        gauge('rescan_last_duration_seconds', 'How long the last rescan took',
              samples=[((), (job.completed - job.started).total_seconds())])
    gauge('rescan_last_success', '1 if the last rescan completed, 0 if it failed',
          samples=[((), 1 if job.status == JobStatusChoices.STATUS_COMPLETED else 0)])
    totals = job.data if isinstance(job.data, dict) else {}
    gauge('rescan_last_total', 'Totals of the last rescan (hosts, endpoints, unreachable, mismatched, ...)',
          ('kind',), [((k,), v) for k, v in sorted(totals.items()) if isinstance(v, (int, float))])


def render(user):
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
    from prometheus_client.registry import CollectorRegistry

    class _Collector:
        def collect(self):
            return collect(user)

    registry = CollectorRegistry(auto_describe=False)
    registry.register(_Collector())
    return generate_latest(registry), CONTENT_TYPE_LATEST


_cache = {'until': 0.0, 'body': None}


def render_all():
    """
    The metrics of all hosts for the open endpoint, cached so frequent scrapes do not load the database.
    """
    seconds = get_plugin_config('netbox_ssh_fingerprint', 'metrics_cache_seconds') or 0
    now = time.monotonic()
    if _cache['body'] is None or now >= _cache['until']:
        _cache['body'] = render(EVERYTHING)
        _cache['until'] = now + seconds
    return _cache['body']
