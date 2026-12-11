"""
Prometheus metrics of the host keys and scans, computed at scrape time from the database, so every pod
and process gives the same numbers. Not in NetBox's /metrics, which in multi-process mode ignores custom
collectors. Two endpoints:

- /plugins/ssh-fingerprint/metrics/: all hosts, for scraping the pod directly. Open unless metrics_token
  is set (then "Authorization: Bearer <token>"); counts only, no host names. Cached metrics_cache_seconds.
- /api/plugins/ssh-fingerprint/metrics/: limited to what the API token's user may view.
"""
import time

from datetime import timedelta

from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone

from netbox.plugins import get_plugin_config

from .choices import HostKeyStatusChoices
from .filtersets import HostKeyFilterSet
from .models import WEAK_Q, EndpointScan, HostKey
from .probe import SIGNATURE_INVALID
from .reports import EVERYTHING, hosts_without_key, scans_in_scope, visible

PREFIX = 'netbox_ssh'
RESCAN_JOB = 'Rescan SSH host keys'


def collect(user):
    from prometheus_client.core import GaugeMetricFamily

    metrics = []

    def gauge(name, doc, labels=(), samples=()):
        family = GaugeMetricFamily(f'{PREFIX}_{name}', doc, labels=list(labels))
        for label_values, value in samples:
            family.add_metric(list(label_values), value)
        metrics.append(family)

    keys = visible(HostKey.objects, user)
    active = keys.filter(status=HostKeyStatusChoices.ACTIVE)
    rows = keys.order_by().values_list('status', 'key_type', 'endpoint').annotate(n=Count('pk'))
    gauge('host_keys', 'Host keys by status, key type and endpoint', ('status', 'key_type', 'endpoint'),
          [((s, t, e), n) for s, t, e, n in rows])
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
    gauge('hosts_without_key', 'Hosts in scope with an address but no active host key', ('model',),
          [((str(name),), count) for name, count, _ in hosts_without_key(user)])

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

    _rescan(gauge)
    return metrics


def _rescan(gauge):
    """
    The last finished scheduled rescan: when, how long, and its totals.
    """
    from core.choices import JobStatusChoices
    from core.models import Job

    job = (Job.objects.filter(name=RESCAN_JOB, status__in=JobStatusChoices.TERMINAL_STATE_CHOICES,
                              completed__isnull=False).order_by('-completed').first())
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
