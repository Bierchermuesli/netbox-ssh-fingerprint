import logging
import time
import uuid

from datetime import timedelta

from django.contrib.contenttypes.models import ContentType

from django.contrib.auth import get_user_model
from django.utils import timezone
from django_pglocks import advisory_lock

from core.choices import JobStatusChoices
from netbox.constants import ADVISORY_LOCK_KEYS
from netbox.jobs import JobRunner, system_job
from netbox.plugins import get_plugin_config
from utilities.request import NetBoxFakeRequest, apply_request_processors

from . import bulk
from .scan import scan_host

# Many hosts take longer than RQ's default of five minutes
BULK_JOB_TIMEOUT = 6 * 3600
LOST = 'Lost: Redis does not have this job any more (restarted without its data), scheduled again'

logger = logging.getLogger(__name__)


def job_request(user):
    """
    A request stand-in so key changes made by the job land in the changelog under the job's user.
    """
    return NetBoxFakeRequest({
        'META': {}, 'COOKIES': {}, 'POST': {}, 'GET': {}, 'FILES': {},
        'user': user, 'method': 'POST', 'path': '', 'id': uuid.uuid4(),
    })


class FetchHostKeysJob(JobRunner):
    """
    Fetch the SSH host keys of one device or VM and compare them with the stored ones.
    """
    class Meta:
        name = 'Fetch SSH host keys'

    def run(self, object_type_id, object_id, *args, **kwargs):
        # Devices and VMs cannot own jobs in NetBox, so the host is passed as arguments
        host = ContentType.objects.get_for_id(object_type_id).get_object_for_this_type(pk=object_id)
        with apply_request_processors(job_request(self.job.user)):
            scan_host(host, logger=self.logger, user=self.job.user)

    @classmethod
    def enqueue_for(cls, host, user):
        ct = ContentType.objects.get_for_model(host)
        return cls.enqueue(user=user, name=f'Fetch SSH host keys: {host}', object_type_id=ct.pk, object_id=host.pk)


class _LongJob(JobRunner):
    """
    enqueue() always sets the timeout: NetBox reschedules periodic jobs through it and passes no timeout.
    """
    @classmethod
    def enqueue(cls, *args, **kwargs):
        kwargs.setdefault('job_timeout', BULK_JOB_TIMEOUT)
        return super().enqueue(*args, **kwargs)


class BulkFetchJob(_LongJob):
    """
    Fetch and verify the keys of a list of hosts, e.g. those of a report section.
    """
    class Meta:
        name = 'Fetch SSH host keys (bulk)'

    def run(self, targets, *args, **kwargs):
        user = self.job.user
        totals = bulk.scan_many(bulk.resolve(targets), self.logger, user=user, request=lambda: job_request(user))
        self.job.data = totals

    @classmethod
    def enqueue_for(cls, hosts, user, label):
        return cls.enqueue(user=user, name=f'Fetch SSH host keys: {label} ({len(hosts)})',
                           targets=bulk.targets(hosts))


def rescan_interval():
    """
    The rescan_interval_hours setting in minutes, 0 when off.
    """
    return int(float(get_plugin_config('netbox_ssh_fingerprint', 'rescan_interval_hours') or 0) * 60)


class RescanJob(_LongJob):
    """
    Rescan all hosts in scope, those scanned longest ago first. Scheduled by the rqworker when
    rescan_interval_hours is set (see register_rescan).
    """
    class Meta:
        name = 'Rescan SSH host keys'

    def run(self, *args, **kwargs):
        if not rescan_interval():
            # Switched off since it was scheduled: run no more (NetBox reschedules while job.interval is set)
            self.logger.info('rescan_interval_hours is 0, rescans are off')
            self.job.interval = None
            return
        username = get_plugin_config('netbox_ssh_fingerprint', 'rescan_user')
        user = get_user_model().objects.filter(username=username).first() if username else None
        if username and user is None:
            self.logger.warning(f'rescan_user "{username}" does not exist; changes are not in the changelog')
        totals = bulk.scan_many(bulk.rescan_hosts(), self.logger, request=(lambda: job_request(user)) if user else None)
        self.job.data = totals  # for the metrics and the scan runs page

    @classmethod
    @advisory_lock(ADVISORY_LOCK_KEYS['job-schedules'])
    def enqueue_once(cls, instance=None, schedule_at=None, interval=None, *args, **kwargs):
        # NetBox keeps a waiting job that Redis lost (shown as scheduled for ever, nothing runs it):
        # end it and schedule again, at its old time or in two minutes when that has passed
        job = cls.get_jobs(instance).filter(status__in=JobStatusChoices.ENQUEUED_STATE_CHOICES).first()
        if job is not None and interval and _lost_in_redis(job):
            job.terminate(status=JobStatusChoices.STATUS_ERRORED, error=LOST)
            now = timezone.now()
            at = max(min(job.scheduled or now, now + timedelta(minutes=interval)), now + timedelta(minutes=2))
            return cls.enqueue(instance=instance, schedule_at=at, interval=interval, *args, **kwargs)
        return super().enqueue_once(instance, schedule_at, interval, *args, **kwargs)


def _lost_in_redis(job):
    """
    True when Redis does not have this waiting job; False when it does, the job is new or Redis is unreachable.
    """
    if timezone.now() - job.created < timedelta(minutes=2):
        return False  # may not be in Redis yet
    try:
        import django_rq

        return django_rq.get_queue(job.queue_name or 'default').fetch_job(str(job.job_id)) is None
    except Exception:  # noqa: BLE001
        return False


_repaired = {'at': float('-inf')}


def repair_rescan(every=0):
    """
    Schedule the rescan again when its waiting job was lost in Redis, or when there is none and no rescan
    is running (a worker that died during a run never schedules the next one). The rqworker does this only
    when it starts; the scan runs page and the metrics scrape call this too, at most every `every` seconds.
    """
    interval = rescan_interval()
    if not interval or time.monotonic() - _repaired['at'] < every:
        return
    _repaired['at'] = time.monotonic()
    try:
        running = RescanJob.get_jobs().filter(
            status=JobStatusChoices.STATUS_RUNNING,
            started__gt=timezone.now() - timedelta(seconds=BULK_JOB_TIMEOUT)).exists()
        if not running:
            RescanJob.enqueue_once(interval=interval)
    except Exception:  # noqa: BLE001 - never break the page or the scrape
        logger.exception('repairing the rescan schedule failed')


def register_rescan():
    """
    Register the rescan as a NetBox system job, which the rqworker schedules when it starts.
    """
    interval = rescan_interval()
    if interval:
        system_job(interval=interval)(RescanJob)
