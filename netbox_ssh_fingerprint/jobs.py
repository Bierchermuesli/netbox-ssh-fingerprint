import uuid

from django.contrib.contenttypes.models import ContentType

from django.contrib.auth import get_user_model

from netbox.jobs import JobRunner, system_job
from netbox.plugins import get_plugin_config
from utilities.request import NetBoxFakeRequest, apply_request_processors

from . import bulk
from .scan import scan_host

# Many hosts take longer than RQ's default of five minutes
BULK_JOB_TIMEOUT = 6 * 3600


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


def register_rescan():
    """
    Register the rescan as a NetBox system job, which the rqworker schedules when it starts.
    """
    interval = rescan_interval()
    if interval:
        system_job(interval=interval)(RescanJob)
