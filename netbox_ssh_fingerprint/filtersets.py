from datetime import timedelta

import django_filters
from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dcim.choices import DeviceStatusChoices
from dcim.models import Device, DeviceRole, Site
from netbox.filtersets import PrimaryModelFilterSet
from netbox.plugins import get_plugin_config
from tenancy.models import Tenant
from virtualization.choices import VirtualMachineStatusChoices
from virtualization.models import VirtualMachine

from .choices import HostKeyEndpointChoices, HostKeySourceChoices, HostKeyStatusChoices, KeyTypeChoices
from .models import WEAK_Q, HostKey
from .scope import keys_in_scope


# Device and VM statuses in one list (they share most values)
HOST_STATUS_CHOICES = list({v: label for v, label, *_ in [*DeviceStatusChoices.CHOICES,
                                                          *VirtualMachineStatusChoices.CHOICES]}.items())


class HostKeyFilterSet(PrimaryModelFilterSet):
    """
    Site, tenant, role and host tag filters match the device or VM a key belongs to.
    """
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all(), label=_('Device (ID)'))
    device = django_filters.ModelMultipleChoiceFilter(
        field_name='device__name', queryset=Device.objects.all(), to_field_name='name', label=_('Device (name)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(), label=_('Virtual machine (ID)'),
    )
    virtual_machine = django_filters.ModelMultipleChoiceFilter(
        field_name='virtual_machine__name', queryset=VirtualMachine.objects.all(), to_field_name='name',
        label=_('Virtual machine (name)'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(), method='filter_host', label=_('Site (ID)'),
    )
    site = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(), to_field_name='slug', method='filter_host', label=_('Site (slug)'),
    )
    tenant_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Tenant.objects.all(), method='filter_host', label=_('Tenant (ID)'),
    )
    tenant = django_filters.ModelMultipleChoiceFilter(
        queryset=Tenant.objects.all(), to_field_name='slug', method='filter_host', label=_('Tenant (slug)'),
    )
    role_id = django_filters.ModelMultipleChoiceFilter(
        queryset=DeviceRole.objects.all(), method='filter_host', label=_('Device or VM role (ID)'),
    )
    role = django_filters.ModelMultipleChoiceFilter(
        queryset=DeviceRole.objects.all(), to_field_name='slug', method='filter_host',
        label=_('Device or VM role (slug)'),
    )
    host_tag = django_filters.CharFilter(method='filter_host_tag', label=_('Tag of the device or VM (slug)'))
    host_status = django_filters.MultipleChoiceFilter(
        choices=lambda: HOST_STATUS_CHOICES, method='filter_host_status', label=_('Status of the device or VM'),
    )
    status = django_filters.MultipleChoiceFilter(choices=HostKeyStatusChoices)
    endpoint = django_filters.MultipleChoiceFilter(choices=HostKeyEndpointChoices)
    source = django_filters.MultipleChoiceFilter(choices=HostKeySourceChoices)
    key_type = django_filters.MultipleChoiceFilter(choices=KeyTypeChoices)
    in_scope = django_filters.BooleanFilter(method='filter_in_scope', label=_('Host in scope'))
    weak = django_filters.BooleanFilter(method='filter_weak', label=_('Weak key'))
    mismatch = django_filters.BooleanFilter(method='filter_mismatch', label=_('Differs from the active key'))
    stale = django_filters.BooleanFilter(method='filter_stale', label=_('Active, not seen by a scan recently'))
    never_seen = django_filters.BooleanFilter(method='filter_never_seen', label=_('Never seen by a scan'))
    duplicate = django_filters.BooleanFilter(method='filter_duplicate', label=_('Same key on several hosts'))
    run = django_filters.NumberFilter(method='filter_run', label=_('Recorded by a scan run (job ID)'))
    run_category = django_filters.CharFilter(method='filter_noop', label=_('Category of the scan run'))

    class Meta:
        model = HostKey
        fields = ('id', 'fingerprint_sha256', 'shared', 'bits', 'last_seen', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(fingerprint_sha256__icontains=value)
            | Q(public_key__contains=value.strip())
            | Q(device__name__icontains=value)
            | Q(virtual_machine__name__icontains=value)
            | Q(description__icontains=value)
        )

    _HOST_FIELDS = {
        'site_id': 'site', 'site': 'site', 'tenant_id': 'tenant', 'tenant': 'tenant',
        'role_id': 'role', 'role': 'role',
    }

    def filter_host(self, queryset, name, value):
        if not value:
            return queryset
        attr = self._HOST_FIELDS[name]
        return queryset.filter(Q(**{f'device__{attr}__in': value}) | Q(**{f'virtual_machine__{attr}__in': value}))

    def filter_host_status(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(Q(device__status__in=value) | Q(virtual_machine__status__in=value))

    def filter_host_tag(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(Q(device__tags__slug=value) | Q(virtual_machine__tags__slug=value)).distinct()

    def filter_in_scope(self, queryset, name, value):
        return self._apply(queryset, keys_in_scope(), value)

    def filter_weak(self, queryset, name, value):
        return queryset.filter(WEAK_Q) if value else queryset.exclude(WEAK_Q)

    def _apply(self, queryset, condition, value):
        return queryset.filter(condition) if value else queryset.exclude(condition)

    # The problem filters below take only keys of hosts in scope: hosts taken out keep their keys
    # (they may come back) but are no problem to look at

    def filter_mismatch(self, queryset, name, value):
        """
        Pending keys of a type for which the host already has an active key.
        """
        active = HostKey.objects.filter(
            Q(device=OuterRef('device'), device__isnull=False)
            | Q(virtual_machine=OuterRef('virtual_machine'), virtual_machine__isnull=False),
            endpoint=OuterRef('endpoint'), key_type=OuterRef('key_type'), status=HostKeyStatusChoices.ACTIVE,
        )
        return self._apply(queryset, Q(status=HostKeyStatusChoices.PENDING) & Q(Exists(active)) & keys_in_scope(), value)

    def filter_stale(self, queryset, name, value):
        cutoff = timezone.now() - timedelta(days=get_plugin_config('netbox_ssh_fingerprint', 'stale_days'))
        return self._apply(queryset, Q(status=HostKeyStatusChoices.ACTIVE, last_seen__lt=cutoff) & keys_in_scope(), value)

    def filter_never_seen(self, queryset, name, value):
        return self._apply(queryset, Q(status=HostKeyStatusChoices.ACTIVE, last_seen__isnull=True) & keys_in_scope(), value)

    def filter_run(self, queryset, name, value):
        """
        The keys a scan run recorded for run_category (new_active, new_pending, mismatched, revoked_seen).
        """
        from .reports import run_keys
        return queryset.filter(pk__in=run_keys(int(value), self.data.get('run_category')))

    def filter_noop(self, queryset, name, value):
        return queryset  # read by filter_run

    def filter_duplicate(self, queryset, name, value):
        """
        Keys on several hosts where not all are marked as shared (likely cloned images); all keys of
        such a group, the shared ones included. Groups marked as shared everywhere are intended.
        """
        dup = (
            HostKey.objects.exclude(status=HostKeyStatusChoices.REVOKED).filter(keys_in_scope()).order_by()
            .values('fingerprint_sha256')
            .annotate(hosts=Count('device', distinct=True) + Count('virtual_machine', distinct=True),
                      unshared=Count('pk', filter=Q(shared=False)))
            .filter(hosts__gt=1, unshared__gt=0).values('fingerprint_sha256')
        )
        return self._apply(queryset, Q(fingerprint_sha256__in=dup) & ~Q(status=HostKeyStatusChoices.REVOKED) & keys_in_scope(),
                           value)
