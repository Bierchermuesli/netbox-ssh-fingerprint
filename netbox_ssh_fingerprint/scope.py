"""
Which devices and VMs are expected to run SSH, from the settings (slugs):
device_roles_include / device_roles_exclude, vm_roles_include / vm_roles_exclude,
platforms_include / platforms_exclude (devices and VMs), manufacturers_include /
manufacturers_exclude (devices only), statuses_exclude and tags_exclude (devices and VMs).

- An empty include list means all.
- A role or platform includes its children (NetBox nests both).
- Exclude always wins: include "switch" and exclude its child "soho-switch" takes managed switches only.
- A host without a role or platform is in scope unless an include list for it is set.
- tags_exclude takes out hosts with any of these tags, e.g. ['no-ssh']. Empty means off.
- statuses_exclude takes out hosts in these statuses (default offline, inventory, decommissioning).

Keys of hosts out of scope are kept (a host may come back), but the problem lists (pending,
mismatches, duplicates, stale, weak) and their metrics leave them out: keys_in_scope().
"""
from django.core.exceptions import ImproperlyConfigured
from django.db.models import Q

from dcim.models import Device, DeviceRole, Platform
from netbox.plugins import get_plugin_config

RENAMED = {'device_roles': 'device_roles_include', 'vm_roles': 'vm_roles_include'}


def check_settings(config):
    """
    Fail at startup on the old setting names instead of silently scanning everything.
    """
    old = [f'{name} (now {new})' for name, new in RENAMED.items() if name in config]
    if old:
        raise ImproperlyConfigured(f'netbox_ssh_fingerprint: renamed settings: {", ".join(old)}')


def _setting(name):
    return get_plugin_config('netbox_ssh_fingerprint', name) or []


def _rules(model):
    prefix = 'device' if _is_device(model) else 'vm'
    return (
        _setting(f'{prefix}_roles_include'), _setting(f'{prefix}_roles_exclude'),
        _setting('platforms_include'), _setting('platforms_exclude'),
    )


def _with_children(model, slugs):
    nodes = model.objects.filter(slug__in=slugs)
    if hasattr(model.objects, 'get_queryset_descendants'):  # MPTT, NetBox before 4.7
        return model.objects.get_queryset_descendants(nodes, include_self=True)
    q = Q(pk__in=[])  # ltree, NetBox 4.7 and later
    for node in nodes:
        q |= Q(pk__in=node.get_descendants(include_self=True).values('pk'))
    return model.objects.filter(q).values('pk')


def _is_device(model):
    return model is Device or isinstance(model, Device)


def scope_filter(model):
    """
    A Q for the hosts of this model in scope.
    """
    roles, no_roles, platforms, no_platforms = _rules(model)
    q = Q()
    if _is_device(model):
        if vendors := _setting('manufacturers_include'):
            q &= Q(device_type__manufacturer__slug__in=vendors)
        if no_vendors := _setting('manufacturers_exclude'):
            q &= ~Q(device_type__manufacturer__slug__in=no_vendors)
    if no_statuses := _setting('statuses_exclude'):
        q &= ~Q(status__in=no_statuses)
    if no_tags := _setting('tags_exclude'):
        q &= ~Q(pk__in=model.objects.filter(tags__slug__in=no_tags).values('pk'))
    if roles:
        q &= Q(role__in=_with_children(DeviceRole, roles))
    if no_roles:
        q &= ~Q(role__in=_with_children(DeviceRole, no_roles)) | Q(role__isnull=True)
    if platforms:
        q &= Q(platform__in=_with_children(Platform, platforms))
    if no_platforms:
        q &= ~Q(platform__in=_with_children(Platform, no_platforms)) | Q(platform__isnull=True)
    return q


def _matches(obj, slugs):
    """
    The object or one of its parents is in slugs.
    """
    # Walks the parents rather than the MPTT fields, which are stale on an instance after tree changes
    while obj is not None and slugs:
        if obj.slug in slugs:
            return True
        obj = obj.parent
    return False


def in_scope(host):
    roles, no_roles, platforms, no_platforms = _rules(host)
    role = host.role if host.role_id else None
    platform = host.platform if host.platform_id else None
    if not ((not roles or _matches(role, roles)) and not _matches(role, no_roles)
            and (not platforms or _matches(platform, platforms)) and not _matches(platform, no_platforms)):
        return False
    if _is_device(host):
        vendor = host.device_type.manufacturer.slug
        vendors, no_vendors = _setting('manufacturers_include'), _setting('manufacturers_exclude')
        if (vendors and vendor not in vendors) or vendor in no_vendors:
            return False
    if host.status in _setting('statuses_exclude'):
        return False
    no_tags = _setting('tags_exclude')
    return not (no_tags and host.pk and host.tags.filter(slug__in=no_tags).exists())


def keys_in_scope():
    """
    Host keys of devices and VMs in scope, as a Q on HostKey.
    """
    from virtualization.models import VirtualMachine
    return (Q(device__in=Device.objects.filter(scope_filter(Device)).values('pk'))
            | Q(virtual_machine__in=VirtualMachine.objects.filter(scope_filter(VirtualMachine)).values('pk')))
