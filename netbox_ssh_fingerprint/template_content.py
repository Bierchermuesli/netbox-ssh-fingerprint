from django.contrib.contenttypes.models import ContentType

from netbox.plugins import PluginTemplateExtension

from .actions import can_fetch, classify_for_approval
from .choices import HostKeyEndpointChoices, HostKeyStatusChoices
from .exports import ssh_ports
from .keys import canonical_ip
from .models import EndpointScan, HostKey
from .scan import endpoints
from .scope import in_scope


def keyscan_commands(host, active):
    """
    ssh-keyscan commands for the endpoints without an active key, for hosts NetBox cannot reach:
    a technician runs them and pastes the output as scan results.
    """
    ct = ContentType.objects.get_for_model(host)
    commands = []
    for endpoint, addresses in endpoints(host):
        if active.filter(endpoint=endpoint).exists():
            continue
        port = ssh_ports([host]).get((ct.pk, host.pk), 22) if endpoint == HostKeyEndpointChoices.HOST else 22
        port_arg = f' -p {port}' if port != 22 else ''
        targets = ' '.join(canonical_ip(ip.address) for ip in addresses)
        commands.append((endpoint, f'ssh-keyscan -T 5{port_arg} {targets}'))
    return commands


def mark_mismatches(keys):
    """
    Set .mismatch on pending keys that differ from the active key of their slot (endpoint and type),
    and .challenged on active keys with such a pending key.
    """
    active = {(k.endpoint, k.key_type) for k in keys if k.status == HostKeyStatusChoices.ACTIVE}
    pending = {(k.endpoint, k.key_type) for k in keys if k.status == HostKeyStatusChoices.PENDING}
    for key in keys:
        slot = (key.endpoint, key.key_type)
        key.mismatch = key.status == HostKeyStatusChoices.PENDING and slot in active
        key.challenged = key.status == HostKeyStatusChoices.ACTIVE and slot in pending
    return keys


def host_approval(keys):
    """
    The pending keys of a host sorted for "Approve new keys": new, mismatch, conflict.
    """
    return classify_for_approval([k for k in keys if k.status == HostKeyStatusChoices.PENDING])


class HostKeysCard(PluginTemplateExtension):
    """
    On device and VM pages: the host keys, the latest scan and the fetch button.
    """
    models = ['dcim.device', 'virtualization.virtualmachine']

    def right_page(self):
        user = self.context['request'].user
        if not user.has_perm('netbox_ssh_fingerprint.view_hostkey'):
            return ''
        host = self.context['object']
        host_field = 'device' if host._meta.model_name == 'device' else 'virtual_machine'
        # Keys of one slot (endpoint and type) together, the active one first, so a mismatch sits under it
        keys = HostKey.objects.restrict(user, 'view').filter(**{host_field: host}).order_by(
            'endpoint', 'key_type', 'status')
        vc = getattr(host, 'virtual_chassis', None)
        if vc and vc.master_id and vc.master_id != host.pk and not keys.exists():
            # A stack answers SSH as one host; its keys are recorded on the master
            return self.render('netbox_ssh_fingerprint/vc_member_card.html', {'vc': vc})
        if not in_scope(host) and not keys.exists():
            return ''
        active = keys.filter(status=HostKeyStatusChoices.ACTIVE)
        keys = mark_mismatches(list(keys))
        return self.render('netbox_ssh_fingerprint/host_card.html', {
            'keyscan': keyscan_commands(host, active),
            'host': host,
            'host_field': host_field,
            'model_name': host._meta.model_name,
            'keys': keys,
            'approval': host_approval(keys),
            'can_approve': user.has_perm('netbox_ssh_fingerprint.approve_hostkey'),
            'scans': EndpointScan.objects.filter(**{host_field: host}).order_by('endpoint'),
            'can_fetch': can_fetch(user),
            'can_add': user.has_perm('netbox_ssh_fingerprint.add_hostkey'),
            'can_change': user.has_perm('netbox_ssh_fingerprint.change_hostkey'),
        })


template_extensions = [HostKeysCard]
