import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from netbox.tables import PrimaryModelTable, columns

from .models import HostKey

FINGERPRINT = '<a href="{{ record.get_absolute_url }}" class="font-monospace">{{ value }}</a>'
HOST_STATUS = ('{% with host=record.host %}{% if host %}<span class="badge text-bg-{{ host.get_status_color }}">'
               '{{ host.get_status_display }}</span>{% endif %}{% endwith %}')
WEAK = '{% if record.weak %}<span class="badge text-bg-red">weak</span>{% endif %}'


class HostKeyTable(PrimaryModelTable):
    host = tables.Column(accessor='host', linkify=True, orderable=False, verbose_name=_('Host'))
    device = tables.Column(linkify=True, verbose_name=_('Device'))
    virtual_machine = tables.Column(linkify=True, verbose_name=_('Virtual machine'))
    host_status = columns.TemplateColumn(
        template_code=HOST_STATUS, order_by=('device__status', 'virtual_machine__status'), verbose_name=_('Host status'),
    )
    endpoint = columns.ChoiceFieldColumn(verbose_name=_('Endpoint'))
    key_type = tables.Column(verbose_name=_('Type'))
    bits = tables.Column(verbose_name=_('Bits'))
    weak = columns.TemplateColumn(template_code=WEAK, orderable=False, verbose_name=_('Weak'))
    fingerprint_sha256 = columns.TemplateColumn(template_code=FINGERPRINT, verbose_name=_('Fingerprint'))
    status = columns.TemplateColumn(
        template_code="{% with key=record %}{% include 'netbox_ssh_fingerprint/inc/key_status.html' %}{% endwith %}",
        order_by='status', verbose_name=_('Status'),
    )
    source = columns.ChoiceFieldColumn(verbose_name=_('Source'))
    shared = columns.BooleanColumn(verbose_name=_('Shared'))
    last_seen = columns.DateTimeColumn(verbose_name=_('Last seen'))
    tags = columns.TagColumn(url_name='plugins:netbox_ssh_fingerprint:hostkey_list')

    class Meta(PrimaryModelTable.Meta):
        model = HostKey
        fields = (
            'pk', 'id', 'host', 'host_status', 'device', 'virtual_machine', 'endpoint', 'key_type', 'bits', 'weak',
            'fingerprint_sha256', 'status', 'source', 'shared', 'last_seen', 'description', 'tags',
            'created', 'last_updated',
        )
        default_columns = (
            'pk', 'host', 'host_status', 'endpoint', 'key_type', 'bits', 'weak', 'fingerprint_sha256', 'status', 'last_seen',
        )
