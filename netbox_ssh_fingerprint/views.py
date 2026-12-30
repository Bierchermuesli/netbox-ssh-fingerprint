import hashlib
import uuid

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count, Q
from django.http import Http404, HttpResponse, HttpResponseNotModified
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme, urlencode
from django.utils.translation import gettext_lazy as _
from django.views import View

from dcim.models import Device
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.ui import attrs, layout, panels
from netbox.object_actions import BulkExport, ObjectAction
from netbox.views import generic
from utilities.views import register_model_view
from virtualization.models import VirtualMachine

from . import actions, exports, filtersets, forms, importer, reports, tables
from .choices import HostKeyStatusChoices
from .scan import summary
from .template_content import host_approval, mark_mismatches
from .models import EndpointScan, HostKey

HOST_MODELS = {'device': Device, 'virtualmachine': VirtualMachine}


class HostKeyPanel(panels.ObjectAttributesPanel):
    host = attrs.RelatedObjectAttr('host', linkify=True, label=_('Host'))
    endpoint = attrs.ChoiceAttr('endpoint', label=_('Endpoint'))
    key_type = attrs.TextAttr('key_type', label=_('Type'))
    bits = attrs.NumericAttr('bits', label=_('Bits'))
    fingerprint_sha256 = attrs.TextAttr(
        'fingerprint_sha256', label=_('Fingerprint'), style='font-monospace', copy_button=True,
    )
    status = attrs.ChoiceAttr('status', label=_('Status'))
    source = attrs.ChoiceAttr('source', label=_('Source'))
    shared = attrs.BooleanAttr('shared', label=_('Shared'))
    last_seen = attrs.DateTimeAttr('last_seen', label=_('Last seen'))
    description = attrs.TextAttr('description', label=_('Description'))


#
# Host keys
#

@register_model_view(HostKey, 'list', path='', detail=False)
class HostKeyListView(generic.ObjectListView):
    queryset = HostKey.objects.select_related('device', 'virtual_machine')
    filterset = filtersets.HostKeyFilterSet
    filterset_form = forms.HostKeyFilterForm
    table = tables.HostKeyTable
    template_name = 'netbox_ssh_fingerprint/hostkey_list.html'

    def get_extra_context(self, request):
        """
        Counts for the quick filters above the list.
        """
        visible = HostKey.objects.restrict(request.user, 'view')
        mismatch = filtersets.HostKeyFilterSet({'mismatch': 'true'}, visible).qs.count()
        duplicate = filtersets.HostKeyFilterSet({'duplicate': 'true'}, visible).qs.count()
        pending = filtersets.HostKeyFilterSet({'status': 'pending', 'in_scope': 'true'}, visible).qs.count()
        counts = dict(visible.values_list('status').annotate(n=Count('pk')).values_list('status', 'n'))
        current = request.GET.urlencode()
        quick = [
            ('Pending', 'status=pending&in_scope=true', pending, 'yellow'),
            ('Mismatches', 'mismatch=true', mismatch, 'red'),
            ('Duplicates', 'duplicate=true&sort=fingerprint_sha256', duplicate, 'orange'),
            ('Active', 'status=active', counts.get('active', 0), 'green'),
            ('Revoked', 'status=revoked', counts.get('revoked', 0), 'gray'),
            ('All', '', sum(counts.values()), 'blue'),
        ]
        return {'quick_filters': [
            {'label': label, 'query': query, 'count': count, 'color': color, 'current': query == current}
            for label, query, count, color in quick
        ]}


@register_model_view(HostKey)
class HostKeyView(generic.ObjectView):
    queryset = HostKey.objects.select_related('device', 'virtual_machine')
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[
            HostKeyPanel(),
            TagsPanel(),
            CustomFieldsPanel(),
        ],
        right_panels=[
            panels.TemplatePanel('netbox_ssh_fingerprint/panels/host_keys.html', title=_('Keys of this host')),
            panels.TemplatePanel('netbox_ssh_fingerprint/panels/hostkey_material.html', title=_('Key')),
            panels.CommentsPanel(),
        ],
    )

    @staticmethod
    def same_key(user, key):
        """
        The same key on other hosts (not revoked), and whether that is unintended: not all marked shared.
        """
        others = list(HostKey.objects.restrict(user, 'view')
                      .filter(fingerprint_sha256=key.fingerprint_sha256)
                      .exclude(status=HostKeyStatusChoices.REVOKED).exclude(key.host_filter())
                      .select_related('device', 'virtual_machine')[:50])
        if not others:
            return None
        group = [key, *others]
        return {
            'keys': others,
            'unintended': any(not k.shared for k in group),
            'pending': sum(k.status == HostKeyStatusChoices.PENDING for k in group),
            'hosts': len(group),
        }

    @staticmethod
    def mismatch(user, key):
        """
        A pending key next to the active key of its slot, or an active key with a pending one: both keys
        and the last scan of the endpoint, to compare before approving.
        """
        if key.status not in (HostKeyStatusChoices.PENDING, HostKeyStatusChoices.ACTIVE):
            return None
        other_status = (HostKeyStatusChoices.ACTIVE if key.status == HostKeyStatusChoices.PENDING
                        else HostKeyStatusChoices.PENDING)
        others = list(HostKey.objects.restrict(user, 'view').filter(
            pk__in=key.same_slot().filter(status=other_status).values('pk')).order_by('-created'))
        if not others:
            return None
        pending = [key] if key.status == HostKeyStatusChoices.PENDING else others
        active = others[0] if key.status == HostKeyStatusChoices.PENDING else key
        scan = EndpointScan.objects.filter(key.host_filter(), endpoint=key.endpoint).first()
        return {'active': active, 'pending': pending, 'keys': [active, *pending], 'scan': scan,
                'is_pending': key.status != 'active'}

    @staticmethod
    def host_keys(user, key):
        """
        The host's keys, this one included (other revoked keys left out), and its pending keys sorted
        for "Approve new keys".
        """
        host = key.host
        if host is None:
            return None
        keys = mark_mismatches(list(HostKey.objects.restrict(user, 'view').filter(key.host_filter()).filter(
            ~Q(status=HostKeyStatusChoices.REVOKED) | Q(pk=key.pk)).select_related('device', 'virtual_machine')
            .order_by('endpoint', 'key_type', 'status')))
        return {
            'host': host,
            'model_name': host._meta.model_name,
            'keys': keys,
            'approval': host_approval(keys),
        }

    def get_extra_context(self, request, instance):
        return {
            'host_keys': self.host_keys(request.user, instance),
            'mismatch': self.mismatch(request.user, instance),
            'same_key': self.same_key(request.user, instance),
            'known_hosts': exports.known_hosts(HostKey.objects.filter(pk=instance.pk), weak_keys='all'),
            'sshfp': exports.sshfp_zone(HostKey.objects.filter(pk=instance.pk), weak_keys='all'),
            'can_approve': request.user.has_perm('netbox_ssh_fingerprint.approve_hostkey'),
            'can_change': request.user.has_perm('netbox_ssh_fingerprint.change_hostkey'),
        }


@register_model_view(HostKey, 'add', detail=False)
@register_model_view(HostKey, 'edit')
class HostKeyEditView(generic.ObjectEditView):
    queryset = HostKey.objects.all()
    form = forms.HostKeyForm

    def alter_object(self, obj, request, url_args, url_kwargs):
        # Prefill the host when adding from a device or VM page
        if not obj.pk:
            if 'device' in request.GET:
                obj.device = Device.objects.filter(pk=request.GET['device']).first()
            if 'virtual_machine' in request.GET:
                obj.virtual_machine = VirtualMachine.objects.filter(pk=request.GET['virtual_machine']).first()
        return obj


@register_model_view(HostKey, 'delete')
class HostKeyDeleteView(generic.ObjectDeleteView):
    queryset = HostKey.objects.all()


@register_model_view(HostKey, 'bulk_import', path='import', detail=False)
class HostKeyBulkImportView(generic.BulkImportView):
    queryset = HostKey.objects.all()
    model_form = forms.HostKeyImportForm


@register_model_view(HostKey, 'bulk_edit', path='edit', detail=False)
class HostKeyBulkEditView(generic.BulkEditView):
    queryset = HostKey.objects.all()
    filterset = filtersets.HostKeyFilterSet
    table = tables.HostKeyTable
    form = forms.HostKeyBulkEditForm


@register_model_view(HostKey, 'bulk_delete', path='delete', detail=False)
class HostKeyBulkDeleteView(generic.BulkDeleteView):
    queryset = HostKey.objects.all()
    filterset = filtersets.HostKeyFilterSet
    table = tables.HostKeyTable


@register_model_view(HostKey, 'bulk_approve', path='approve', detail=False)
class HostKeyBulkApproveView(LoginRequiredMixin, View):
    """
    From the key list: approve the selected keys. Keys that would replace an active key (mismatches)
    are left out unless explicitly included.
    """
    def post(self, request):
        queryset = HostKey.objects.restrict(request.user, 'view').select_related('device', 'virtual_machine')
        if request.POST.get('_all'):
            keys = list(filtersets.HostKeyFilterSet(request.GET, queryset, request=request).qs)
        else:
            keys = list(queryset.filter(pk__in=request.POST.getlist('pk')))
        return_url = request.GET.get('return_url', '')
        if not url_has_allowed_host_and_scheme(return_url, allowed_hosts={request.get_host()}):
            return_url = reverse('plugins:netbox_ssh_fingerprint:hostkey_list')

        if '_confirm' not in request.POST:
            return render(request, 'netbox_ssh_fingerprint/bulk_approve.html', {
                'groups': actions.classify_for_approval(keys),
                'pks': [k.pk for k in keys],
                'return_url': return_url,
            })
        try:
            groups, approved, errors = actions.bulk_approve(
                keys, request.user, include_mismatches=bool(request.POST.get('include_mismatches')))
        except PermissionDenied as e:
            messages.error(request, str(e))
            return redirect(return_url)
        messages.success(request, f'Approved {len(approved)} host key(s)')
        skipped = len(groups['conflict']) + (0 if request.POST.get('include_mismatches') else len(groups['mismatch']))
        if skipped:
            messages.warning(request, f'Skipped {skipped} key(s): mismatches or several keys for the same slot')
        for key, error in errors[:10]:
            messages.error(request, f'{key}: {error}')
        return redirect(return_url)


@register_model_view(HostKey, 'import_known_hosts', path='import-known-hosts', detail=False)
class ImportKnownHostsView(LoginRequiredMixin, View):
    """
    Import a known_hosts file in two steps: preview the matching, then apply. The file is kept in the
    cache between the steps, so large files need no second upload.
    """
    template_name = 'netbox_ssh_fingerprint/import_known_hosts.html'

    def _check(self, request):
        if not request.user.has_perm('netbox_ssh_fingerprint.add_hostkey'):
            raise PermissionDenied

    @staticmethod
    def _mode(data):
        mode = data.get('mode')
        return mode if mode in importer.MODES else 'import'

    def get(self, request):
        self._check(request)
        return render(request, self.template_name, {
            'mode': self._mode(request.GET),
            'can_approve': request.user.has_perm('netbox_ssh_fingerprint.approve_hostkey'),
        })

    def post(self, request):
        self._check(request)
        status = request.POST.get('status') or HostKeyStatusChoices.PENDING
        if status not in (HostKeyStatusChoices.ACTIVE, HostKeyStatusChoices.PENDING):
            status = HostKeyStatusChoices.PENDING
        mode = self._mode(request.POST)
        if '_apply' in request.POST:
            text = cache.get(f'nsf-import-{request.POST.get("token")}')
            if text is None:
                messages.error(request, 'The preview expired, please upload the file again.')
                return redirect(request.path)
            plan = importer.plan_import(text, request.user, mode)
            if mode == 'scan':
                try:
                    observed = importer.apply_observed(plan, user=request.user)
                except PermissionDenied as e:
                    messages.error(request, str(e))
                    return redirect(request.path)
                counts = importer.observed_counts(observed)
                messages.success(request, (
                    f'{counts["refreshed"]} key(s) confirmed, {counts["new_active"]} accepted (host being set up), '
                    f'{counts["new_pending"]} new pending, {counts["mismatched"]} mismatch(es)'))
                if counts['revoked_seen']:
                    messages.error(request, f'{counts["revoked_seen"]} host(s) presented a revoked key')
                url = reverse('plugins:netbox_ssh_fingerprint:hostkey_list')
                return redirect(f'{url}?status=pending')
            created, errors = importer.apply_import(plan, status, user=request.user)
            messages.success(request, f'Imported {len(created)} host key(s)')
            for lineno, error in errors[:10]:
                messages.error(request, f'Line {lineno}: {error}')
            return redirect('plugins:netbox_ssh_fingerprint:hostkey_list')

        upload = request.FILES.get('file')
        text = upload.read().decode('utf-8', 'replace') if upload else request.POST.get('data', '')
        token = uuid.uuid4().hex
        cache.set(f'nsf-import-{token}', text, 3600)
        plan = importer.plan_import(text, request.user, mode)
        return render(request, self.template_name, {
            'mode': mode,
            'plan': plan,
            'token': token,
            'status': status,
            'can_approve': request.user.has_perm('netbox_ssh_fingerprint.approve_hostkey'),
            'limit': 200,
        })


def _post_action(request, func, success):
    try:
        result = func()
    except PermissionDenied as e:
        messages.error(request, str(e))
        return None
    except ValidationError as e:
        messages.error(request, '; '.join(e.messages))
        return None
    messages.success(request, success(result))
    return result


def _redirect_back(request, default):
    """
    Back to the page the form came from (return_url), if it is on this site.
    """
    return_url = request.POST.get('return_url', '')
    if url_has_allowed_host_and_scheme(return_url, allowed_hosts={request.get_host()}):
        return redirect(return_url)
    return redirect(default)


@register_model_view(HostKey, 'approve')
class HostKeyApproveView(LoginRequiredMixin, View):
    def post(self, request, pk):
        key = get_object_or_404(HostKey.objects.restrict(request.user, 'view'), pk=pk)
        _post_action(request, lambda: actions.approve(key, request.user), lambda r: (
            f'Approved {key.key_type} key' + (f', revoked {len(r[1])} previous key(s)' if r[1] else '')))
        return redirect(key.get_absolute_url())


@register_model_view(HostKey, 'mark_shared', path='mark-shared')
class HostKeyMarkSharedView(LoginRequiredMixin, View):
    def post(self, request, pk):
        key = get_object_or_404(HostKey.objects.restrict(request.user, 'view'), pk=pk)
        _post_action(request, lambda: actions.mark_shared(key, request.user),
                     lambda n: f'Marked the key as shared on all hosts ({n} changed)')
        return _redirect_back(request, key.get_absolute_url())


@register_model_view(HostKey, 'approve_shared', path='approve-shared')
class HostKeyApproveSharedView(LoginRequiredMixin, View):
    def post(self, request, pk):
        key = get_object_or_404(HostKey.objects.restrict(request.user, 'view'), pk=pk)
        _post_action(request, lambda: actions.approve_shared(key, request.user),
                     lambda r: f'Approved the shared key on {len(r)} host(s)')
        return _redirect_back(request, key.get_absolute_url())


@register_model_view(HostKey, 'revoke')
class HostKeyRevokeView(LoginRequiredMixin, View):
    def post(self, request, pk):
        key = get_object_or_404(HostKey.objects.restrict(request.user, 'view'), pk=pk)
        _post_action(request, lambda: actions.revoke(key, request.user), lambda r: f'Revoked {key.key_type} key')
        return redirect(key.get_absolute_url())


#
# Actions on devices and VMs
#

def _get_host(request, model, pk):
    if model not in HOST_MODELS:
        raise Http404
    return get_object_or_404(HOST_MODELS[model].objects.restrict(request.user, 'view'), pk=pk)


def _fetch_and_report(request, host):
    """
    Fetch synchronously and show one message per endpoint; changes are logged under the user.
    """
    try:
        results = actions.fetch_now(host, request.user)
    except PermissionDenied as e:
        messages.error(request, str(e))
        return
    if not results:
        messages.warning(request, f'{host} has no primary or out-of-band IP to connect to.')
    for out in results:
        level, text = summary(host, out)
        getattr(messages, level)(request, text)


class FetchView(LoginRequiredMixin, View):
    """
    Fetch the host's keys, compare them with the stored ones and return to the host page.
    """
    def post(self, request, model, pk):
        host = _get_host(request, model, pk)
        _fetch_and_report(request, host)
        return redirect(host.get_absolute_url())


class AdhocScanView(LoginRequiredMixin, View):
    """
    Scan a name or address: a host NetBox knows (by its primary or OOB IP) is fetched as usual and its
    keys recorded; anything else is only reported (keys, algorithms, known_hosts lines).
    """
    template_name = 'netbox_ssh_fingerprint/adhoc_scan.html'

    def get(self, request):
        if not actions.can_fetch(request.user):
            raise PermissionDenied
        return render(request, self.template_name, {'target': request.GET.get('target', ''), 'port': ''})

    def post(self, request):
        from . import adhoc

        if not actions.can_fetch(request.user):
            raise PermissionDenied
        target = request.POST.get('target', '').strip()
        port_text = request.POST.get('port', '').strip()
        context = {'target': target, 'port': port_text}
        if port_text and not (port_text.isdigit() and 0 < int(port_text) < 65536):
            messages.error(request, f'Invalid port: {port_text}')
            return render(request, self.template_name, context)
        try:
            ips = adhoc.resolve(target)
        except adhoc.TargetError as e:
            messages.error(request, str(e))
            return render(request, self.template_name, context)
        adhoc.logger.info(f'Ad-hoc SSH scan of {target} ({", ".join(ips)}) port {port_text or "default"} '
                          f'by {request.user}')
        found = adhoc.find_host(ips, request.user)
        if found:
            host, endpoint, ip = found
            port = adhoc.host_port(host, endpoint)
            if not port_text or int(port_text) == port:
                messages.info(request, f'{target} is {host} in NetBox ({ip}): fetched and recorded as usual.')
                _fetch_and_report(request, host)
                return redirect(host.get_absolute_url())
            context['host_note'] = (host, port)
        port = int(port_text) if port_text else 22
        context.update(adhoc.report(target, ips, port, request.user), ips=ips, scanned_port=port)
        return render(request, self.template_name, context)


class ApproveHostView(LoginRequiredMixin, View):
    """
    Approve the new pending keys of a host; mismatches and conflicts are left for a separate decision.
    """
    def post(self, request, model, pk):
        host = _get_host(request, model, pk)
        result = _post_action(request, lambda: actions.approve_host(host, request.user),
                              lambda r: f'Approved {len(r[1])} key(s) of {host}')
        if result:
            groups, _approved, errors = result
            for key, error in errors:
                messages.error(request, f'{key.key_type}: {error}')
            left = len(groups['mismatch']) + len(groups['conflict'])
            if left:
                messages.warning(request, f'{left} pending key(s) left: they conflict with an active key '
                                          'or another pending key; compare and approve them separately.')
        return _redirect_back(request, host.get_absolute_url())


class ReplaceHardwareView(LoginRequiredMixin, View):
    """
    RMA or re-install: revoke the host's active keys, then fetch the new ones.
    """
    def post(self, request, model, pk):
        host = _get_host(request, model, pk)
        revoked = _post_action(request, lambda: actions.replace_hardware(host, request.user),
                               lambda keys: f'Revoked {len(keys)} key(s) of {host}')
        if revoked is not None and actions.can_fetch(request.user):
            _fetch_and_report(request, host)
        return redirect(host.get_absolute_url())


#
# Exports and reports
#

def text_response(request, content, filename):
    etag = '"' + hashlib.sha256(content.encode()).hexdigest()[:32] + '"'
    if etag in (request.headers.get('If-None-Match') or ''):
        return HttpResponseNotModified()
    response = HttpResponse(content, content_type='text/plain; charset=utf-8')
    response['ETag'] = etag
    if request.GET.get('download'):
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response


def filtered_keys(request):
    queryset = HostKey.objects.restrict(request.user, 'view')
    params = request.GET.copy()
    for option in ('include', 'hashed', 'revoked', 'vips', 'weak_keys', 'download'):
        params.pop(option, None)
    return filtersets.HostKeyFilterSet(params, queryset).qs


def _flag(request, name, default):
    value = request.GET.get(name, '').lower()
    return default if not value else value in ('1', 'true', 'yes', 'on')


def weak_keys_option(request):
    value = request.GET.get('weak_keys') or exports._config('export_weak_keys')
    return value if value in exports.WEAK_KEY_CHOICES else 'fallback'


def export_options(request):
    """
    include=both|names|ips, hashed=1, revoked=0 and vips=0 (for Paramiko-based clients),
    weak_keys=fallback|all|none.
    """
    include = request.GET.get('include') or exports._config('known_hosts_include')
    if include not in exports.INCLUDE_CHOICES:
        include = 'both'
    return {'include': include, 'hashed': _flag(request, 'hashed', False), 'revoked': _flag(request, 'revoked', True),
            'vips': _flag(request, 'vips', True), 'weak_keys': weak_keys_option(request)}


class KnownHostsView(LoginRequiredMixin, View):
    """
    known_hosts for all keys matching the key list filters (?site=…&role=…&host_tag=…),
    with ?include=both|names|ips, ?hashed=1, ?revoked=0 and ?download=1.
    """
    def get(self, request):
        content = exports.known_hosts(filtered_keys(request), **export_options(request))
        return text_response(request, content, 'known_hosts')


class SSHFPView(LoginRequiredMixin, View):
    """
    SSHFP records of the active keys, as a zone file snippet.
    """
    def get(self, request):
        return text_response(request, exports.sshfp_zone(filtered_keys(request), weak_keys_option(request)),
                             'sshfp.zone')


class FetchSelected(ObjectAction):
    """
    "Fetch selected" under a report list: posts the checked rows (or "select all") to BulkFetchView.
    """
    name = 'fetch_selected'
    label = _('Fetch selected')
    multi = True

    @classmethod
    def render(cls, context, model, **kwargs):
        if not context.get('can_fetch'):
            return ''
        request = context['request']
        url = reverse('plugins:netbox_ssh_fingerprint:report_hosts_fetch', kwargs=request.resolver_match.kwargs)
        if request.GET:
            url += f'?{urlencode(request.GET, doseq=True)}'
        return format_html(
            '<button type="submit" formaction="{}" class="btn btn-primary">'
            '<i class="mdi mdi-key-chain"></i> {}</button>', url, cls.label,
        )


class HostReportListView(generic.ObjectListView):
    """
    The regular NetBox device or VM table, limited to the hosts of one report section, with all the
    usual filters, pagination and export.
    """
    template_name = 'netbox_ssh_fingerprint/host_report_list.html'
    actions = (BulkExport, FetchSelected)

    def dispatch(self, request, *args, model=None, kind=None, **kwargs):
        if model == 'hosts' and kind in reports.HOST_KINDS:
            return redirect(self.tabs(request, kind)[0]['url'])
        config = reports.host_list_config(model)
        if config is None or kind not in reports.HOST_KINDS:
            raise Http404
        self.kind = kind
        self.model_label = config['label']
        self.queryset = reports.host_kind_queryset(config['model'], kind, request.GET.get('algorithm'), request.GET)
        self.filterset = config['filterset']
        self.filterset_form = config['filterset_form']
        self.table = config['table']
        return super().dispatch(request, *args, **kwargs)

    def get_extra_context(self, request):
        title = reports.HOST_KINDS[self.kind]
        if self.kind == 'run':
            title = reports.run_title(request.GET.get('run'), request.GET.get('category'))
        if request.GET.get('algorithm'):
            title += f': {request.GET["algorithm"]}'
        if self.kind == 'without-key' and request.GET.get('reason') in reports.WITHOUT_KEY_REASONS:
            title += f': {reports.WITHOUT_KEY_REASONS[request.GET["reason"]][0]}'
        return {'report_title': f'{self.model_label} {title}', 'can_fetch': actions.can_fetch(request.user),
                'tabs': self.tabs(request, self.kind)}

    @staticmethod
    def tabs(request, kind):
        """
        Devices and VMs of the section with their counts, for the tabs; devices first unless there are
        only VMs (where the neutral "hosts" link goes). Filters are left out: they differ per model.
        """
        params = {k: v for k, v in request.GET.items() if k in ('algorithm', 'run', 'category', 'reason')}
        tabs = []
        for name in ('devices', 'virtual-machines'):
            config = reports.host_list_config(name)
            count = reports.host_kind_queryset(config['model'], kind, params.get('algorithm'), params) \
                .restrict(request.user, 'view').count()
            url = reverse('plugins:netbox_ssh_fingerprint:report_hosts', args=[name, kind])
            tabs.append({'name': name, 'label': config['label'], 'count': count,
                         'url': f'{url}?{urlencode(params)}' if params else url})
        if not tabs[0]['count'] and tabs[1]['count']:
            return [tabs[1], tabs[0]]
        return tabs


class BulkFetchView(LoginRequiredMixin, View):
    """
    "Fetch these hosts" / "Fetch selected" on a report list: queue one background job for the hosts the
    list shows (with its filters), or only the checked ones, and go to the job.
    """
    def post(self, request, model, kind):
        config = reports.host_list_config(model)
        if config is None or kind not in reports.HOST_KINDS:
            raise Http404
        queryset = reports.host_kind_queryset(config['model'], kind, request.GET.get('algorithm'), request.GET)
        queryset = queryset.restrict(request.user, 'view')
        queryset = config['filterset'](request.GET, queryset, request=request).qs
        if not request.POST.get('_all') and 'pk' in request.POST:
            queryset = queryset.filter(pk__in=[pk for pk in request.POST.getlist('pk') if pk.isdigit()])
        hosts = list(queryset)
        back = f'{reverse("plugins:netbox_ssh_fingerprint:report_hosts", args=[model, kind])}?{request.GET.urlencode()}'
        if not hosts:
            messages.warning(request, 'No hosts to fetch.')
            return redirect(back)
        try:
            job = actions.enqueue_bulk_fetch(hosts, request.user, f'{config["label"]} {reports.HOST_KINDS[kind]}')
        except PermissionDenied as e:
            messages.error(request, str(e))
            return redirect(back)
        messages.success(request, f'Fetching {len(hosts)} host(s) in the background.')
        return redirect(job.get_absolute_url())


class DuplicatesView(LoginRequiredMixin, View):
    """
    Keys found on more than one host, one block per fingerprint, with the shared actions.
    """
    def get(self, request):
        if not request.user.has_perm('netbox_ssh_fingerprint.view_hostkey'):
            raise PermissionDenied
        show_all = request.GET.get('show') == 'all'
        return render(request, 'netbox_ssh_fingerprint/duplicates.html', {
            'groups': reports.duplicate_groups(request.user, open_only=not show_all),
            'show_all': show_all,
            'can_change': request.user.has_perm('netbox_ssh_fingerprint.change_hostkey'),
            'can_approve': request.user.has_perm('netbox_ssh_fingerprint.approve_hostkey'),
        })


class ReportView(LoginRequiredMixin, View):
    def get(self, request):
        if not request.user.has_perm('netbox_ssh_fingerprint.view_hostkey'):
            raise PermissionDenied
        user = request.user
        stale_days, never_seen, stale_count, stale = reports.stale_keys(user)
        mismatch_count, mismatch_list = reports.mismatches(user)
        weak_count, weak_types, weak_list = reports.weak_keys(user)
        dup_count, dup_rows = reports.duplicates(user)
        return render(request, 'netbox_ssh_fingerprint/report.html', {
            'without_key': reports.hosts_without_key(user),
            'stale_days': stale_days, 'never_seen': never_seen, 'stale_count': stale_count, 'stale': stale,
            'mismatch_count': mismatch_count, 'mismatches': mismatch_list,
            'weak_count': weak_count, 'weak_types': weak_types, 'weak_keys': weak_list,
            'dup_count': dup_count, 'duplicates': dup_rows,
            'alg': reports.algorithms(user),
            'charts': reports.charts(user),
        })


def metrics_view(request):
    """
    Prometheus metrics of all hosts (counts only), open like NetBox's /metrics unless metrics_token is set.
    """
    from netbox.plugins import get_plugin_config
    if not get_plugin_config('netbox_ssh_fingerprint', 'metrics_enabled'):
        raise Http404
    token = get_plugin_config('netbox_ssh_fingerprint', 'metrics_token')
    if token and request.headers.get('Authorization') != f'Bearer {token}':
        return HttpResponse('metrics_token required', status=403, content_type='text/plain')
    try:
        from . import metrics
        content, content_type = metrics.render_all()
    except ImportError:
        return HttpResponse('prometheus_client is not installed', status=501, content_type='text/plain')
    return HttpResponse(content, content_type=content_type)


class ScanRunsView(LoginRequiredMixin, View):
    """
    The scheduled rescan (interval, next and last run) and the latest rescans and bulk fetches with
    their totals; the log of each run is on its NetBox job page.
    """
    def get(self, request):
        from core.choices import JobStatusChoices
        from core.models import Job
        from django.db.models import Q
        from django.db.models.fields.json import KeyTransform
        from netbox.plugins import get_plugin_config
        from .jobs import RescanJob, repair_rescan

        if not request.user.has_perm('netbox_ssh_fingerprint.view_hostkey'):
            raise PermissionDenied
        repair_rescan()
        rescan = RescanJob.Meta.name
        runs_q = (Q(name__startswith=rescan) | Q(name__startswith='Fetch SSH host keys:')
                  | Q(name='Fetch SSH host keys (bulk)'))
        keys = ('hosts', 'reachable', 'unreachable', 'new_active', 'new_pending', 'mismatched',
                'signature_invalid', 'revoked_seen', 'failed')
        runs = list(Job.objects.filter(runs_q).defer('log_entries', 'data').annotate(
            **{f't_{k}': KeyTransform(k, 'data') for k in (*keys, 'problem_hosts', 'problem_keys')}
        ).select_related('user').order_by('-created')[:50])
        hosts_url = reverse('plugins:netbox_ssh_fingerprint:report_hosts', args=['hosts', 'run'])
        keys_url = reverse('plugins:netbox_ssh_fingerprint:hostkey_list')
        for job in runs:
            job.totals = {k: getattr(job, f't_{k}') for k in keys}
            # New, mismatched and revoked go to the keys, the rest to the hosts the run recorded
            # (runs before this was recorded have no links)
            job.links = {category: f'{hosts_url}?{urlencode({"run": job.pk, "category": category})}'
                         for category in (job.t_problem_hosts or {})}
            for category in (job.t_problem_keys or {}):
                job.links[category] = f'{keys_url}?{urlencode({"run": job.pk, "run_category": category})}'
        rescans = Job.objects.filter(name=rescan)
        return render(request, 'netbox_ssh_fingerprint/scan_runs.html', {
            'interval_hours': get_plugin_config('netbox_ssh_fingerprint', 'rescan_interval_hours'),
            'rescan_user': get_plugin_config('netbox_ssh_fingerprint', 'rescan_user'),
            'scan_workers': get_plugin_config('netbox_ssh_fingerprint', 'scan_workers'),
            'next_run': rescans.filter(status__in=JobStatusChoices.ENQUEUED_STATE_CHOICES)
                               .order_by('scheduled').first(),
            # Not a lost run, which never started
            'last_run': next((j for j in runs if j.name == rescan and j.completed and j.started), None),
            'runs': runs,
        })
