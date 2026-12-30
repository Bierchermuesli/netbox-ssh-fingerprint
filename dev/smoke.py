# End-to-end checks against the seeded demo, run inside the NetBox container:
#   docker compose exec netbox sh -c '/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell < /demo/smoke.py'
# Scans the SSH containers of the dev setup. Runs in a transaction that is rolled back at the end.
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.test import Client

from dcim.models import Device
from netbox.context import current_request
from users.models import ObjectPermission, Token
from core.models import ObjectType
from virtualization.models import VirtualMachine

from netbox_ssh_fingerprint import actions, importer, reports
from netbox_ssh_fingerprint.models import WEAK_Q, EndpointScan, HostKey
from netbox_ssh_fingerprint.scan import scan_host

settings.ALLOWED_HOSTS = [*settings.ALLOWED_HOSTS, 'testserver']
User = get_user_model()


class Rollback(Exception):
    pass


failed = False


def check(cond, msg):
    global failed
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        failed = True


def statuses(host):
    return sorted(f'{k.key_type}:{k.status}' for k in host.ssh_host_keys.filter(endpoint='host'))


try:
    with transaction.atomic():
        admin = User.objects.get(username='admin')

        # Scan: a planned host gets its keys accepted, an active host's keys wait for approval
        lab = Device.objects.get(name='lab-ssh-10')
        lab.ssh_host_keys.all().delete()
        out = scan_host(lab)[0]
        check(out.reachable and len(out.new_active) == 3, f'planned lab-ssh-10: 3 keys auto-accepted ({statuses(lab)})')
        scan = EndpointScan.objects.get(device=lab, endpoint='host')
        check(scan.pq_ready and 'OpenSSH_10' in scan.banner, f'lab-ssh-10 scan PQ ready ({scan.banner})')
        out = scan_host(lab)[0]
        check(len(out.matched) == 3 and not out.new_pending, 'rescan matches the stored keys')

        old = Device.objects.get(name='lab-ssh-7')
        old.ssh_host_keys.all().delete()
        old.status = 'active'
        old.save()
        out = scan_host(old)[0]
        check(len(out.new_pending) == 3 and not out.new_active, f'active lab-ssh-7: keys pending ({statuses(old)})')
        scan = EndpointScan.objects.get(device=old, endpoint='host')
        check(not scan.pq_ready and 'kex:diffie-hellman-group14-sha1' in scan.weak_algorithms,
              f'lab-ssh-7: no PQ, weak group14-sha1 ({len(scan.weak_algorithms)} weak)')

        # Approve one key, then a changed key on the host shows up as mismatch
        key = old.ssh_host_keys.get(key_type='ssh-ed25519')
        key, replaced = actions.approve(key, admin)
        check(key.status == 'active' and not replaced, 'approve activates the pending key')
        other = HostKey.objects.filter(device=lab, key_type='ssh-ed25519').first()
        HostKey.objects.filter(pk=key.pk).update(public_key=other.public_key, fingerprint_sha256=other.fingerprint_sha256)
        out = scan_host(old)[0]
        check(len(out.mismatched) == 1 and out.mismatched[0].key_type == 'ssh-ed25519',
              'changed host key is reported as mismatch')
        from extras.models import JournalEntry

        def journal_of(host, kind):
            return JournalEntry.objects.filter(assigned_object_id=host.pk, kind=kind,
                                               assigned_object_type__model=host._meta.model_name).count()
        scan_host(old)
        check(journal_of(old, 'warning') == 1, f'mismatch journaled on the host once ({journal_of(old, "warning")})')
        new = out.mismatched[0]
        new, replaced = actions.approve(new, admin)
        check(new.status == 'active' and len(replaced) == 1 and replaced[0].status == 'revoked',
              'approving the new key revokes the old one')

        # Replace hardware: all active keys revoked
        revoked = actions.replace_hardware(lab, admin)
        check(len(revoked) == 3 and not lab.ssh_host_keys.filter(status='active').exists(),
              'hardware replaced: active keys revoked')
        out = scan_host(lab)
        scan_host(lab)
        check(sum(len(o.revoked_seen) for o in out) == 3 and journal_of(lab, 'danger') == 3,
              f'revoked keys presented again: journaled once each ({journal_of(lab, "danger")})')

        # Validation rules
        clone = HostKey.objects.filter(device=Device.objects.get(name='srv-bern-01'), key_type='ssh-ed25519').first()
        dup = HostKey(device=Device.objects.get(name='srv-zh-01'), public_key=clone.public_key, status='active')
        try:
            dup.full_clean()
            check(False, 'unshared duplicate key is rejected')
        except ValidationError as e:
            check('shared' in e.message_dict, 'unshared duplicate key is rejected')
        try:
            HostKey(virtual_machine=VirtualMachine.objects.first(), endpoint='oob', public_key=clone.public_key).full_clean()
            check(False, 'VM cannot have an OOB key')
        except ValidationError as e:
            check('endpoint' in e.message_dict, 'VM cannot have an OOB key')
        try:
            HostKey(device=lab, public_key='ssh-ed25519 AAAAnotakey').full_clean()
            check(False, 'invalid key is rejected')
        except ValidationError as e:
            check('public_key' in e.message_dict, 'invalid key is rejected')
        swapped = HostKey.objects.filter(status='active').exclude(fingerprint_sha256=clone.fingerprint_sha256).first()
        for field, value in (('public_key', clone.public_key), ('device', lab), ('endpoint', 'oob')):
            setattr(swapped, field, value)
            try:
                swapped.full_clean()
                check(False, f'active key: {field} cannot be changed')
            except ValidationError:
                check(True, f'active key: {field} cannot be changed')
            swapped.refresh_from_db()

        # Pages
        c = Client()
        c.force_login(admin)
        for url, needle in (
            ('/plugins/ssh-fingerprint/host-keys/', 'known_hosts'),
            (HostKey.objects.filter(status='active').first().get_absolute_url(), 'SSHFP'),
            ('/plugins/ssh-fingerprint/host-keys/add/', 'Public key'),
            ('/plugins/ssh-fingerprint/report/', 'Post-quantum readiness'),
            (old.get_absolute_url(), 'SSH Host Keys'),
            (VirtualMachine.objects.get(name='vm-app-01').get_absolute_url(), 'SSH Host Keys'),
        ):
            r = c.get(url)
            body = r.content.decode()
            check(r.status_code == 200 and needle in body, f'GET {url} (status {r.status_code})')
        r = c.get(old.get_absolute_url())
        check('no PQ KEX' in r.content.decode() and 'Fetch' in r.content.decode() and 'target="_blank">known_hosts' not in r.content.decode(),
              'device card shows PQ badge and fetch button')
        r = c.get('/plugins/ssh-fingerprint/host-keys/?status=pending')
        check('title="Compare and approve"' in r.content.decode(), 'pending status links to the key to approve it')
        r = c.get('/plugins/ssh-fingerprint/report/')
        body = r.content.decode()
        check('srv-bern-03' in body and 'vm-clone-01' in body and 'srv-nokey-01' in body,
              'report lists mismatch, clones and hosts without key')
        check('ap-thun-01' not in body, 'report skips access points (out of scope)')
        check(body.count('<svg viewBox') == 3 and 'post-quantum' in body, 'report shows three charts')
        check('no scan result' in body, 'report charts count endpoints without a scan result')
        from netbox_ssh_fingerprint.reports import hosts_without_key, without_key
        reasons = {r for _, _, _, rs in hosts_without_key(admin) for r, _, _, _ in rs}
        nokey_reason = without_key(Device.objects.filter(name='srv-nokey-01'), Device).get().ssh_reason
        r = c.get('/plugins/ssh-fingerprint/report/devices/without-key/?reason=' + nokey_reason)
        other = 'pending' if nokey_reason != 'pending' else 'unreachable'
        r2 = c.get('/plugins/ssh-fingerprint/report/devices/without-key/?reason=' + other)
        check('without approved key' in body and nokey_reason in reasons and 'srv-nokey-01' in r.content.decode()
              and 'srv-nokey-01' not in r2.content.decode(),
              f'hosts without approved key, split by reason ({sorted(reasons)}, srv-nokey-01: {nokey_reason})')
        ssh1 = EndpointScan(banner='SSH-1.99-Cisco-1.25', kex=['diffie-hellman-group14-sha1'])
        ssh1.update_assessment()
        check(ssh1.weak_algorithms[0] == 'protocol:SSH-1', f'SSH-1 next to SSH-2 is weak ({ssh1.weak_algorithms})')

        # Report drill-down: NetBox lists with filters, pagination and export
        for url, present, absent in (
            ('/plugins/ssh-fingerprint/report/devices/without-key/', 'srv-nokey-01', 'ap-thun-01'),
            ('/plugins/ssh-fingerprint/report/devices/without-key/', 'srv-nokey-02', 'sw-stack-a2'),
            ('/plugins/ssh-fingerprint/report/devices/no-pq/', 'sw-thun-01', 'srv-bern-01<'),
            ('/plugins/ssh-fingerprint/report/devices/unreachable/', 'sw-thun-05', 'sw-thun-01<'),
            ('/plugins/ssh-fingerprint/report/devices/unreachable-known/', 'sw-thun-05', 'sw-thun-01<'),
            ('/plugins/ssh-fingerprint/report/devices/weak-algorithms/?algorithm=kex:diffie-hellman-group1-sha1',
             'sw-thun-01', 'sw-bern-01<'),
            ('/plugins/ssh-fingerprint/report/virtual-machines/no-pq/', 'vm-clone-01', 'vm-app-01<'),
            ('/plugins/ssh-fingerprint/host-keys/?mismatch=true', 'srv-bern-03', 'srv-bern-01<'),
            ('/plugins/ssh-fingerprint/host-keys/?duplicate=true', 'vm-clone-02', 'fw-bern-a<'),
            ('/plugins/ssh-fingerprint/host-keys/?never_seen=true', 'vm-app-07', 'srv-bern-01<'),
        ):
            r = c.get(url)
            body = r.content.decode()
            check(r.status_code == 200 and present in body and absent not in body, f'GET {url} ({r.status_code})')
        clone = HostKey.objects.filter(virtual_machine__name='vm-clone-01').first()
        body = c.get(clone.get_absolute_url()).content.decode()
        fw = HostKey.objects.get(device__name='fw-bern-a')
        fw_body = c.get(fw.get_absolute_url()).content.decode()
        check('likely a cloned image' in body and 'vm-clone-02' in body
              and 'Shared key, also on' in fw_body and 'fw-bern-b' in fw_body,
              'key page lists the other hosts with the same key (clone warning, shared info)')
        body = c.get('/plugins/ssh-fingerprint/host-keys/').content.decode()
        check('Duplicates <span' in body, 'key list has a Duplicates quick filter')

        # Mismatch: explained on the key page and marked on the host card
        mm = HostKey.objects.get(device__name='srv-bern-03', status='pending', key_type='ssh-ed25519')
        current = HostKey.objects.get(device__name='srv-bern-03', status='active', key_type='ssh-ed25519')
        body = c.get(mm.get_absolute_url()).content.decode()
        active_body = c.get(current.get_absolute_url()).content.decode()
        card = c.get(mm.device.get_absolute_url()).content.decode()
        check('Mismatch:' in body and current.fingerprint_sha256 in body and 'Challenged:' in active_body
              and '>mismatch</span>' in card and '>challenged</span>' in card,
              'mismatch: compared on the key page, marked on the card')

        # Same key on two new hosts (HA pair): mark shared and approve in one step
        pair_key = 'AAAAC3NzaC1lZDI1NTE5AAAAIHX3rgPNqLbv2i0SQNCXfx3PLApFts7iij5r78vIMjWW'
        pair = []
        for name in ('ha-a', 'ha-b'):
            host = Device.objects.create(name=name, site=lab.site, role=lab.role, device_type=lab.device_type)
            pair.append(HostKey.objects.create(device=host, key_type='ssh-ed25519', public_key=pair_key,
                                               status='pending', source='scan'))
        body = c.get(pair[0].get_absolute_url()).content.decode()
        check('Approve as shared on 2 hosts' in body and 'Mark as shared on all 2 hosts' in body,
              'pending pair shows mark shared and approve as shared')
        dup = c.get('/plugins/ssh-fingerprint/duplicates/').content.decode()
        block = dup[dup.index(pair[0].fingerprint_sha256):] if pair[0].fingerprint_sha256 in dup else ''
        check('ha-a' in block and 'ha-b' in block and 'Approve as shared on 2 hosts' in block,
              'duplicates page groups the pair under its fingerprint with the actions')
        r = c.post(f'/plugins/ssh-fingerprint/host-keys/{pair[0].pk}/approve-shared/',
                   {'return_url': '/plugins/ssh-fingerprint/duplicates/'})
        states = sorted((k.status, k.shared) for k in HostKey.objects.filter(pk__in=[k.pk for k in pair]))
        check(r.status_code == 302 and r['Location'] == '/plugins/ssh-fingerprint/duplicates/'
              and states == [('active', True), ('active', True)],
              f'approve as shared: both active and shared, back to the duplicates page ({states})')
        # One side already active: mark as shared and approve the pending one
        from cryptography.hazmat.primitives import serialization as _ser
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed
        half_key = _ed.Ed25519PrivateKey.generate().public_key().public_bytes(
            _ser.Encoding.OpenSSH, _ser.PublicFormat.OpenSSH).decode()
        half = [HostKey.objects.create(device=Device.objects.create(
            name=name, site=lab.site, role=lab.role, device_type=lab.device_type),
            public_key=half_key, status=status, source='scan') for name, status in (('ha-c', 'active'), ('ha-d', 'pending'))]
        body = c.get(half[1].get_absolute_url()).content.decode()
        r = c.post(f'/plugins/ssh-fingerprint/host-keys/{half[1].pk}/approve-shared/')
        states = sorted((k.status, k.shared) for k in HostKey.objects.filter(pk__in=[k.pk for k in half]))
        check('Mark as shared, approve on the pending host' in body and states == [('active', True), ('active', True)],
              f'approve as shared with one side already active ({states})')
        dup = c.get('/plugins/ssh-fingerprint/duplicates/').content.decode()
        dup_all = c.get('/plugins/ssh-fingerprint/duplicates/?show=all').content.decode()
        check(pair[0].fingerprint_sha256 not in dup and pair[0].fingerprint_sha256 in dup_all,
              'shared pair leaves the open duplicates, stays under all')
        # First fetch of a new host: approve all new keys in one step, the mismatch stays pending
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519 as ed, rsa

        def openssh(private):
            return private.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()

        fresh = Device.objects.create(name='fresh-01', site=lab.site, role=lab.role, device_type=lab.device_type)
        new_keys = [HostKey.objects.create(device=fresh, public_key=openssh(k), status='pending', source='scan')
                    for k in (ed.Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1()),
                              rsa.generate_private_key(public_exponent=65537, key_size=2048))]
        HostKey.objects.create(device=fresh, endpoint='oob', public_key=openssh(ed.Ed25519PrivateKey.generate()),
                               status='active', source='import')
        oob_new = HostKey.objects.create(device=fresh, endpoint='oob', status='pending', source='scan',
                                         public_key=openssh(ed.Ed25519PrivateKey.generate()))
        card = c.get(fresh.get_absolute_url()).content.decode()
        page = c.get(new_keys[0].get_absolute_url()).content.decode()
        check('Approve 3 new keys' in card and 'Approve 3 new keys' in page and 'Keys of this host' in page
              and new_keys[1].fingerprint_sha256 in page and 'compare and approve separately' in page,
              'host card and key page offer approving the 3 new keys, the mismatch listed apart')
        r = c.post(f'/plugins/ssh-fingerprint/approve/device/{fresh.pk}/',
                   {'return_url': new_keys[0].get_absolute_url()})
        states = {k.pk: k.status for k in HostKey.objects.filter(device=fresh)}
        check(r.status_code == 302 and r['Location'] == new_keys[0].get_absolute_url()
              and all(states[k.pk] == 'active' for k in new_keys) and states[oob_new.pk] == 'pending',
              f'approve new keys of a host: 3 active, the OOB mismatch still pending ({states})')

        # Chart legends link to the lists
        report = c.get('/plugins/ssh-fingerprint/report/').content.decode()
        pq_list = c.get('/plugins/ssh-fingerprint/report/devices/kex/?algorithm=post-quantum').content.decode()
        sw_list = c.get('/plugins/ssh-fingerprint/report/devices/software/?algorithm=OpenSSH+7.5').content.decode()
        r = c.get('/plugins/ssh-fingerprint/report/hosts/kex/?algorithm=post-quantum')
        check(r.status_code == 302 and r['Location'].startswith('/plugins/ssh-fingerprint/report/devices/kex/?')
              and 'Virtual machines' in pq_list and 'btn-group' in pq_list,
              f'legend "hosts" link goes to the devices, with a tab for the VMs ({r.status_code})')
        check('/report/hosts/software/?algorithm=' in report and 'key_type=ssh-ed25519' in report
              and 'lab-ssh-10' in pq_list and 'lab-ssh-7' not in pq_list
              and 'lab-ssh-7' in sw_list and 'lab-ssh-10' not in sw_list,
              'chart legends link to key and host lists (kex, software)')
        r = c.get('/plugins/ssh-fingerprint/report/devices/no-pq/?export=table')
        check(r.status_code == 200 and 'sw-thun-01' in r.content.decode(), 'report host list exports CSV')
        r = c.get('/plugins/ssh-fingerprint/host-keys/')
        check('Pending <span' in r.content.decode() and 'Mismatches <span' in r.content.decode(),
              'key list shows quick filters')
        r = c.get(Device.objects.get(name='ap-thun-01').get_absolute_url())
        check(r.status_code == 200 and 'SSH Host Keys' not in r.content.decode(), 'no card on an access point')
        from django.utils import timezone
        EndpointScan.objects.create(device=Device.objects.get(name='ap-thun-01'), address='192.0.2.250',
                                    scanned_at=timezone.now(), reachable=False, error='Connection refused')
        body = c.get('/plugins/ssh-fingerprint/report/devices/unreachable/').content.decode()
        check('ap-thun-01' not in body and 'sw-thun-05' in body,
              'scan-based report lists skip out-of-scope hosts that were scanned anyway')
        never = Device.objects.get(name='srv-nokey-01')
        EndpointScan.objects.create(device=never, address='192.0.2.251', scanned_at=timezone.now(),
                                    reachable=False, error='Connection timed out')
        known = c.get('/plugins/ssh-fingerprint/report/devices/unreachable-known/').content.decode()
        nev = c.get('/plugins/ssh-fingerprint/report/devices/unreachable-never/').content.decode()
        report = c.get('/plugins/ssh-fingerprint/report/').content.decode()
        check('srv-nokey-01' in nev and 'srv-nokey-01' not in known and 'sw-thun-05' not in nev
              and 'never reached' in report and 'had SSH' in report,
              'unreachable split: had SSH (keys recorded) vs never reached')
        EndpointScan.objects.filter(device=never).delete()
        from dcim.models import Platform
        from netbox_ssh_fingerprint.scope import in_scope
        nokey = Device.objects.get(name='srv-nokey-01')
        Device.objects.filter(pk=nokey.pk).update(platform=Platform.objects.create(name='Windows', slug='windows'))
        nokey.refresh_from_db()
        body = c.get('/plugins/ssh-fingerprint/report/devices/without-key/').content.decode()
        check(not in_scope(nokey) and 'srv-nokey-01' not in body and in_scope(lab),
              'platforms_exclude: a Windows server is out of scope, hosts without platform stay in')
        Device.objects.filter(pk=nokey.pk).update(platform=None)
        from dcim.models import DeviceRole
        from django.core.exceptions import ImproperlyConfigured
        from netbox_ssh_fingerprint.scope import check_settings
        switch_role = DeviceRole.objects.get(slug='switch')
        soho = DeviceRole.objects.create(name='SOHO switch', slug='soho-switch', parent=switch_role)
        managed = DeviceRole.objects.create(name='Core switch', slug='core-switch', parent=switch_role)
        plugin_config = settings.PLUGINS_CONFIG['netbox_ssh_fingerprint']
        plugin_config['device_roles_exclude'] = ['soho-switch']
        sw = Device.objects.filter(role=switch_role).first()
        try:
            in_child = Device(name='x', role=managed, site=sw.site, device_type=sw.device_type)
            in_soho = Device(name='y', role=soho, site=sw.site, device_type=sw.device_type)
            Device.objects.filter(pk=sw.pk).update(role=soho)
            listed = sw in Device.objects.filter(reports.scope_filter(Device))
            check(in_scope(in_child) and not in_scope(in_soho) and not listed,
                  'roles include their children; an excluded child role wins')
        finally:
            plugin_config['device_roles_exclude'] = []
            Device.objects.filter(pk=sw.pk).update(role=switch_role)
        from extras.models import Tag
        no_ssh = Tag.objects.get_or_create(name='no-ssh', slug='no-ssh')[0]
        nokey.tags.add(no_ssh)
        body = c.get('/plugins/ssh-fingerprint/report/devices/without-key/').content.decode()
        listed = Device.objects.filter(reports.scope_filter(Device), pk=nokey.pk).exists()
        check(not in_scope(nokey) and not listed and 'srv-nokey-01' not in body,
              'tags_exclude: a host tagged no-ssh is out of scope')
        nokey.tags.remove(no_ssh)
        nokey.refresh_from_db()
        Device.objects.filter(pk=nokey.pk).update(status='offline')
        nokey.refresh_from_db()
        listed = Device.objects.filter(reports.scope_filter(Device), pk=nokey.pk).exists()
        check(not in_scope(nokey) and not listed, 'statuses_exclude: an offline host is out of scope (default)')
        Device.objects.filter(pk=nokey.pk).update(status='active')
        nokey.refresh_from_db()
        # A host taken out of scope keeps its keys, but leaves the problem lists
        from netbox_ssh_fingerprint import filtersets
        problem = reports.mismatches(admin)[1][0] if reports.mismatches(admin)[0] else None
        if problem is not None and problem.device_id:
            before = reports.mismatches(admin)[0]
            kept = HostKey.objects.filter(device=problem.device_id).count()
            Device.objects.filter(pk=problem.device_id).update(status='offline')
            listed = filtersets.HostKeyFilterSet({'mismatch': 'true'}, HostKey.objects.all()).qs
            check(reports.mismatches(admin)[0] < before and problem not in listed
                  and HostKey.objects.filter(device=problem.device_id).count() == kept,
                  'a host out of scope keeps its keys but leaves the mismatches')
            Device.objects.filter(pk=problem.device_id).update(status='active')
        else:
            check(False, 'a mismatch to test the scope of the problem lists')
        vendor =sw.device_type.manufacturer.slug
        plugin_config['manufacturers_exclude'] = [vendor]
        try:
            listed = Device.objects.filter(reports.scope_filter(Device), pk=sw.pk).exists()
            check(not in_scope(sw) and not listed and in_scope(nokey) is (nokey.device_type.manufacturer.slug != vendor),
                  f'manufacturers_exclude: devices of {vendor} are out of scope')
        finally:
            plugin_config['manufacturers_exclude'] = []
        plugin_config['manufacturers_include'] = [vendor]
        try:
            check(in_scope(sw) and Device.objects.filter(reports.scope_filter(Device), pk=sw.pk).exists()
                  and not Device.objects.filter(reports.scope_filter(Device)).exclude(
                      device_type__manufacturer__slug=vendor).exists(),
                  'manufacturers_include: only devices of the listed manufacturers')
        finally:
            plugin_config['manufacturers_include'] = []
        try:
            check_settings({'device_roles': ['server']})
            check(False, 'old setting name device_roles is rejected')
        except ImproperlyConfigured as e:
            check('device_roles_include' in str(e), 'old setting name device_roles is rejected')

        # UI fetch runs in the request and returns to the host page
        r = c.post(f'/plugins/ssh-fingerprint/fetch/device/{old.pk}/', follow=True)
        body = r.content.decode()
        check(r.redirect_chain[-1][0] == old.get_absolute_url() and 'key(s) match' in body,
              f'UI fetch: back on the device page with the result ({r.redirect_chain})')
        r = c.post(f'/plugins/ssh-fingerprint/fetch/device/{Device.objects.get(name="srv-nokey-01").pk}/', follow=True)
        check('not reachable' in r.content.decode(), 'UI fetch: unreachable host reported')

        # Exports
        r = c.get('/plugins/ssh-fingerprint/known-hosts/')
        kh = r.content.decode()
        check('lab-ssh-7,lab-ssh-7.dev.example.net,192.168.250.13 ssh-ed25519 ' in kh, 'known_hosts: names and IP')
        check('@revoked ' in kh, 'known_hosts: revoked keys marked')
        check('[vm-jump-01]:2222' in kh, 'known_hosts: non-standard port')
        check('2001:db8:' in kh, 'known_hosts: IPv6')
        check('srv-bern-01-bmc.oob.example.net' in kh, 'known_hosts: out-of-band endpoint')
        check('sw-stack-a1,stack-bern-a,' in kh, 'known_hosts: stack name on the master')
        vip_lines = [line for line in kh.splitlines() if line.startswith('gw-bern.net.example.net,192.0.2.254 ')]
        core_keys = HostKey.objects.filter(device__name__in=['rt-core-01', 'rt-core-02'], status='active',
                                           endpoint='host').count()
        check(len(vip_lines) == core_keys and core_keys >= 4, f'known_hosts: VRRP VIP with the keys of both routers '
              f'({len(vip_lines)} lines, {core_keys} keys)')
        r2 = c.get('/plugins/ssh-fingerprint/known-hosts/?vips=0&revoked=0')
        check('192.0.2.254' not in r2.content.decode(), 'known_hosts: vips=0 for Paramiko')
        r2 = c.get(Device.objects.get(name='sw-stack-a2').get_absolute_url())
        check('Member of the stack' in r2.content.decode(), 'stack member card points to the master')
        etag = r.headers.get('ETag')
        r = c.get('/plugins/ssh-fingerprint/known-hosts/', HTTP_IF_NONE_MATCH=etag)
        check(r.status_code == 304, 'known_hosts: 304 with matching ETag')
        r = c.get('/plugins/ssh-fingerprint/known-hosts/?include=ips&hashed=1&site=lab')
        lines = r.content.decode().splitlines()
        check(lines and all(line.startswith(('|1|', '@revoked |1|')) for line in lines), 'known_hosts: hashed, site filter')
        r = c.get('/plugins/ssh-fingerprint/known-hosts/?revoked=0')
        check('@revoked' not in r.content.decode() and 'lab-ssh-7' in r.content.decode(), 'known_hosts: revoked=0')
        # Give one host with a weak key a strong one too
        weak_host = HostKey.objects.filter(WEAK_Q, status='active').first()
        HostKey(device=weak_host.device, virtual_machine=weak_host.virtual_machine, endpoint=weak_host.endpoint,
                status='active', public_key=ed.Ed25519PrivateKey.generate().public_key().public_bytes(
                    ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()).save()
        kh = c.get('/plugins/ssh-fingerprint/known-hosts/').content.decode()
        weak_active = list(HostKey.objects.filter(WEAK_Q, status='active'))
        with_strong = [k for k in weak_active if HostKey.objects.filter(
            k.host_filter(), endpoint=k.endpoint, status='active').exclude(WEAK_Q).exists()]
        only_weak = [k for k in weak_active if k not in with_strong]
        kh_all = c.get('/plugins/ssh-fingerprint/known-hosts/?weak_keys=all').content.decode()
        kh_none = c.get('/plugins/ssh-fingerprint/known-hosts/?weak_keys=none').content.decode()
        check(with_strong and all(k.public_key not in kh and k.public_key in kh_all for k in with_strong),
              f'known_hosts: weak key left out where a strong one exists ({len(with_strong)})')
        check(only_weak and all(k.public_key in kh for k in only_weak)
              and all(k.public_key not in kh_none for k in weak_active),
              f'known_hosts: weak key kept where it is the only one ({len(only_weak)}), weak_keys=none drops all')
        r = c.get('/plugins/ssh-fingerprint/sshfp/')
        check('lab-ssh-7.dev.example.net. IN SSHFP 4 2 ' in r.content.decode(), 'SSHFP zone snippet')

        # API
        token = Token(user=admin, version=1)
        token.save()
        api = Client(HTTP_AUTHORIZATION=f'Token {token.token}')
        clones = list(HostKey.objects.filter(virtual_machine__name__startswith='vm-clone').exclude(status='revoked'))
        r = api.post(f'/api/plugins/ssh-fingerprint/host-keys/{clones[0].pk}/mark-shared/')
        check(r.status_code == 200 and all(k.shared for k in HostKey.objects.filter(pk__in=[k.pk for k in clones])),
              f'API mark-shared marks the key on all hosts ({r.status_code})')
        r = api.get('/api/plugins/ssh-fingerprint/host-keys/?weak=true')
        check(r.status_code == 200 and r.json()['count'] > 0, f'API list weak keys ({r.json().get("count")})')
        pending = HostKey.objects.filter(status='pending', device__name='lab-ssh-7').first()
        r = api.post(f'/api/plugins/ssh-fingerprint/host-keys/{pending.pk}/approve/')
        check(r.status_code == 200 and r.json()['status']['value'] == 'active', f'API approve ({r.status_code})')
        r = api.get('/api/plugins/ssh-fingerprint/known-hosts/?site=lab')
        check(r.status_code == 200 and 'lab-ssh-7' in r.content.decode(), 'API known_hosts')
        r = api.get(f'/api/plugins/ssh-fingerprint/scans/?object_type=dcim.device&object_id={old.pk}')
        check(r.status_code == 200 and r.json()[0]['pq_ready'] is False, 'API scans')
        r = api.post('/api/plugins/ssh-fingerprint/fetch/', {'object_type': 'dcim.device', 'object_id': old.pk},
                     content_type='application/json')
        check(r.status_code == 200 and r.json()[0]['reachable'] and r.json()[0]['matched'],
              f'API fetch returns the result ({r.status_code} {r.content[:200]})')
        r = api.post('/api/plugins/ssh-fingerprint/fetch/', {'object_type': 'dcim.device', 'object_id': old.pk,
                     'background': True}, content_type='application/json')
        check(r.status_code == 202 and r.json().get('job_id'), f'API fetch in background queues a job ({r.status_code})')
        r = api.get('/api/schema/')
        check(r.status_code == 200, 'API schema renders')

        # Bulk approve: new keys are approved, mismatches only when asked for
        new_key = HostKey.objects.get(virtual_machine__name='vm-new-01', status='pending')
        mismatch = HostKey.objects.get(device__name='srv-bern-03', status='pending')
        pks = [new_key.pk, mismatch.pk]
        r = c.post('/plugins/ssh-fingerprint/host-keys/approve/', {'pk': pks})
        body = r.content.decode()
        check(r.status_code == 200 and 'Also approve 1 mismatch' in body, f'bulk approve preview ({r.status_code})')
        c.post('/plugins/ssh-fingerprint/host-keys/approve/', {'pk': pks, '_confirm': '1'})
        new_key.refresh_from_db()
        mismatch.refresh_from_db()
        check(new_key.status == 'active' and mismatch.status == 'pending', 'bulk approve skips the mismatch')
        r = api.post('/api/plugins/ssh-fingerprint/host-keys/approve/', {'ids': [mismatch.pk], 'include_mismatches': True},
                     content_type='application/json')
        mismatch.refresh_from_db()
        check(r.status_code == 200 and r.json()['approved'] == [mismatch.pk] and mismatch.status == 'active'
              and HostKey.objects.filter(device__name='srv-bern-03', key_type='ssh-ed25519', status='revoked').exists(),
              f'API bulk approve with mismatches revokes the replaced key ({r.status_code})')

        # Import a known_hosts file
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        def fresh():
            return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()

        thun = Device.objects.get(name='sw-thun-01')
        thun_ip = str(thun.primary_ip4.address.ip)
        sw = Device.objects.get(name='sw-bern-01')
        existing = HostKey.objects.filter(device__name='rt-core-02', status='active').first()
        k1, k2 = fresh(), fresh()
        rsa_sw = HostKey.objects.filter(device__name='sw-bern-02', key_type='ssh-rsa').first()
        known = '\n'.join([
            '# from the old tool',
            f'sw-thun-01 {k1}',
            f'{thun_ip} {k1}',
            f'ghost-01,203.0.113.250 {fresh()}',
            f'|1|abc=|def= {fresh()}',
            f'rt-core-02 {existing.key_type} {existing.public_key}',
            f'sw-bern-01 ssh-rsa {rsa_sw.public_key}',
            f'@revoked srv-zh-02 {k2}',
            'broken line',
        ])
        r = api.post('/api/plugins/ssh-fingerprint/import-known-hosts/', {'data': known, 'dry_run': True},
                     content_type='application/json')
        counts = r.json().get('counts', {})
        check(r.status_code == 200 and counts == {'new': 2, 'mismatch': 1, 'existing': 1, 'unmatched': 1,
                                                  'ambiguous': 0, 'errors': 2},
              f'import dry run counts ({counts})')
        check(not HostKey.objects.filter(device=thun, key_type='ssh-ed25519').exists(), 'dry run imports nothing')
        r = c.post('/plugins/ssh-fingerprint/host-keys/import-known-hosts/', {'data': known, 'status': 'active',
                                                                              '_preview': '1'})
        body = r.content.decode()
        token = body.split('name="token" value="')[1].split('"')[0] if 'name="token"' in body else ''
        check(r.status_code == 200 and 'ghost-01' in body and token, 'import preview lists the unmatched host')
        r = c.post('/plugins/ssh-fingerprint/host-keys/import-known-hosts/', {'token': token, 'status': 'active',
                                                                              '_apply': '1'}, follow=True)
        check(HostKey.objects.filter(device=thun, key_type='ssh-ed25519', status='active', source='import').exists(),
              'import: new key active')
        check(HostKey.objects.filter(device=sw, key_type='ssh-rsa', status='pending', source='import').exists(),
              'import: key differing from the active one is pending')
        check(HostKey.objects.filter(device__name='srv-zh-02', status='revoked', source='import').exists(),
              'import: @revoked line stored as revoked')
        r = api.post('/api/plugins/ssh-fingerprint/import-known-hosts/', {'data': known},
                     content_type='application/json')
        check(r.status_code == 200 and r.json()['counts']['existing'] == 4 and not r.json()['created'],
              f'import is repeatable ({r.json().get("counts")})')

        # A host recorded twice: the name points to the duplicate, the IP to the real one
        Device.objects.create(name='cluster-dup', site=thun.site, role=thun.role, device_type=thun.device_type)
        tricky = '\n'.join([
            f'cluster-dup,{thun_ip} {fresh()}',
            f'cluster-dup,sw-bern-01 {fresh()}',
            'old-box,192.0.2.1 1024 65537 1257876253141684345375719157',
        ])
        r = api.post('/api/plugins/ssh-fingerprint/import-known-hosts/', {'data': tricky, 'dry_run': True},
                     content_type='application/json')
        res = r.json()
        check(res['counts']['ambiguous'] == 1
              and res['ambiguous'][0]['by_pattern'] == {'cluster-dup': ['cluster-dup'], 'sw-bern-01': ['sw-bern-01']},
              f'two names for two hosts are ambiguous, listed per name ({res["ambiguous"]})')
        check(len(res['resolved_by_ip']) == 1 and res['resolved_by_ip'][0]['host'] == 'sw-thun-01'
              and 'cluster-dup' in res['resolved_by_ip'][0]['note'],
              f'the IP decides over a name pointing to another host ({res["resolved_by_ip"]})')
        check(len(res['errors']) == 1 and 'SSH protocol 1' in res['errors'][0]['error']
              and res['errors'][0]['text'].startswith('old-box,192.0.2.1 1024'),
              f'SSH-1 key line is explained ({res["errors"]})')
        r = c.post('/plugins/ssh-fingerprint/host-keys/import-known-hosts/', {'data': tricky, '_preview': '1'})
        body = r.content.decode()
        check(r.status_code == 200 and 'Matches in NetBox' in body and 'decided by IP' in body,
              'import preview shows matches per name and IP decisions')

        # Scan results from outside NetBox (ssh-keyscan output, Ansible playbook)
        from django.utils import timezone
        nokey = Device.objects.get(name='srv-nokey-02')
        r = c.get(nokey.get_absolute_url())
        check(f'ssh-keyscan -T 5 {nokey.primary_ip4.address.ip}' in r.content.decode(),
              'card of a host without key shows the ssh-keyscan command')
        ed = HostKey.objects.filter(status='active', key_type='ssh-ed25519', device__isnull=False,
                                    endpoint='host').exclude(device__name__in=['rt-core-02', 'srv-zh-02']).first()
        before = timezone.now()
        scan = '\n'.join([
            f'# {existing.device.primary_ip4.address.ip}:22 SSH-2.0-OpenSSH_9.6',
            f'{existing.device.primary_ip4.address.ip} {existing.key_type} {existing.public_key}',
            f'{nokey.primary_ip4.address.ip} {fresh()}',
            f'{ed.device.name} {fresh()}',
            f'srv-zh-02 {k2}',
            f'@revoked rt-core-02 {fresh()}',
            f'198.51.100.77 {fresh()}',
        ])
        r = api.post('/api/plugins/ssh-fingerprint/import-known-hosts/', {'data': scan, 'mode': 'scan'},
                     content_type='application/json')
        res = r.json().get('result', {})
        existing.refresh_from_db()
        check(r.status_code == 200 and res.get('refreshed') == 1 and res.get('mismatched') == 1
              and res.get('revoked_seen') == 1 and res.get('new_pending', 0) + res.get('new_active', 0) == 1
              and r.json()['counts']['unmatched'] == 1,
              f'scan results classified ({r.status_code} {r.json()})')
        check(existing.last_seen and existing.last_seen >= before, 'scan results refresh last seen')
        check(HostKey.objects.filter(device=nokey, source='scan').exists()
              and not HostKey.objects.filter(device=nokey, status='active').exists()
              or nokey.status in ('planned', 'staged'),
              'scan results: new key of a host in operation waits for approval')
        check(not HostKey.objects.filter(device__name='rt-core-02', status='revoked', source='scan').exists(),
              'scan results ignore @revoked lines')
        def journaled(host, kind):
            return JournalEntry.objects.filter(assigned_object_id=host.pk, kind=kind,
                                               comments__contains='reported by scan results').count()
        zh = Device.objects.get(name='srv-zh-02')
        check(journaled(ed.device, 'warning') == 1 and journaled(zh, 'danger') == 1,
              'scan results: mismatch and revoked key journaled, with who reported them')
        plugin_config = settings.PLUGINS_CONFIG['netbox_ssh_fingerprint']
        plugin_config['journal_entries'] = False
        try:
            api.post('/api/plugins/ssh-fingerprint/import-known-hosts/',
                     {'data': f'{ed.device.name} {fresh()}', 'mode': 'scan'}, content_type='application/json')
            check(journaled(ed.device, 'warning') == 1, 'journal_entries off: no journal entry')
        finally:
            plugin_config['journal_entries'] = True

        # A user who may add keys but not approve them: new keys must stay pending
        clerk = User.objects.create_user('clerk', password='x')
        perm = ObjectPermission.objects.create(name='hostkeys add', actions=['view', 'add', 'change'])
        perm.object_types.set([ObjectType.objects.get_for_model(HostKey)])
        perm.users.add(clerk)
        ctoken = Token(user=clerk, version=1)
        ctoken.save()
        capi = Client(HTTP_AUTHORIZATION=f'Token {ctoken.token}')
        body = {'device': {'id': Device.objects.get(name='srv-nokey-01').pk},
                'public_key': HostKey.objects.filter(device=lab).first().public_key}
        r = capi.post('/api/plugins/ssh-fingerprint/host-keys/', {**body, 'status': 'active', 'endpoint': 'host'},
                      content_type='application/json')
        check(r.status_code == 400 and 'approve' in r.content.decode(), f'clerk cannot activate ({r.status_code} {r.content[:300]})')
        r = capi.post(f'/api/plugins/ssh-fingerprint/host-keys/{pending.pk}/revoke/')
        check(r.status_code == 200, f'clerk can revoke ({r.status_code})')
        r = capi.post('/api/plugins/ssh-fingerprint/fetch/', {'object_type': 'dcim.device', 'object_id': old.pk},
                      content_type='application/json')
        check(r.status_code == 403, f'clerk cannot fetch ({r.status_code})')

        # Object permissions with constraints: a user who may only handle the keys of one site
        mine = HostKey.objects.filter(status='pending', device__isnull=False).exclude(device__site=lab.site).first()
        site_op = User.objects.create_user('site-op', password='x')
        keys_perm = ObjectPermission.objects.create(
            name='keys of one site', actions=['view', 'add', 'change', 'approve', 'fetch'],
            constraints={'device__site': mine.device.site_id})
        keys_perm.object_types.set([ObjectType.objects.get_for_model(HostKey)])
        keys_perm.users.add(site_op)
        hosts_perm = ObjectPermission.objects.create(name='all hosts', actions=['view'])
        hosts_perm.object_types.set([ObjectType.objects.get_for_model(Device),
                                     ObjectType.objects.get_for_model(VirtualMachine)])
        hosts_perm.users.add(site_op)
        site_op = User.objects.get(pk=site_op.pk)
        other_site = HostKey.objects.filter(device__isnull=False).exclude(device__site=mine.device.site)
        foreign = other_site.filter(status='pending').first()
        foreign_active = other_site.filter(status='active').first()

        def denied(func):
            try:
                func()
            except PermissionDenied:
                return True
            except ValidationError:
                pass
            return False

        check(denied(lambda: actions.approve(foreign, site_op)), 'site user cannot approve keys of another site')
        check(denied(lambda: actions.revoke(foreign_active, site_op)), 'site user cannot revoke keys of another site')
        check(not denied(lambda: actions.approve(mine, site_op)), 'site user can approve keys of their site')
        before = lab.ssh_host_keys.count()
        check(denied(lambda: actions.fetch_now(lab, site_op)) and lab.ssh_host_keys.count() == before,
              'site user cannot fetch a host of another site, nothing recorded')
        plan = importer.plan_import(f'{foreign.device.name} {fresh()}', site_op)
        created, errors = importer.apply_import(plan, 'pending', user=site_op)
        check(not created and len(errors) == 1, f'site user cannot import keys for another site ({errors})')
        check(denied(lambda: importer.apply_observed(plan, user=site_op)),
              'site user cannot record scan results for another site')

        # Host status column and filter on the key list
        r = c.get('/plugins/ssh-fingerprint/host-keys/')
        Device.objects.filter(pk=HostKey.objects.filter(device__isnull=False).first().device_id).update(status='offline')
        offline = HostKey.objects.filter(device__status='offline').count()
        r2 = c.get('/plugins/ssh-fingerprint/host-keys/?host_status=offline&per_page=500')
        rows = r2.content.decode().count('name="pk"')
        check('Host status' in r.content.decode() and r2.status_code == 200 and rows == offline > 0,
              f'key list: host status column and filter ({rows} rows, {offline} keys of offline devices)')

        # Post-quantum host key (ssh-mldsa44-ed25519, OpenSSH 10.6+)
        from netbox_ssh_fingerprint.probe import probe
        from netbox_ssh_fingerprint.scan import record_keys
        pq = probe('192.168.250.14', 22, 5)
        pq_types = sorted(k.key_type for k in pq.keys)
        check('ssh-mldsa44-ed25519' in pq_types and not pq.errors,
              f'probe reads and verifies the ML-DSA hybrid key ({pq.banner}: {pq_types} {pq.errors})')
        pq_host = Device.objects.create(name='pq-host', site=lab.site, role=lab.role, device_type=lab.device_type)
        record_keys(pq_host, 'host', pq.keys)
        mldsa_key = pq_host.ssh_host_keys.get(key_type='ssh-mldsa44-ed25519')
        actions.approve(mldsa_key, admin)
        actions.approve(pq_host.ssh_host_keys.get(key_type='ssh-ed25519'), admin)
        kh = c.get(f'/plugins/ssh-fingerprint/known-hosts/?device_id={pq_host.pk}').content.decode()
        zone = c.get(f'/plugins/ssh-fingerprint/sshfp/?device_id={pq_host.pk}').content.decode()
        check(f'pq-host ssh-mldsa44-ed25519 {mldsa_key.public_key}' in kh and 'SSHFP 4 2' in zone
              and len(zone.splitlines()) == 1,
              f'ML-DSA key in known_hosts, not in SSHFP (no number assigned) ({len(zone.splitlines())} SSHFP)')
        r = c.get('/plugins/ssh-fingerprint/report/')
        check(r.status_code == 200 and 'ML-DSA-44 + Ed25519' in r.content.decode(), 'report counts ML-DSA keys')

        # Bulk fetch from a report list, and the scheduled rescan
        from core.models import Job
        from netbox_ssh_fingerprint import bulk
        from netbox_ssh_fingerprint.jobs import BulkFetchJob, RescanJob
        plugin_config = settings.PLUGINS_CONFIG['netbox_ssh_fingerprint']
        plugin_config['scan_workers'] = 1  # threads would not see this transaction
        r = c.post('/plugins/ssh-fingerprint/report/devices/unreachable/fetch/')
        queued = Job.objects.filter(name__startswith='Fetch SSH host keys: Devices not reachable').first()
        check(r.status_code == 302 and queued and r['Location'] == queued.get_absolute_url(),
              f'report list: fetch these hosts queues a job ({r.status_code})')
        r = c.get('/plugins/ssh-fingerprint/report/devices/unreachable/')
        body = r.content.decode()
        check('Fetch these hosts' in body and 'Fetch selected' in body and 'name="pk"' in body,
              'report list shows the fetch buttons and row checkboxes')
        from django.contrib.messages import get_messages
        unreachable = reports.host_kind_queryset(Device, 'unreachable', None)
        picked = list(unreachable.values_list('pk', flat=True)[:2])
        r = c.post('/plugins/ssh-fingerprint/report/devices/unreachable/fetch/', {'pk': picked})
        sent = [str(m) for m in get_messages(r.wsgi_request)]
        check(r.status_code == 302 and any(f'Fetching {len(picked)} host' in m for m in sent),
              f'fetch selected queues only the checked hosts ({sent})')
        labs = list(Device.objects.filter(name__startswith='lab-ssh-'))
        job = BulkFetchJob.enqueue(user=admin, name='Fetch SSH host keys: lab test', targets=bulk.targets(labs), immediate=True)
        job.refresh_from_db()
        done = [e['message'] for e in job.log_entries if e['message'].startswith('Done:')]
        check(job.status == 'completed' and done and f'hosts {len(labs)}' in done[0] and 'reachable 4' in done[0],
              f'bulk fetch job scans the hosts ({job.status}: {done})')
        hosts = bulk.rescan_hosts()
        never = [h for h in hosts if h.last_scan is None]
        check(hosts[:len(never)] == never and Device.objects.get(name='sw-stack-a2') not in hosts
              and Device.objects.get(name='ap-thun-01') not in hosts,
              f'rescan: never scanned first, stack members and out-of-scope hosts left out ({len(hosts)} hosts)')
        job = RescanJob.enqueue(interval=60, immediate=True)
        job.refresh_from_db()
        check(job.status == 'completed' and job.interval is None,
              f'rescan switched off stops rescheduling itself ({job.status}, {job.interval})')
        r = c.get('/plugins/ssh-fingerprint/scan-runs/')
        body = r.content.decode()
        check(r.status_code == 200 and 'Fetch SSH host keys: Devices' in body and 'Rescan SSH host keys' in body and 'Scheduled rescan' in body,
              f'scan runs page lists the rescan and bulk fetch with totals ({r.status_code})')
        # A waiting rescan that Redis lost (restarted without its data) is scheduled again. Jobs of this
        # transaction never reach Redis, so a scheduled one counts as lost once it is old enough.
        from datetime import timedelta
        plugin_config['rescan_interval_hours'] = 1
        long_ago = timezone.now() - timedelta(days=11)
        lost = RescanJob.enqueue(interval=60, schedule_at=long_ago)
        Job.objects.filter(pk=lost.pk).update(created=long_ago)
        body = c.get('/plugins/ssh-fingerprint/scan-runs/').content.decode()
        lost.refresh_from_db()
        again = Job.objects.filter(name=RescanJob.Meta.name, status='scheduled').exclude(pk=lost.pk).first()
        now = timezone.now()
        check(lost.status == 'errored' and lost.error.startswith('Lost:') and again is not None
              and again.interval == 60 and now < again.scheduled < now + timedelta(minutes=3),
              f'a rescan lost in Redis is scheduled again by the scan runs page ({lost.status}, {again and again.scheduled})')
        check(RescanJob.enqueue_once(interval=60).pk == again.pk, 'a new waiting rescan is kept')
        run = BulkFetchJob.enqueue(user=admin, name='Fetch SSH host keys: unreachable test',
                                   targets=bulk.targets(list(Device.objects.filter(pk__in=picked))), immediate=True)
        run.refresh_from_db()
        body = c.get('/plugins/ssh-fingerprint/scan-runs/').content.decode()
        unreachable_ids = (run.data or {}).get('problem_hosts', {}).get('unreachable', {}).get('device', [])
        listed = c.get(f'/plugins/ssh-fingerprint/report/devices/run/?run={run.pk}&category=unreachable')
        first = Device.objects.get(pk=unreachable_ids[0]).name if unreachable_ids else '-'
        check(f'/report/hosts/run/?run={run.pk}' in body and listed.status_code == 200 and first in listed.content.decode()
              and 'reachable' not in run.data['problem_hosts'],
              f'scan run links its unreachable hosts ({len(unreachable_ids)} devices)')
        keyed = next((j for j in Job.objects.filter(name__startswith='Fetch SSH host keys').order_by('-pk')
                      if isinstance(j.data, dict) and j.data.get('problem_keys')), None)
        if keyed is None:
            check(False, 'a scan run recorded key IDs (problem_keys)')
        else:
            category, ids = next(iter(keyed.data['problem_keys'].items()))
            listed = c.get(f'/plugins/ssh-fingerprint/host-keys/?run={keyed.pk}&run_category={category}&per_page=500')
            from netbox_ssh_fingerprint.filtersets import HostKeyFilterSet
            shown = set(HostKeyFilterSet({'run': keyed.pk, 'run_category': category}, HostKey.objects.all()).qs
                        .values_list('pk', flat=True))
            page = listed.content.decode()
            shown = shown if all(f'/host-keys/{pk}/' in page for pk in ids) else set()
            check(f'/host-keys/?run={keyed.pk}&amp;run_category={category}' in c.get('/plugins/ssh-fingerprint/scan-runs/').content.decode()
                  and shown == set(ids),
                  f'scan run links {category} to the key list ({len(ids)} keys, list {len(shown)})')

        # Ad-hoc scan: unknown address reported only, a known host fetched as usual
        before_keys = HostKey.objects.count()
        r = c.post('/plugins/ssh-fingerprint/scan/', {'target': '192.168.250.14', 'port': ''})
        body = r.content.decode()
        check(r.status_code == 200 and 'Not in NetBox' in body and 'ssh-mldsa44-ed25519' in body
              and '192.168.250.14 ssh-ed25519 ' in body and HostKey.objects.count() == before_keys,
              f'ad-hoc scan of an unknown address: report with keys and known_hosts, nothing stored ({r.status_code})')
        lab8 = Device.objects.get(name='lab-ssh-8')
        r = c.post('/plugins/ssh-fingerprint/scan/', {'target': '192.168.250.12'})
        check(r.status_code == 302 and r['Location'] == lab8.get_absolute_url(),
              'ad-hoc scan of a known address fetches that host')
        r = c.post('/plugins/ssh-fingerprint/scan/', {'target': '192.168.250.12', 'port': '2222'})
        check(r.status_code == 200 and 'whose SSH port in NetBox is 22' in r.content.decode(),
              'ad-hoc scan of a known host on another port: report only')
        r = c.post('/plugins/ssh-fingerprint/scan/', {'target': 'not a host!'})
        check(r.status_code == 200 and 'neither an IP address nor a host name' in r.content.decode(),
              'ad-hoc scan rejects a malformed target')
        clerk_client = Client()
        clerk_client.force_login(clerk)
        check(clerk_client.get('/plugins/ssh-fingerprint/scan/').status_code == 403,
              'ad-hoc scan needs the fetch permission')

        # Prometheus metrics, limited to what the token's user may view
        def metric(body, name):
            values = [float(line.rsplit(' ', 1)[1]) for line in body.splitlines()
                      if line.startswith(f'netbox_ssh_{name}') and not line.startswith('#')]
            return sum(values) if values else None

        r = api.get('/api/plugins/ssh-fingerprint/metrics/')
        body = r.content.decode()
        total = HostKey.objects.count()
        check(r.status_code == 200 and r['Content-Type'].startswith('text/plain')
              and metric(body, 'host_keys{') == total and metric(body, 'host_keys_mismatched') is not None
              and metric(body, 'endpoints_pq_ready') and metric(body, 'rescan_last_success') == 1,
              f'metrics for the admin ({r.status_code}, {metric(body, "host_keys{")} of {total} keys)')
        check(metric(body, 'rescan_interval_seconds') == 3600
              and metric(body, 'rescan_next_run_timestamp_seconds') == again.scheduled.timestamp(),
              'metrics show the rescan schedule; the lost run is not the last rescan')
        plugin_config['metrics_enabled'] = False
        check(api.get('/api/plugins/ssh-fingerprint/metrics/').status_code == 404
              and Client().get('/plugins/ssh-fingerprint/metrics/').status_code == 404,
              'metrics_enabled False: both metrics endpoints 404')
        plugin_config['metrics_enabled'] = True
        plugin_config['rescan_interval_hours'] = 0
        stoken = Token(user=site_op, version=1)
        stoken.save()
        body = Client(HTTP_AUTHORIZATION=f'Token {stoken.token}').get('/api/plugins/ssh-fingerprint/metrics/').content.decode()
        visible = HostKey.objects.restrict(site_op, 'view').count()
        check(metric(body, 'host_keys{') == visible < total,
              f'metrics limited to the keys the user may view ({metric(body, "host_keys{")} of {total})')
        nobody = User.objects.create_user('nobody', password='x')
        ntoken = Token(user=nobody, version=1)
        ntoken.save()
        r = Client(HTTP_AUTHORIZATION=f'Token {ntoken.token}').get('/api/plugins/ssh-fingerprint/metrics/')
        check(r.status_code == 403, f'metrics need the view permission ({r.status_code})')
        open_config = settings.PLUGINS_CONFIG['netbox_ssh_fingerprint']
        open_config['metrics_cache_seconds'] = 0
        configured_problems = open_config.get('metrics_host_problems', [])
        open_config['metrics_host_problems'] = []  # the dev config sets some, for the dashboard
        r = Client().get('/plugins/ssh-fingerprint/metrics/')
        body = r.content.decode()
        check(r.status_code == 200 and metric(body, 'host_keys{') == total and 'lab-ssh' not in body,
              f'open metrics: all keys without login, no host names ({r.status_code}, {metric(body, "host_keys{")})')
        from netbox_ssh_fingerprint.filtersets import HostKeyFilterSet
        from netbox_ssh_fingerprint.metrics import HOST_PROBLEMS
        open_config['metrics_host_problems'] = list(HOST_PROBLEMS)
        try:
            body = Client().get('/plugins/ssh-fingerprint/metrics/').content.decode()
        finally:
            open_config['metrics_host_problems'] = configured_problems
        mism = HostKeyFilterSet({'mismatch': 'true'}, HostKey.objects.all()).qs.first()
        lines = [line for line in body.splitlines() if line.startswith('netbox_ssh_host_problem{')]
        found = {line.split('problem="')[1].split('"')[0] for line in lines}
        check(mism is not None and any('problem="mismatch"' in line and f'device="{mism.host.name}"' in line
                                       and f'host_id="{mism.host.pk}"' in line for line in lines)
              and {'mismatch', 'pending', 'weak_key', 'revoked_seen', 'unreachable'} <= found,
              f'per-host problem metrics when configured ({len(lines)} series: {sorted(found)})')
        open_config['metrics_token'] = 's3cret'
        try:
            denied = Client().get('/plugins/ssh-fingerprint/metrics/').status_code
            allowed = Client(HTTP_AUTHORIZATION='Bearer s3cret').get('/plugins/ssh-fingerprint/metrics/').status_code
            check(denied == 403 and allowed == 200, f'open metrics with metrics_token ({denied}, {allowed})')
        finally:
            open_config['metrics_token'] = ''

        raise Rollback
except Rollback:
    pass
finally:
    current_request.set(None)

print('SMOKE FAILED' if failed else 'SMOKE OK')
