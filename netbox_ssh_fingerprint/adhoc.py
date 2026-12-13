"""
Ad-hoc scan of a name or address: a host NetBox knows is fetched as usual, anything else only reported.
"""
import ipaddress
import logging
import re
import socket

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from netbox.plugins import get_plugin_config

from dcim.models import Device
from virtualization.models import VirtualMachine

from .choices import HostKeyEndpointChoices, HostKeyStatusChoices
from .exports import ssh_ports
from .keys import canonical_ip, host_pattern, known_hosts_lines
from .models import HostKey
from .policy import assess
from .probe import probe

logger = logging.getLogger('netbox_ssh_fingerprint')

_HOSTNAME = re.compile(r'^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?)+$')


class TargetError(ValueError):
    pass


def resolve(target):
    """
    The addresses of a name (DNS, IPv4 first) or the address itself.
    """
    target = target.strip()
    try:
        return [canonical_ip(target.strip('[]'))]
    except ValueError:
        pass
    if not _HOSTNAME.match(target):
        raise TargetError(f'"{target}" is neither an IP address nor a host name.')
    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise TargetError(f'{target} does not resolve: {e.strerror}')
    ips = list(dict.fromkeys(canonical_ip(info[4][0]) for info in infos))
    return sorted(ips, key=lambda ip: ipaddress.ip_address(ip).version)


def _ip_q(field, ips):
    q = Q()
    for ip in ips:
        q |= Q(**{f'{field}__address__net_host': ip})
    return q


def find_host(ips, user):
    """
    The device or VM whose primary or OOB IP is one of the addresses, with that endpoint: only then are
    the keys the host's. Returns (host, endpoint, ip) or None.
    """
    candidates = [
        (Device, 'primary_ip4', HostKeyEndpointChoices.HOST), (Device, 'primary_ip6', HostKeyEndpointChoices.HOST),
        (Device, 'oob_ip', HostKeyEndpointChoices.OOB),
        (VirtualMachine, 'primary_ip4', HostKeyEndpointChoices.HOST),
        (VirtualMachine, 'primary_ip6', HostKeyEndpointChoices.HOST),
    ]
    for model, field, endpoint in candidates:
        host = model.objects.restrict(user, 'view').filter(_ip_q(field, ips)).select_related(field).first()
        if host:
            return host, endpoint, canonical_ip(getattr(host, field).address.ip)
    return None


def host_port(host, endpoint):
    if endpoint == HostKeyEndpointChoices.OOB:
        return 22
    return ssh_ports([host]).get((ContentType.objects.get_for_model(host).pk, host.pk), 22)


def report(target, ips, port, user):
    """
    Probe the first reachable address and describe what it offers; nothing is stored.
    """
    timeout = get_plugin_config('netbox_ssh_fingerprint', 'fetch_timeout')
    result = None
    for ip in ips:
        result = probe(ip, port, timeout)
        if result.reachable:
            break
    assessment = assess(result.offer.kex, result.offer.host_key_algorithms, result.offer.ciphers,
                        result.offer.macs) if result.reachable else None
    recorded = {}
    if result.keys:
        for key in HostKey.objects.restrict(user, 'view').filter(
                fingerprint_sha256__in=[k.fingerprint_sha256 for k in result.keys]).exclude(
                status=HostKeyStatusChoices.REVOKED).select_related('device', 'virtual_machine'):
            recorded.setdefault(key.fingerprint_sha256, []).append(key)
        revoked = HostKey.objects.restrict(user, 'view').filter(
            fingerprint_sha256__in=[k.fingerprint_sha256 for k in result.keys], status=HostKeyStatusChoices.REVOKED)
        revoked = set(revoked.values_list('fingerprint_sha256', flat=True))
    else:
        revoked = set()
    patterns = [host_pattern(p, port) for p in dict.fromkeys([target.strip().strip('[]'), result.address])]
    keys = [{
        'key': k, 'recorded': recorded.get(k.fingerprint_sha256, []), 'revoked': k.fingerprint_sha256 in revoked,
        'known_hosts': known_hosts_lines(patterns, k.key_type, k.b64)[0],
    } for k in result.keys]
    return {'result': result, 'assessment': assessment, 'keys': keys}
