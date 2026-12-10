"""
A minimal SSH client that runs the key exchange just far enough to read the server's host key, and records
the algorithms the server offers (its KEXINIT). It never authenticates and never derives session keys.

Unlike a current ssh-keyscan it also talks to legacy servers that only offer ssh-rsa, ssh-dss,
diffie-hellman-group1-sha1 or group-exchange-sha1, which is common on older network devices.
"""
import hashlib
import os
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

from . import sshsig
from .keys import InvalidKeyError, PublicKey, parse_blob

CLIENT_BANNER = b'SSH-2.0-netbox_ssh_fingerprint_probe\r\n'

MSG_DISCONNECT = 1
MSG_IGNORE = 2
MSG_UNIMPLEMENTED = 3
MSG_DEBUG = 4
MSG_KEXINIT = 20
MSG_KEX_INIT = 30          # KEXDH_INIT and KEX_ECDH_INIT
MSG_KEX_REPLY = 31         # KEXDH_REPLY, KEX_ECDH_REPLY and KEX_DH_GEX_GROUP
MSG_GEX_INIT = 32
MSG_GEX_REPLY = 33
MSG_GEX_REQUEST = 34


def _pi_scaled(bits):
    """
    floor(pi * 2**bits), with Machin's formula in integer arithmetic.
    """
    guard = 64
    one = 1 << (bits + guard)

    def arctan_inv(x):
        total = term = one // x
        x2, n, sign = x * x, 1, 1
        while term:
            term //= x2
            n += 2
            sign = -sign
            total += sign * (term // n)
        return total

    return (4 * (4 * arctan_inv(5) - arctan_inv(239))) >> guard


def _modp_prime(bits, k):
    """
    The MODP primes of RFC 2409 and RFC 3526: 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + k).
    """
    return (1 << bits) - (1 << (bits - 64)) - 1 + (1 << 64) * (_pi_scaled(bits - 130) + k)


_PRIMES = {}


def _prime(bits):
    if bits not in _PRIMES:
        k = {1024: 129093, 2048: 124476, 4096: 240904, 8192: 4743158}[bits]
        _PRIMES[bits] = _modp_prime(bits, k)
    return _PRIMES[bits]


DH_GROUPS = {
    'diffie-hellman-group14-sha256': 2048,
    'diffie-hellman-group16-sha512': 4096,
    'diffie-hellman-group18-sha512': 8192,
    'diffie-hellman-group14-sha1': 2048,
    'diffie-hellman-group1-sha1': 1024,
}
GEX = ('diffie-hellman-group-exchange-sha256', 'diffie-hellman-group-exchange-sha1')
GEX_SIZES = (1024, 2048, 8192)  # min, preferred, max bits of the group we ask for
X25519 = ('curve25519-sha256', 'curve25519-sha256@libssh.org')
ECDH = ('ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521')

# What the probe offers, preferred first. Post-quantum hybrids are not implemented here; whether the
# server offers them is read from its KEXINIT.
CLIENT_KEX = (
    *X25519, *ECDH,
    'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512',
    'diffie-hellman-group-exchange-sha256',
    'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group1-sha1',
)

# Host key algorithms grouped by the key they return
HOST_KEY_FAMILIES = {
    'ssh-ed25519': ('ssh-ed25519',),
    'ssh-ed448': ('ssh-ed448',),
    'ecdsa': ('ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'),
    'ssh-rsa': ('rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'),
    'ssh-dss': ('ssh-dss',),
    # Last, so the first connection does not depend on ML-DSA support in the cryptography library
    'ssh-mldsa44-ed25519': ('ssh-mldsa44-ed25519',),
}
ALL_HOST_KEY_ALGORITHMS = tuple(a for algs in HOST_KEY_FAMILIES.values() for a in algs)

# Offered only so negotiation succeeds; the probe stops before any of these is used
CLIENT_CIPHERS = (
    'chacha20-poly1305@openssh.com', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com',
    'aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes256-cbc', '3des-cbc',
)
CLIENT_MACS = (
    'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512',
    'hmac-sha1', 'hmac-md5',
)


# All connections of one probe (one per key family) together get at most this many timeouts
PROBE_BUDGET = 3


class ProbeError(Exception):
    pass


SIGNATURE_INVALID = 'HOST KEY SIGNATURE INVALID: the server does not hold the key it presented ' \
                    '(replayed key or interception)'


class SignatureFailure(ProbeError):
    """
    The server answered but could not prove it holds the presented host key.
    """
    def __init__(self, banner, offer, message):
        super().__init__(message)
        self.banner, self.offer = banner, offer


@dataclass
class ServerOffer:
    kex: list = field(default_factory=list)
    host_key_algorithms: list = field(default_factory=list)
    ciphers: list = field(default_factory=list)
    macs: list = field(default_factory=list)
    compression: list = field(default_factory=list)


@dataclass
class ProbeResult:
    address: str
    port: int
    banner: str = ''
    offer: ServerOffer = field(default_factory=ServerOffer)
    keys: list = field(default_factory=list)          # PublicKey
    errors: list = field(default_factory=list)

    @property
    def reachable(self):
        return bool(self.banner)


def _string(value):
    if isinstance(value, str):
        value = value.encode()
    return struct.pack('>I', len(value)) + value


def _namelist(names):
    return _string(','.join(names))


def _mpint(value):
    data = value.to_bytes((value.bit_length() + 8) // 8, 'big') if value else b''
    return _string(data)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise ProbeError('Truncated packet')
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def byte(self):
        return self.take(1)[0]

    def uint32(self):
        return struct.unpack('>I', self.take(4))[0]

    def string(self):
        return self.take(self.uint32())

    def namelist(self):
        value = self.string().decode('ascii', 'replace')
        return [n for n in value.split(',') if n]

    def mpint(self):
        return int.from_bytes(self.string(), 'big', signed=True)


class _Connection:
    """
    One SSH connection with a deadline for all of it, so a server that trickles bytes cannot hold the
    caller longer than the timeout.
    """
    def __init__(self, address, port, timeout):
        self.deadline = time.monotonic() + timeout
        self.sock = socket.create_connection((address, port), timeout=timeout)
        self.buffer = b''

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _fill(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeError('Timed out')
        self.sock.settimeout(remaining)
        try:
            chunk = self.sock.recv(65536)
        except TimeoutError:
            raise ProbeError('Timed out')
        if not chunk:
            raise ProbeError('Connection closed by the server')
        self.buffer += chunk

    def _read(self, n):
        while len(self.buffer) < n:
            self._fill()
        data, self.buffer = self.buffer[:n], self.buffer[n:]
        return data

    def _readline(self, limit):
        while b'\n' not in self.buffer[:limit] and len(self.buffer) < limit:
            self._fill()
        end = self.buffer.find(b'\n', 0, limit)
        end = limit if end < 0 else end + 1
        line, self.buffer = self.buffer[:end], self.buffer[end:]
        return line

    def banner(self):
        self.sock.sendall(CLIENT_BANNER)
        for _ in range(50):  # servers may send other lines before the version line
            line = self._readline(256)
            if line.startswith(b'SSH-'):
                self.server_version = line.rstrip(b'\r\n')  # exactly as sent, for the exchange hash
                banner = line.decode('ascii', 'replace').strip()
                if banner.startswith('SSH-1.') and not banner.startswith('SSH-1.99-'):
                    raise ProbeError(f'Server speaks only SSH protocol 1 ({banner})')
                return banner
        raise ProbeError('No SSH banner')

    def send(self, payload):
        padding = 8 - (len(payload) + 5) % 8
        if padding < 4:
            padding += 8
        packet = struct.pack('>IB', len(payload) + padding + 1, padding) + payload + os.urandom(padding)
        self.sock.sendall(packet)

    def recv(self):
        while True:
            length = struct.unpack('>I', self._read(4))[0]
            if length > 256 * 1024:
                raise ProbeError('Packet too large')
            data = self._read(length)
            if length < 2 or data[0] > length - 2:
                raise ProbeError('Malformed packet')
            payload = data[1:length - data[0]]
            msg = payload[0]
            if msg in (MSG_IGNORE, MSG_DEBUG, MSG_UNIMPLEMENTED):
                continue
            if msg == MSG_DISCONNECT:
                reader = _Reader(payload[1:])
                reader.uint32()
                raise ProbeError('Server disconnected: ' + reader.string().decode('utf-8', 'replace'))
            return msg, _Reader(payload[1:])


def _kexinit(host_key_algorithms):
    return (
        bytes([MSG_KEXINIT]) + os.urandom(16)
        + _namelist(CLIENT_KEX) + _namelist(host_key_algorithms)
        + _namelist(CLIENT_CIPHERS) * 2 + _namelist(CLIENT_MACS) * 2
        + _namelist(['none']) * 2 + _namelist([]) * 2
        + b'\x00' + struct.pack('>I', 0)
    )


def parse_kexinit(reader):
    reader.take(16)  # cookie
    lists = [reader.namelist() for _ in range(10)]
    return ServerOffer(
        kex=lists[0], host_key_algorithms=lists[1], ciphers=lists[2], macs=lists[4], compression=lists[6],
    )


KEX_HASHES = {
    'curve25519-sha256': hashlib.sha256, 'curve25519-sha256@libssh.org': hashlib.sha256,
    'ecdh-sha2-nistp256': hashlib.sha256, 'ecdh-sha2-nistp384': hashlib.sha384,
    'ecdh-sha2-nistp521': hashlib.sha512,
    'diffie-hellman-group14-sha256': hashlib.sha256, 'diffie-hellman-group16-sha512': hashlib.sha512,
    'diffie-hellman-group18-sha512': hashlib.sha512, 'diffie-hellman-group14-sha1': hashlib.sha1,
    'diffie-hellman-group1-sha1': hashlib.sha1,
    'diffie-hellman-group-exchange-sha256': hashlib.sha256, 'diffie-hellman-group-exchange-sha1': hashlib.sha1,
}


class _ClientExchange:
    """
    Our side of one key exchange: the public value we send and the shared secret K from the server's
    value, both needed for the exchange hash the server signs. Nothing is derived from K beyond that.
    """
    def __init__(self, kex, p=None, g=2):
        self.kex = kex
        if kex in X25519:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
            self.private = X25519PrivateKey.generate()
            self.public = _string(self.private.public_key().public_bytes_raw())
        elif kex in ECDH:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            self.curve = {'ecdh-sha2-nistp256': ec.SECP256R1, 'ecdh-sha2-nistp384': ec.SECP384R1,
                          'ecdh-sha2-nistp521': ec.SECP521R1}[kex]()
            self.private = ec.generate_private_key(self.curve)
            self.public = _string(self.private.public_key().public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint))
        else:
            self.p = p or _prime(DH_GROUPS[kex])
            self.x = secrets.randbits(256) | 1
            self.public = _mpint(pow(g, self.x, self.p))

    def shared(self, reader):
        """
        Read the server's value from the reply: (its encoding for the hash, K).
        """
        if self.kex in X25519:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            server = reader.string()
            secret = self.private.exchange(X25519PublicKey.from_public_bytes(server))
            if not any(secret):
                raise ProbeError('Invalid curve25519 value from the server')
            return _string(server), int.from_bytes(secret, 'big')
        if self.kex in ECDH:
            from cryptography.hazmat.primitives.asymmetric import ec
            server = reader.string()
            peer = ec.EllipticCurvePublicKey.from_encoded_point(self.curve, server)
            return _string(server), int.from_bytes(self.private.exchange(ec.ECDH(), peer), 'big')
        f = reader.mpint()
        if not 1 < f < self.p - 1:
            raise ProbeError('Invalid DH value from the server')
        return _mpint(f), pow(f, self.x, self.p)


def _negotiate(client, server, what):
    for name in client:
        if name in server:
            return name
    raise ProbeError(f'No common {what} algorithm (server offers: {", ".join(server) or "none"})')


def fetch_one(address, port, timeout, host_key_algorithms):
    """
    One connection: banner, KEXINIT and key exchange until the server has proven it holds the host key
    it presents (its signature over the exchange hash). Returns (banner, server offer, host key blob).
    """
    conn = _Connection(address, port, timeout)
    try:
        banner = conn.banner()
        client_kexinit = _kexinit(host_key_algorithms)
        conn.send(client_kexinit)
        msg, reader = conn.recv()
        if msg != MSG_KEXINIT:
            raise ProbeError(f'Expected KEXINIT, got message {msg}')
        server_kexinit = bytes([msg]) + reader.data
        offer = parse_kexinit(reader)
        kex = _negotiate(CLIENT_KEX, offer.kex, 'key exchange')
        algorithm = _negotiate(host_key_algorithms, offer.host_key_algorithms, 'host key')

        gex_params = b''
        if kex in GEX:
            conn.send(bytes([MSG_GEX_REQUEST]) + struct.pack('>III', *GEX_SIZES))
            msg, reader = conn.recv()
            if msg != MSG_KEX_REPLY:
                raise ProbeError(f'Expected DH group, got message {msg}')
            p, g = reader.mpint(), reader.mpint()
            if not (1024 <= p.bit_length() <= 8192 and p % 2 and 1 < g < p - 1):
                raise ProbeError('Unusable DH group from the server')
            exchange = _ClientExchange(kex, p, g)
            gex_params = struct.pack('>III', *GEX_SIZES) + _mpint(p) + _mpint(g)
            conn.send(bytes([MSG_GEX_INIT]) + exchange.public)
            expected = MSG_GEX_REPLY
        else:
            exchange = _ClientExchange(kex)
            conn.send(bytes([MSG_KEX_INIT]) + exchange.public)
            expected = MSG_KEX_REPLY
        msg, reader = conn.recv()
        if msg != expected:
            raise ProbeError(f'Expected key exchange reply, got message {msg}')
        host_key = reader.string()
        server_value, secret = exchange.shared(reader)
        signature = reader.string()
        exchange_hash = KEX_HASHES[kex](
            _string(CLIENT_BANNER.rstrip(b'\r\n')) + _string(conn.server_version) + _string(client_kexinit)
            + _string(server_kexinit) + _string(host_key) + gex_params + exchange.public + server_value
            + _mpint(secret)
        ).digest()
        try:
            sshsig.verify(host_key, signature, exchange_hash, algorithm)
        except sshsig.UnsupportedSignature as e:
            raise ProbeError(f'{algorithm} key not recorded, its signature cannot be checked: {e}')
        except sshsig.SignatureError as e:
            raise SignatureFailure(banner, offer, f'{SIGNATURE_INVALID} ({algorithm}: {e})')
        return banner, offer, host_key
    finally:
        conn.close()


def probe(address, port=22, timeout=5):
    """
    Read every host key the server has (one connection per key family) and its algorithm offer.
    Errors are collected in the result; an unreachable host has no banner.
    """
    result = ProbeResult(address=str(address), port=int(port))
    budget_end = time.monotonic() + PROBE_BUDGET * timeout
    try:
        banner, offer, blob = fetch_one(address, port, timeout, ALL_HOST_KEY_ALGORITHMS)
        blobs = [blob]
    except SignatureFailure as e:  # reachable, but its keys cannot be trusted
        result.banner, result.offer = e.banner, e.offer
        result.errors.append(str(e))
        return result
    except Exception as e:  # the server is untrusted input: any failure is a result, not a crash
        result.errors.append(_describe(e))
        return result
    result.banner, result.offer = banner, offer

    first_type = _key_type(blob)
    for family, algorithms in HOST_KEY_FAMILIES.items():
        offered = [a for a in algorithms if a in offer.host_key_algorithms]
        if not offered or (first_type and _family(first_type) == family):
            continue
        remaining = budget_end - time.monotonic()
        if remaining <= 0:
            result.errors.append(f'{family}: skipped, the probe took too long')
            continue
        try:
            blobs.append(fetch_one(address, port, min(timeout, remaining), offered)[2])
        except Exception as e:
            result.errors.append(f'{family}: {_describe(e)}')

    for blob in blobs:
        try:
            result.keys.append(PublicKey(key_type=parse_blob(blob), blob=blob))
        except InvalidKeyError as e:
            result.errors.append(f'Unusable host key: {e}')
    return result


def _describe(error):
    if isinstance(error, (OSError, ProbeError)):
        return str(error) or error.__class__.__name__
    return f'Unexpected reply ({error.__class__.__name__}: {error})'


def _key_type(blob):
    try:
        return parse_blob(blob)
    except InvalidKeyError:
        return None


def _family(key_type):
    return 'ecdsa' if key_type.startswith('ecdsa-') else key_type
