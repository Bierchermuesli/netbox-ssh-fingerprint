"""
Host key signatures: a valid one passes, a signature over other data, by another key or with another
algorithm than negotiated fails.
"""
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from nsf import sshsig

DATA = b'exchange hash'


def string(value):
    if isinstance(value, str):
        value = value.encode()
    return struct.pack('>I', len(value)) + value


def mpint(n):
    return string(n.to_bytes((n.bit_length() + 8) // 8, 'big'))


def ed25519_pair():
    key = ed25519.Ed25519PrivateKey.generate()
    blob = string('ssh-ed25519') + string(key.public_key().public_bytes_raw())
    return blob, lambda data, alg='ssh-ed25519': string(alg) + string(key.sign(data))


def ecdsa_pair():
    key = ec.generate_private_key(ec.SECP384R1())
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    blob = string('ecdsa-sha2-nistp384') + string('nistp384') + string(point)

    def sign(data, alg='ecdsa-sha2-nistp384'):
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA384())))
        return string(alg) + string(mpint(r) + mpint(s))
    return blob, sign


def rsa_pair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    blob = string('ssh-rsa') + mpint(numbers.e) + mpint(numbers.n)

    def sign(data, alg='rsa-sha2-512'):
        digest = sshsig.RSA_HASHES[alg]()
        return string(alg) + string(key.sign(data, padding.PKCS1v15(), digest))
    return blob, sign


def dsa_pair():
    key = dsa.generate_private_key(key_size=1024)
    numbers = key.public_key().public_numbers()
    params = numbers.parameter_numbers
    blob = string('ssh-dss') + mpint(params.p) + mpint(params.q) + mpint(params.g) + mpint(numbers.y)

    def sign(data, alg='ssh-dss'):
        r, s = decode_dss_signature(key.sign(data, hashes.SHA1()))
        return string(alg) + string(r.to_bytes(20, 'big') + s.to_bytes(20, 'big'))
    return blob, sign


PAIRS = {'ed25519': ed25519_pair, 'ecdsa': ecdsa_pair, 'rsa': rsa_pair, 'dsa': dsa_pair}
ALGS = {'ed25519': 'ssh-ed25519', 'ecdsa': 'ecdsa-sha2-nistp384', 'rsa': 'rsa-sha2-512', 'dsa': 'ssh-dss'}


@pytest.mark.parametrize('kind', PAIRS)
def test_valid_signature(kind):
    blob, sign = PAIRS[kind]()
    sshsig.verify(blob, sign(DATA), DATA, ALGS[kind])


@pytest.mark.parametrize('kind', PAIRS)
def test_signature_over_other_data(kind):
    blob, sign = PAIRS[kind]()
    with pytest.raises(sshsig.SignatureError):
        sshsig.verify(blob, sign(b'something else'), DATA, ALGS[kind])


@pytest.mark.parametrize('kind', PAIRS)
def test_replayed_public_key(kind):
    """
    The real public key, signed by someone else's key of the same type: what an interceptor can do.
    """
    blob, _ = PAIRS[kind]()
    _, other_sign = PAIRS[kind]()
    with pytest.raises(sshsig.SignatureError):
        sshsig.verify(blob, other_sign(DATA), DATA, ALGS[kind])


@pytest.mark.parametrize('alg', ['rsa-sha2-256', 'ssh-rsa'])
def test_rsa_hashes(alg):
    blob, sign = rsa_pair()
    sshsig.verify(blob, sign(DATA, alg), DATA, alg)


def test_algorithm_must_match_negotiation():
    blob, sign = rsa_pair()
    with pytest.raises(sshsig.SignatureError, match='negotiated'):
        sshsig.verify(blob, sign(DATA, 'ssh-rsa'), DATA, 'rsa-sha2-512')


def test_garbage_signature():
    blob, _ = ed25519_pair()
    with pytest.raises(sshsig.SignatureError):
        sshsig.verify(blob, b'\x00\x00\x00\xffabc', DATA, 'ssh-ed25519')


def mldsa44_ed25519_pair():
    from cryptography.hazmat.primitives.asymmetric import mldsa
    pq, classic = mldsa.MLDSA44PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    blob = string('ssh-mldsa44-ed25519') + string(
        pq.public_key().public_bytes_raw() + classic.public_key().public_bytes_raw())

    def sign(data, alg='ssh-mldsa44-ed25519'):
        import hashlib
        label = sshsig.MLDSA44_ED25519_LABEL
        message = sshsig.COMPOSITE_PREFIX + label + b'\0' + hashlib.sha512(data).digest()
        return string(alg) + string(pq.sign(message, context=label) + classic.sign(message))
    return blob, sign


def test_mldsa44_ed25519_valid():
    blob, sign = mldsa44_ed25519_pair()
    sshsig.verify(blob, sign(DATA), DATA, 'ssh-mldsa44-ed25519')


def test_mldsa44_ed25519_replayed_or_other_data():
    blob, sign = mldsa44_ed25519_pair()
    _, other_sign = mldsa44_ed25519_pair()
    with pytest.raises(sshsig.SignatureError):
        sshsig.verify(blob, other_sign(DATA), DATA, 'ssh-mldsa44-ed25519')
    with pytest.raises(sshsig.SignatureError):
        sshsig.verify(blob, sign(b'other'), DATA, 'ssh-mldsa44-ed25519')


def test_mldsa44_ed25519_needs_both_parts():
    """
    A valid ML-DSA part with the Ed25519 part of another signature must fail, and the other way round.
    """
    blob, sign = mldsa44_ed25519_pair()
    good = sshsig.strings(sign(DATA))[1]
    for broken in (good[:2420] + bytes(64), bytes(2420) + good[2420:]):
        with pytest.raises(sshsig.SignatureError):
            sshsig.verify(blob, string('ssh-mldsa44-ed25519') + string(broken), DATA, 'ssh-mldsa44-ed25519')
