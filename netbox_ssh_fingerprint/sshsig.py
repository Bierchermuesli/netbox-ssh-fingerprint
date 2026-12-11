"""
Verify the signature an SSH server makes over the key exchange hash with its host key (RFC 4253 8,
RFC 5656, RFC 8709, RFC 8332). It proves the server holds the private key of the host key it presented,
so a replayed public key is not taken for the real host.
"""
import hashlib
import struct

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


class SignatureError(ValueError):
    pass


class UnsupportedSignature(SignatureError):
    """
    The signature cannot be checked with the cryptography library at hand (e.g. no ML-DSA): not a sign of
    interception, but the key cannot be trusted either.
    """


# draft-ietf-sshm-composite-sigs-01, 4.2.2: both parts sign M' = Prefix || Label || len(ctx) || ctx || SHA512(M)
# with an empty ctx; ML-DSA-44 takes the Label as its context.
COMPOSITE_PREFIX = b'CompositeAlgorithmSignatures2025'
MLDSA44_ED25519_LABEL = b'COMPSIG-MLDSA44-Ed25519-SHA512'
MLDSA44_PK, MLDSA44_SIG = 1312, 2420


def _verify_mldsa44_ed25519(composite_key, sig, data):
    if len(composite_key) != MLDSA44_PK + 32 or len(sig) != MLDSA44_SIG + 64:
        raise SignatureError('Malformed ssh-mldsa44-ed25519 key or signature')
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa_key = mldsa.MLDSA44PublicKey.from_public_bytes(composite_key[:MLDSA44_PK])
    except (ImportError, AttributeError, UnsupportedAlgorithm) as e:
        raise UnsupportedSignature(f'ML-DSA-44 is not available in this cryptography library ({e})')
    message = COMPOSITE_PREFIX + MLDSA44_ED25519_LABEL + b'\0' + hashlib.sha512(data).digest()
    mldsa_key.verify(sig[:MLDSA44_SIG], message, context=MLDSA44_ED25519_LABEL)
    ed25519.Ed25519PublicKey.from_public_bytes(composite_key[MLDSA44_PK:]).verify(sig[MLDSA44_SIG:], message)


def strings(data):
    """
    All SSH strings in data, which must contain nothing else.
    """
    out, pos = [], 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise SignatureError('Truncated data')
        (length,) = struct.unpack('>I', data[pos:pos + 4])
        pos += 4
        if pos + length > len(data):
            raise SignatureError('Truncated data')
        out.append(data[pos:pos + length])
        pos += length
    return out


def _int(value):
    return int.from_bytes(value, 'big')


RSA_HASHES = {'rsa-sha2-512': hashes.SHA512, 'rsa-sha2-256': hashes.SHA256, 'ssh-rsa': hashes.SHA1}
ECDSA = {
    'ecdsa-sha2-nistp256': (ec.SECP256R1, hashes.SHA256),
    'ecdsa-sha2-nistp384': (ec.SECP384R1, hashes.SHA384),
    'ecdsa-sha2-nistp521': (ec.SECP521R1, hashes.SHA512),
}


def verify(key_blob, signature_blob, data, algorithm):
    """
    Check that signature_blob is a valid signature of data by the key in key_blob, made with the host key
    algorithm negotiated for the connection. Raises SignatureError otherwise.
    """
    key = strings(key_blob)
    signature = strings(signature_blob)
    if len(signature) != 2:
        raise SignatureError('Malformed signature')
    sig_alg, sig = signature[0].decode('ascii', 'replace'), signature[1]
    if sig_alg != algorithm:
        raise SignatureError(f'Signed with {sig_alg}, negotiated {algorithm}')
    key_type = key[0].decode('ascii', 'replace')
    try:
        if key_type == 'ssh-ed25519' and sig_alg == key_type and len(key) == 2:
            ed25519.Ed25519PublicKey.from_public_bytes(key[1]).verify(sig, data)
        elif key_type == 'ssh-mldsa44-ed25519' and sig_alg == key_type and len(key) == 2:
            _verify_mldsa44_ed25519(key[1], sig, data)
        elif key_type == 'ssh-ed448' and sig_alg == key_type and len(key) == 2:
            ed448.Ed448PublicKey.from_public_bytes(key[1]).verify(sig, data)
        elif key_type in ECDSA and sig_alg == key_type and len(key) == 3:
            curve, digest = ECDSA[key_type]
            public = ec.EllipticCurvePublicKey.from_encoded_point(curve(), key[2])
            r, s = (_int(v) for v in strings(sig))
            public.verify(encode_dss_signature(r, s), data, ec.ECDSA(digest()))
        elif key_type == 'ssh-rsa' and sig_alg in RSA_HASHES and len(key) == 3:
            e, n = _int(key[1]), _int(key[2])
            size = (n.bit_length() + 7) // 8
            if len(sig) > size:
                raise SignatureError('Malformed signature')
            public = rsa.RSAPublicNumbers(e, n).public_key()
            public.verify(sig.rjust(size, b'\0'), data, padding.PKCS1v15(), RSA_HASHES[sig_alg]())
        elif key_type == 'ssh-dss' and sig_alg == key_type and len(key) == 5:
            p, q, g, y = (_int(v) for v in key[1:])
            if len(sig) != 40:
                raise SignatureError('Malformed signature')
            public = dsa.DSAPublicNumbers(y, dsa.DSAParameterNumbers(p, q, g)).public_key()
            public.verify(encode_dss_signature(_int(sig[:20]), _int(sig[20:])), data, hashes.SHA1())
        else:
            raise SignatureError(f'Signature {sig_alg} does not fit the {key_type} key')
    except InvalidSignature:
        raise SignatureError('Invalid signature')
    except (UnsupportedAlgorithm, AttributeError) as e:  # e.g. DSA once cryptography drops it
        raise UnsupportedSignature(f'{key_type} signatures cannot be checked here: {e}')
    except (ValueError, TypeError) as e:
        if isinstance(e, SignatureError):
            raise
        raise SignatureError(f'Unusable key or signature: {e}')
