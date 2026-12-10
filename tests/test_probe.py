"""
The probe against misbehaving servers: errors end up in the result, nothing raises, nothing hangs.
"""
import socket
import struct
import threading
import time

from nsf import probe

KEXINIT_GEX = (
    bytes([probe.MSG_KEXINIT]) + b'\0' * 16
    + probe._namelist(['diffie-hellman-group-exchange-sha256']) + probe._namelist(['ssh-ed25519'])
    + probe._namelist(['aes128-ctr']) * 2 + probe._namelist(['hmac-sha2-256']) * 2
    + probe._namelist(['none']) * 2 + probe._namelist([]) * 2 + b'\0' + b'\0' * 4
)


def packet(payload, padding=4):
    return struct.pack('>IB', len(payload) + padding + 1, padding) + payload + b'\0' * padding


def serve(handler):
    """
    A one-shot TCP server running handler(conn); returns its port.
    """
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(1)

    def run():
        conn, _ = server.accept()
        try:
            handler(conn)
        except OSError:
            pass
        finally:
            conn.close()
            server.close()

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


def test_empty_packet_is_an_error_not_a_crash():
    def handler(conn):
        conn.sendall(b'SSH-2.0-test\r\n')
        conn.recv(100)
        conn.sendall(b'\0\0\0\0')

    result = probe.probe('127.0.0.1', serve(handler), 2)
    assert not result.keys
    assert result.errors == ['Malformed packet']


def test_padding_longer_than_packet():
    def handler(conn):
        conn.sendall(b'SSH-2.0-test\r\n')
        conn.recv(100)
        conn.sendall(struct.pack('>IB', 5, 200) + b'\0' * 4)

    assert probe.probe('127.0.0.1', serve(handler), 2).errors == ['Malformed packet']


def test_unusable_dh_group():
    def handler(conn):
        conn.sendall(b'SSH-2.0-test\r\n')
        conn.recv(4096)
        conn.sendall(packet(KEXINIT_GEX))
        conn.recv(4096)
        conn.sendall(packet(bytes([probe.MSG_KEX_REPLY]) + probe._mpint(0) + probe._mpint(2)))

    result = probe.probe('127.0.0.1', serve(handler), 2)
    assert result.errors == ['Unusable DH group from the server']


def test_trickling_server_hits_the_deadline():
    def handler(conn):
        for _ in range(20):  # one byte every 0.2 s, never a full line
            conn.sendall(b'x')
            time.sleep(0.2)

    start = time.monotonic()
    result = probe.probe('127.0.0.1', serve(handler), 1)
    assert time.monotonic() - start < 2
    assert result.errors == ['Timed out']


def test_ssh1_only_server():
    def handler(conn):
        conn.sendall(b'SSH-1.5-OldBox\r\n')
        conn.recv(100)

    result = probe.probe('127.0.0.1', serve(handler), 2)
    assert not result.reachable
    assert result.errors == ['Server speaks only SSH protocol 1 (SSH-1.5-OldBox)']


def test_replayed_host_key_is_refused():
    """
    A server that presents someone's public key without holding the private key: reachable, but the key
    is not taken and the result says why.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

    victim = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    kexinit = (
        bytes([probe.MSG_KEXINIT]) + b'\0' * 16
        + probe._namelist(['curve25519-sha256']) + probe._namelist(['ssh-ed25519'])
        + probe._namelist(['aes128-ctr']) * 2 + probe._namelist(['hmac-sha2-256']) * 2
        + probe._namelist(['none']) * 2 + probe._namelist([]) * 2 + b'\0' + b'\0' * 4
    )

    def handler(conn):
        conn.sendall(b'SSH-2.0-impostor\r\n')
        conn.recv(4096)
        conn.sendall(packet(kexinit))
        conn.recv(4096)
        server = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        reply = (bytes([probe.MSG_KEX_REPLY])
                 + probe._string(probe._string('ssh-ed25519') + probe._string(victim))
                 + probe._string(server)
                 + probe._string(probe._string('ssh-ed25519') + probe._string(b'\1' * 64)))
        conn.sendall(packet(reply))
        conn.recv(4096)

    result = probe.probe('127.0.0.1', serve(handler), 2)
    assert result.reachable and not result.keys
    assert result.errors[0].startswith(probe.SIGNATURE_INVALID)
