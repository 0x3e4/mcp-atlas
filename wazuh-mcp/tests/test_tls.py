"""TLS settings: a WAZUH_CA_BUNDLE whose root CA has no key usage extension (as wazuh-certs-tool
makes it) must verify on Python 3.13+, where ssl.create_default_context() sets VERIFY_X509_STRICT.
The handshakes run in memory (ssl.MemoryBIO), no network.
"""

from __future__ import annotations

import datetime
import ipaddress
import ssl
import sys

import pytest

from wazuh_mcp.config import Settings, WazuhError

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402


def _settings(**overrides) -> Settings:
    values = dict(
        manager_url=None, manager_user=None, manager_pass=None,
        indexer_url="https://127.0.0.1:9200", indexer_user="admin", indexer_pass="secret",
        verify_ssl=True, ca_bundle=None, transport="stdio", host="127.0.0.1", port=8000,
        time_field="timestamp", alerts_index="a", archives_index="b", vulns_index="c",
        request_timeout=5.0,
    )
    values.update(overrides)
    return Settings(**values)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A root CA without key usage (like wazuh-certs-tool's) and a server cert for 127.0.0.1."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("Wazuh root CA (test)"))
        .issuer_name(_name("Wazuh root CA (test)"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("wazuh-indexer"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("wazuh-indexer"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    assert not any(isinstance(e.value, x509.KeyUsage) for e in ca_cert.extensions)

    d = tmp_path_factory.mktemp("pki")
    ca_file, cert_file, key_file = d / "root-ca.pem", d / "indexer.pem", d / "indexer-key.pem"
    ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_file.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    return {"ca": str(ca_file), "cert": str(cert_file), "key": str(key_file)}


def _handshake(client_ctx: ssl.SSLContext, pki: dict, server_hostname: str) -> None:
    """Run a full TLS handshake between ``client_ctx`` and a server using the test cert."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(pki["cert"], pki["key"])
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=server_hostname)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    client_done = server_done = False
    for _ in range(20):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except ssl.SSLWantReadError:
                pass
        s_in.write(c_out.read())
        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                pass  # the client aborted; its own error is raised on the next round
        c_in.write(s_out.read())
        if client_done and server_done:
            return
    raise AssertionError("TLS handshake did not finish")


def test_verify_without_ca_bundle_and_disabled_stay_the_same():
    assert _settings().httpx_verify is True
    assert _settings(verify_ssl=False).httpx_verify is False
    assert _settings(verify_ssl=False, ca_bundle="/certs/root-ca.pem").httpx_verify is False


def test_ca_bundle_gives_a_context_without_strict_mode(pki):
    ctx = _settings(ca_bundle=pki["ca"]).httpx_verify
    assert isinstance(ctx, ssl.SSLContext)
    assert not ctx.verify_flags & ssl.VERIFY_X509_STRICT
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


@pytest.mark.skipif(sys.version_info < (3, 13), reason="VERIFY_X509_STRICT is a default from 3.13")
def test_default_context_rejects_the_ca(pki):
    """The test CA reproduces the bug: Python's default (strict) context refuses it."""
    with pytest.raises(ssl.SSLCertVerificationError, match="key usage"):
        _handshake(ssl.create_default_context(cafile=pki["ca"]), pki, "127.0.0.1")


def test_ca_bundle_verifies_a_ca_without_key_usage(pki):
    ctx = _settings(ca_bundle=pki["ca"]).httpx_verify
    _handshake(ctx, pki, "127.0.0.1")
    _handshake(_settings(ca_bundle=pki["ca"]).httpx_verify, pki, "wazuh-indexer")


def test_ca_bundle_still_checks_hostname_ip_and_chain(pki, tmp_path):
    ctx = _settings(ca_bundle=pki["ca"]).httpx_verify
    with pytest.raises(ssl.SSLCertVerificationError, match="IP address mismatch"):
        _handshake(ctx, pki, "127.0.0.2")
    with pytest.raises(ssl.SSLCertVerificationError, match="Hostname mismatch"):
        _handshake(_settings(ca_bundle=pki["ca"]).httpx_verify, pki, "other-host")

    # A bundle with some other CA does not trust the server's chain.
    other_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    other_ca = (
        x509.CertificateBuilder()
        .subject_name(_name("Other CA"))
        .issuer_name(_name("Other CA"))
        .public_key(other_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_key, hashes.SHA256())
    )
    other_file = tmp_path / "other-ca.pem"
    other_file.write_bytes(other_ca.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ssl.SSLCertVerificationError, match="unable to get local issuer"):
        _handshake(_settings(ca_bundle=str(other_file)).httpx_verify, pki, "127.0.0.1")


def test_unreadable_ca_bundle_is_a_clean_error(tmp_path):
    with pytest.raises(WazuhError, match="WAZUH_CA_BUNDLE"):
        _ = _settings(ca_bundle=str(tmp_path / "missing.pem")).httpx_verify
