import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from wechat2dot.config import Config
from wechat2dot.http_mcp import (
    BearerAuth, RequestRateLimit, authorize_request, new_bearer_key, validate_listener,
)


class ListenerSecurityTests(unittest.TestCase):
    @staticmethod
    def _write_tls_pair(root):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "3dv0 MCP LAN")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2))
                .add_extension(x509.SubjectAlternativeName([
                    x509.IPAddress(ip_address("10.100.11.1")),
                    x509.IPAddress(ip_address("127.0.0.1")),
                ]), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = root / "mcp-ca.pem", root / "mcp-key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.TraditionalOpenSSL,
                                               serialization.NoEncryption()))
        if os.name == "posix":
            cert_path.chmod(0o600)
            key_path.chmod(0o600)
        return cert_path, key_path

    def test_loopback_listener_does_not_require_key(self):
        self.assertEqual(validate_listener("127.0.0.1", 8765, ""), ("127.0.0.1", 8765))
        self.assertEqual(validate_listener("::1", 8765, ""), ("::1", 8765))

    def test_non_loopback_listener_fails_closed_without_strong_key(self):
        for key in ("", "short", "not a key with spaces"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_listener("0.0.0.0", 8765, key)

    def test_config_refuses_enabled_remote_listener_without_key(self):
        with self.assertRaisesRegex(ValueError, "mcp_remote_key_required"):
            Config(mcp_enabled=True, mcp_host="0.0.0.0").validate()

    def test_non_loopback_listener_accepts_bearer_with_tls_configuration(self):
        key = "A" * 43
        self.assertEqual(validate_listener("0.0.0.0", 8765, key, "/private/cert.pem", "/private/key.pem"),
                         ("0.0.0.0", 8765))

    def test_non_loopback_listener_requires_tls_even_with_bearer_key(self):
        with self.assertRaisesRegex(ValueError, "mcp_remote_tls_required"):
            validate_listener("10.100.11.1", 8765, "A" * 43)

    def test_auth_is_exact_bearer(self):
        key = "A" * 43
        self.assertTrue(authorize_request({"authorization": "Bearer " + key}, key))
        for headers in ({}, {"authorization": key}, {"authorization": "bearer " + key},
                        {"authorization": "Bearer " + key.lower()}):
            with self.subTest(headers=headers):
                self.assertFalse(authorize_request(headers, key))

    def test_generated_key_is_url_safe_and_remote_accepted(self):
        key = new_bearer_key()
        self.assertEqual(len(key), 43)
        self.assertEqual(validate_listener("192.0.2.10", 8765, key, "/private/cert.pem", "/private/key.pem"),
                         ("192.0.2.10", 8765))

    def test_config_defaults_off_and_roundtrips_mcp_settings(self):
        self.assertFalse(Config().mcp_enabled)
        self.assertEqual(Config().mcp_host, "127.0.0.1")
        self.assertEqual(Config().mcp_port, 8765)
        with tempfile.TemporaryDirectory() as path:
            root = Path(path) / "home"
            config = Config(mcp_enabled=True, mcp_bearer_key="A" * 43,
                            mcp_allowed_hosts=["agent.example.net"])
            config.save(root)
            loaded = Config.load(root)
            self.assertEqual(loaded.mcp_bearer_key, "A" * 43)
            self.assertEqual(loaded.mcp_allowed_hosts, ["agent.example.net"])
            if os.name == "posix":
                self.assertEqual((root / "config.toml").stat().st_mode & 0o777, 0o600)

    def test_mcp_key_cli_saves_secret_once_and_status_never_prints_it(self):
        from wechat2dot.cli import main
        with tempfile.TemporaryDirectory() as path, patch.dict(os.environ, {}, clear=False):
            path = str(Path(path) / "home")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["--home", path, "mcp-key"]), 0)
            created = json.loads(output.getvalue())
            key = created["key"]
            self.assertEqual(len(key), 43)
            self.assertEqual(Config.load(Path(path)).mcp_bearer_key, key)
            cert, tls_key = ListenerSecurityTests._write_tls_pair(Path(path))
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["--home", path, "mcp", "enable", "--host", "10.100.11.1",
                                       "--tls-cert", str(cert), "--tls-key", str(tls_key)]), 0)
                self.assertEqual(main(["--home", path, "mcp", "status"]), 0)
            self.assertNotIn(key, output.getvalue())
            self.assertNotIn(str(tls_key), output.getvalue())
            self.assertIn('"tls_enabled": true', output.getvalue())

    def test_remote_config_roundtrips_valid_private_tls_pair(self):
        with tempfile.TemporaryDirectory() as path:
            from wechat2dot.platform import private_directory

            root = private_directory(Path(path) / "home")
            cert, key = self._write_tls_pair(root)
            config = Config(mcp_enabled=True, mcp_host="10.100.11.1", mcp_bearer_key="A" * 43,
                            mcp_tls_cert=str(cert), mcp_tls_key=str(key))
            config.save(root)
            loaded = Config.load(root)
            self.assertEqual(loaded.mcp_tls_cert, str(cert))
            self.assertEqual(loaded.mcp_tls_key, str(key))
            self.assertEqual(validate_listener(loaded.mcp_host, loaded.mcp_port, loaded.mcp_bearer_key,
                                               loaded.mcp_tls_cert, loaded.mcp_tls_key),
                             ("10.100.11.1", 8765))
            if os.name == "posix":
                key.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "invalid_mcp_tls_files"):
                    loaded.validate()

    def test_remote_config_with_key_but_without_tls_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "mcp_remote_tls_required"):
            Config(mcp_enabled=True, mcp_host="10.100.11.1", mcp_bearer_key="A" * 43).validate()

    def test_invalid_allowed_host_patterns_are_rejected(self):
        for hosts in (["*"], ["example.com/path"], ["bad..host"], ["."]):
            with self.subTest(hosts=hosts), self.assertRaisesRegex(ValueError, "invalid_mcp_allowed_host"):
                Config(mcp_allowed_hosts=hosts).validate()

    def test_invalid_host_port_and_hostname_are_rejected(self):
        for host, port in (("localhost", 8765), ("127.0.0.1", -1), ("127.0.0.1", 65536)):
            with self.subTest(host=host, port=port), self.assertRaises(ValueError):
                validate_listener(host, port, "")


class BearerMiddlewareTests(unittest.IsolatedAsyncioTestCase):
    async def test_rate_limit_returns_429_after_configured_burst(self):
        called = []
        responses = []
        async def app(scope, receive, send):
            called.append(True)
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})
        limiter = RequestRateLimit(app, capacity=1, refill_per_second=0)
        scope = {"type": "http", "path": "/mcp/", "client": ("192.0.2.4", 1234), "headers": []}
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}
        async def send(message):
            responses.append(message)
        await limiter(scope, receive, send)
        await limiter(scope, receive, send)
        self.assertEqual(len(called), 1)
        self.assertEqual(responses[-2]["status"], 429)

    async def _request(self, token):
        called = []
        messages = []
        async def app(scope, receive, send):
            called.append(True)
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})
        headers = [(b"host", b"0.0.0.0:8765")]
        if token is not None:
            headers.append((b"authorization", token.encode()))
        scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": headers}
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}
        async def send(message):
            messages.append(message)
        await BearerAuth(app, "A" * 43)(scope, receive, send)
        return called, messages

    async def test_authentication_rejects_before_dispatch_and_accepts_valid_key(self):
        called, messages = await self._request(None)
        self.assertFalse(called)
        self.assertEqual(messages[0]["status"], 401)
        called, messages = await self._request("Bearer " + "A" * 43)
        self.assertTrue(called)
        self.assertEqual(messages[0]["status"], 204)


if __name__ == "__main__":
    unittest.main()
