import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from wechat2dot.config import Config
from wechat2dot.http_mcp import (
    BearerAuth, RequestRateLimit, authorize_request, new_bearer_key, validate_listener,
)


class ListenerSecurityTests(unittest.TestCase):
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

    def test_non_loopback_listener_accepts_url_safe_key(self):
        key = "A" * 43
        self.assertEqual(validate_listener("0.0.0.0", 8765, key), ("0.0.0.0", 8765))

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
        self.assertEqual(validate_listener("192.0.2.10", 8765, key), ("192.0.2.10", 8765))

    def test_config_defaults_off_and_roundtrips_mcp_settings(self):
        self.assertFalse(Config().mcp_enabled)
        self.assertEqual(Config().mcp_host, "127.0.0.1")
        self.assertEqual(Config().mcp_port, 8765)
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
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
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["--home", path, "mcp-key"]), 0)
            created = json.loads(output.getvalue())
            key = created["key"]
            self.assertEqual(len(key), 43)
            self.assertEqual(Config.load(Path(path)).mcp_bearer_key, key)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["--home", path, "mcp", "enable", "--host", "0.0.0.0"]), 0)
                self.assertEqual(main(["--home", path, "mcp", "status"]), 0)
            self.assertNotIn(key, output.getvalue())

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
