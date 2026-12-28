import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wechat2dot.config import Config
from wechat2dot.dot.http import Http


class ConfiguredChatGPTProxyTests(unittest.IsolatedAsyncioTestCase):
    def test_chatgpt_proxy_roundtrips_in_private_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "config"
            Config(credentials="file").save(root)
            self.assertNotIn("chatgpt_proxy", (root / "config.toml").read_text())
            config = Config(credentials="file", chatgpt_proxy="http://127.0.0.1:10920")
            config.save(root)
            self.assertEqual(Config.load(root).chatgpt_proxy, "http://127.0.0.1:10920")

    def test_chatgpt_proxy_rejects_non_loopback_or_malformed_values(self):
        for proxy in (
            "http://192.168.1.1:10920",
            "http://localhost:10920",
            "https://127.0.0.1:10920",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:10920/path",
            "fixture-invalid-proxy",
        ):
            with self.subTest(proxy=proxy), self.assertRaises(ValueError):
                Config(chatgpt_proxy=proxy).validate()

    async def test_dot_http_uses_only_its_explicit_proxy(self):
        class Content:
            async def iter_chunked(self, _size):
                yield b"{}"

        class Response:
            status = 200
            headers = {}
            content = Content()

        class Context:
            async def __aenter__(self):
                return Response()

            async def __aexit__(self, *_args):
                return False

        class Session:
            closed = False

            def __init__(self):
                self.options = None
                self.get_options = None

            def request(self, _method, _url, **options):
                self.options = options
                return Context()

            def get(self, _url, **options):
                self.get_options = options
                return Context()

        session = Session()
        client = Http(session=session, dns="system", proxy="http://127.0.0.1:10920")
        await client.request("GET", "https://chatgpt.com/")
        await client.fetch("https://files.chatgpt.com/result", host_ok=lambda _host: True)
        self.assertEqual(session.options["proxy"], "http://127.0.0.1:10920")
        self.assertEqual(session.get_options["proxy"], "http://127.0.0.1:10920")

    async def test_dot_live_socket_uses_configured_proxy_without_ambient_proxy(self):
        import asyncio
        import aiohttp
        from wechat2dot.dot.live import DotLive

        observed = {}

        class Client:
            class HttpConfig:
                dns = "system"
                proxy = "http://127.0.0.1:10920"

            http = HttpConfig()

            async def live_url(self):
                return "wss://ws.chatgpt.com/p3/ws/user/u_1"

        class Session:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def ws_connect(self, _url, **options):
                observed.update(options)
                raise asyncio.CancelledError()

        with patch.object(aiohttp, "ClientSession", return_value=Session()):
            live = DotLive(Client(), lambda *_args: None, lambda: None)
            with self.assertRaises(asyncio.CancelledError):
                await live.run()
        self.assertEqual(observed["proxy"], "http://127.0.0.1:10920")

    async def test_dot_http_disables_ambient_proxy_inheritance(self):
        import aiohttp

        marker = object()
        ambient = {key: "http://127.0.0.1:9999" for key in (
            "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
            "https_proxy", "http_proxy", "all_proxy",
        )}
        with patch.dict(os.environ, ambient), patch.object(
            aiohttp, "ClientSession", return_value=marker
        ) as create:
            client = Http(dns="system")
            self.assertIs(await client._client(), marker)
        self.assertFalse(create.call_args.kwargs["trust_env"])
