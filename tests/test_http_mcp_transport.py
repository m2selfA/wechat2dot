import asyncio
import json
import socket
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from wechat2dot.http_mcp import serve_http_mcp
from wechat_dot_bridge.store import Store


class StreamableHTTPTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_loopback_endpoint_initializes_and_lists_only_allowlisted_tools(self):
        with tempfile.TemporaryDirectory() as path:
            store = Store(path)
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            key = "A" * 43
            server = asyncio.create_task(serve_http_mcp("127.0.0.1", port, key, None, store, ("agent.example.net",)))

            def request(body, session_id=None, authenticated=True, hostname="agent.example.net"):
                headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                           "MCP-Protocol-Version": "2025-11-25",
                           "Host": f"{hostname}:{port}"}
                if session_id:
                    headers["Mcp-Session-Id"] = session_id
                if authenticated:
                    headers["Authorization"] = "Bearer " + key
                req = Request(f"http://127.0.0.1:{port}/mcp/", data=json.dumps(body).encode(),
                              headers=headers, method="POST")
                with urlopen(req, timeout=2) as response:
                    return response.status, dict(response.headers), json.loads(response.read())

            try:
                unauthorized = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}
                deadline = asyncio.get_running_loop().time() + 5
                while True:
                    if server.done():
                        server.result()
                    try:
                        try:
                            await asyncio.to_thread(request, unauthorized, None, False)
                        except HTTPError as error:
                            self.assertEqual(error.code, 401)
                        else:
                            self.fail("HTTP MCP accepted a request without Bearer key")
                        try:
                            await asyncio.to_thread(request, unauthorized, None, True, "unlisted.example.net")
                        except HTTPError as error:
                            self.assertEqual(error.code, 421)
                        else:
                            self.fail("HTTP MCP accepted an unlisted Host")
                        initialized = await asyncio.to_thread(request, {
                            "jsonrpc": "2.0", "id": 1, "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "fixture", "version": "1"}},
                        })
                        break
                    except OSError:
                        if asyncio.get_running_loop().time() >= deadline:
                            self.fail("HTTP MCP listener did not become ready")
                        await asyncio.sleep(0.05)
                status, headers, body = initialized
                self.assertEqual(status, 200)
                self.assertNotIn("events", body["result"]["capabilities"])
                session_id = next((value for name, value in headers.items()
                                   if name.lower() == "mcp-session-id"), None)
                self.assertTrue(session_id, repr(headers))
                _, _, listed = await asyncio.to_thread(request, {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
                }, session_id)
                self.assertEqual({tool["name"] for tool in listed["result"]["tools"]},
                                 {"submit_dot_task", "get_dot_task", "get_wechat_status"})
            finally:
                server.cancel()
                try:
                    await server
                except asyncio.CancelledError:
                    pass
                store.close()


if __name__ == "__main__":
    unittest.main()
