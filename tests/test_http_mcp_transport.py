import asyncio
import json
import socket
import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from wechat2dot.http_mcp import serve_http_mcp
from wechat_dot_bridge.store import Store


def _write_tls_pair(root):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback MCP test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = root / "mcp-test-ca.pem", root / "mcp-test-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    cert_path.chmod(0o600)
    key_path.chmod(0o600)
    return cert_path, key_path


class StreamableHTTPTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_tls_endpoint_requires_bearer_and_serves_mcp_over_https(self):
        with tempfile.TemporaryDirectory() as path:
            from wechat2dot.platform import private_directory

            root = private_directory(Path(path) / "tls")
            cert, private_key = _write_tls_pair(root)
            context = ssl.create_default_context(cafile=str(cert))
            store = Store(Path(path) / "state")
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            token = "A" * 43
            server = asyncio.create_task(serve_http_mcp(
                "127.0.0.1", port, token, None, store, (), str(cert), str(private_key)))

            def request(body, authenticated=True, session_id=None):
                headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                           "MCP-Protocol-Version": "2025-11-25"}
                if authenticated:
                    headers["Authorization"] = "Bearer " + token
                if session_id:
                    headers["Mcp-Session-Id"] = session_id
                req = Request(f"https://127.0.0.1:{port}/mcp/", data=json.dumps(body).encode(),
                              headers=headers, method="POST")
                with urlopen(req, timeout=2, context=context) as response:
                    return response.status, dict(response.headers), json.loads(response.read())

            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "tls-acceptance", "version": "1"}}}
            try:
                deadline = asyncio.get_running_loop().time() + 5
                while True:
                    if server.done():
                        server.result()
                    try:
                        try:
                            await asyncio.to_thread(request, init, False)
                        except HTTPError as error:
                            self.assertEqual(error.code, 401)
                        else:
                            self.fail("HTTPS MCP accepted an unauthenticated request")
                        status, headers, body = await asyncio.to_thread(request, init)
                        self.assertEqual(status, 200)
                        sid = next(value for name, value in headers.items() if name.lower() == "mcp-session-id")
                        status, _, listed = await asyncio.to_thread(
                            request, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, True, sid)
                        self.assertEqual(status, 200)
                        self.assertEqual({tool["name"] for tool in listed["result"]["tools"]},
                                         {"submit_dot_task", "get_dot_task", "get_wechat_status"})
                        self.assertEqual(body["result"]["serverInfo"]["name"], "wechat2dot")
                        break
                    except OSError:
                        if asyncio.get_running_loop().time() >= deadline:
                            self.fail("HTTPS MCP listener did not become ready")
                        await asyncio.sleep(0.05)
            finally:
                server.cancel()
                try:
                    await server
                except asyncio.CancelledError:
                    pass
                store.close()

    async def test_real_loopback_endpoint_initializes_and_lists_only_allowlisted_tools(self):
        with tempfile.TemporaryDirectory() as path:
            store = Store(Path(path) / "state")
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
