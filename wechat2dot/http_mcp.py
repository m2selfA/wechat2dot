"""HTTP MCP profile for the single native wechat2dot worker."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from uuid import uuid4

import mcp_types as types

from wechat_dot_bridge.mcp import MCPServer
from wechat_dot_bridge.sdk_adapter import SDKAdapter


def new_bearer_key() -> str:
    """Create 256 bits of URL-safe bearer entropy."""
    return secrets.token_urlsafe(32)


def validate_listener(host: str, port: int, key: str, tls_cert: str = "", tls_key: str = "") -> tuple[str, int]:
    """Validate IP bind, remote Bearer auth, and direct TLS requirements."""
    if not isinstance(host, str) or not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("invalid_mcp_listener")
    if not isinstance(tls_cert, str) or not isinstance(tls_key, str):
        raise ValueError("invalid_mcp_tls_config")
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("invalid_mcp_tls_config")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("invalid_mcp_listener") from None
    if not 1 <= port <= 65535:
        raise ValueError("invalid_mcp_listener")
    if not address.is_loopback and (
        not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", key)
    ):
        raise ValueError("mcp_remote_key_required")
    if key and not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", key):
        raise ValueError("invalid_mcp_remote_key")
    if not address.is_loopback and not tls_cert:
        raise ValueError("mcp_remote_tls_required")
    return str(address), port


def validate_tls_files(cert_path: str, key_path: str) -> None:
    """Require an absolute, owner-private PEM certificate/key pair that loads."""
    try:
        cert, key = Path(cert_path), Path(key_path)
        if (not cert.is_absolute() or not key.is_absolute() or cert.is_symlink() or key.is_symlink()
                or not cert.is_file() or not key.is_file()):
            raise ValueError
        if os.name == "posix":
            for path in (cert, key):
                info = path.stat()
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                    raise ValueError
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
    except (OSError, ssl.SSLError, TypeError, ValueError):
        raise ValueError("invalid_mcp_tls_files") from None


def authorize_request(headers, key: str) -> bool:
    """Check an exact Bearer credential without returning/logging its value."""
    if not key:
        return True
    supplied = headers.get("authorization", "")
    expected = "Bearer " + key
    return isinstance(supplied, str) and hmac.compare_digest(supplied, expected)


class BearerAuth:
    """ASGI middleware enabled whenever a bearer key is configured."""

    def __init__(self, app, key: str):
        self.app, self.key = app, key

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") not in {"/mcp", "/mcp/"}:
            await self.app(scope, receive, send)
            return
        auth_values = [value.decode("latin1") for name, value in scope.get("headers", [])
                       if name.decode("latin1").lower() == "authorization"]
        if len(auth_values) != 1 or not authorize_request({"authorization": auth_values[0]}, self.key):
            body = b'{"error":"unauthorized"}'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode()),
                                    (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


class RequestRateLimit:
    """Bound unauthenticated and authenticated MCP traffic per socket peer."""

    def __init__(self, app, capacity=60, refill_per_second=1.0, max_peers=1024):
        self.app = app
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.max_peers = max_peers
        self.lock = threading.Lock()
        self.buckets = OrderedDict()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") not in {"/mcp", "/mcp/"}:
            await self.app(scope, receive, send)
            return
        peer = scope.get("client")
        address = str(peer[0]) if peer else "unknown"
        now = time.monotonic()
        with self.lock:
            tokens, updated = self.buckets.get(address, (self.capacity, now))
            tokens = min(self.capacity, tokens + max(0.0, now - updated) * self.refill_per_second)
            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self.buckets[address] = (tokens, now)
            self.buckets.move_to_end(address)
            while len(self.buckets) > self.max_peers:
                self.buckets.popitem(last=False)
        if not allowed:
            body = b'{"error":"rate_limited"}'
            await send({"type": "http.response.start", "status": 429,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode()),
                                    (b"retry-after", b"1"), (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


MAX_TASKS = 4096


TASK_TOOLS = [
    {
        "name": "submit_dot_task",
        "description": "Send one idempotent text task to the already-bound primary Dot. A returned sent/uncertain state is not completion.",
        "inputSchema": {"type": "object", "properties": {
            "task_key": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
            "text": {"type": "string", "minLength": 1, "maxLength": 16000}},
            "required": ["task_key", "text"], "additionalProperties": False},
    },
    {
        "name": "get_dot_task",
        "description": "Read persisted task state. A reply is completed only when a Dot message explicitly replies to the submitted message; otherwise state remains sent or uncertain.",
        "inputSchema": {"type": "object", "properties": {
            "task_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"}},
            "required": ["task_id"], "additionalProperties": False},
    },
    {
        "name": "get_wechat_status",
        "description": "Read a small redacted status summary for the existing owner binding and native worker.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


class DotTasks:
    """Durable, owner-pinned task submission with conservative reply matching."""

    def __init__(self, store, dot, binding, window):
        self.store, self.dot, self.binding, self.window = store, dot, binding, window
        with self.store._transaction():
            self.store.db.execute("""CREATE TABLE IF NOT EXISTS native_mcp_tasks(
                task_id TEXT PRIMARY KEY, task_key TEXT NOT NULL UNIQUE,
                request_id TEXT NOT NULL UNIQUE, source_id TEXT, task_digest TEXT NOT NULL,
                state TEXT NOT NULL, reply_text TEXT, error TEXT,
                created_at REAL NOT NULL, updated_at REAL NOT NULL)""")
            self.store.db.execute(
                "UPDATE native_mcp_tasks SET state='uncertain',updated_at=? WHERE state='sending'",
                (self.store.clock(),),
            )

    def _row(self, task_id):
        with getattr(self.store, "lock", nullcontext()):
            row = self.store.db.execute(
                "SELECT * FROM native_mcp_tasks WHERE task_id=?", (task_id,)
            ).fetchone()
        if row is None:
            from wechat_dot_bridge.errors import BridgeError
            raise BridgeError("unknown_task")
        return dict(row)

    async def submit(self, task_key: str, text: str):
        from wechat_dot_bridge.errors import BridgeError
        if (not isinstance(task_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", task_key)
                or not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 65536):
            raise BridgeError("invalid_params")
        digest = hashlib.sha256(text.strip().encode("utf-8")).hexdigest()
        with getattr(self.store, "lock", nullcontext()):
            existing = self.store.db.execute(
                "SELECT * FROM native_mcp_tasks WHERE task_key=?", (task_key,)
            ).fetchone()
        if existing:
            if existing["task_digest"] != digest:
                raise BridgeError("task_key_conflict")
            return {"task_id": existing["task_id"], "state": existing["state"],
                    "source_message_id": existing["source_id"], "duplicate": True}
        task_id, request_id, now = uuid4().hex, "mcp_" + uuid4().hex, self.store.clock()
        with self.store._transaction():
            count = self.store.db.execute("SELECT count(*) FROM native_mcp_tasks").fetchone()[0]
            if count >= MAX_TASKS:
                raise BridgeError("task_history_full")
            self.store.db.execute(
                "INSERT INTO native_mcp_tasks VALUES(?,?,?,NULL,?,'sending',NULL,NULL,?,?)",
                (task_id, task_key, request_id, digest, now, now),
            )
        try:
            response = await self.dot.send(
                self.binding.room_id, text.strip(), request_id,
                account_id=self.binding.account_id,
            )
        except Exception:
            # The request may have crossed the wire. Never replay automatically.
            state, error, source_id = "uncertain", "dot_post_result_unknown", None
        else:
            body = response.body if isinstance(response.body, dict) else {}
            source_id = body.get("id")
            if (response.status in (200, 201) and body.get("request_id") == request_id
                    and isinstance(source_id, str) and source_id):
                state, error = "sent", None
            elif response.status >= 500 or 200 <= response.status < 300:
                state, error, source_id = "uncertain", "dot_post_result_unknown", None
            else:
                state, error, source_id = "failed", "dot_rejected", None
        with self.store._transaction():
            self.store.db.execute(
                "UPDATE native_mcp_tasks SET state=?,source_id=?,error=?,updated_at=? WHERE task_id=?",
                (state, source_id, error, self.store.clock(), task_id),
            )
        return {"task_id": task_id, "state": state, "source_message_id": source_id,
                "duplicate": False}

    async def get(self, task_id: str):
        from wechat2dot.dot.client import message_text, sender_of
        row = self._row(task_id)
        source_id = row["source_id"]
        # Recover a POST accepted before a process crash using the exact idempotency request id.
        if row["state"] in {"sending", "uncertain"} and not source_id:
            try:
                page = await self.dot.messages(self.binding.room_id, limit=100,
                                               account_id=self.binding.account_id)
            except Exception:
                page = []
            for item in page:
                if (item.get("request_id") == row["request_id"]
                        and sender_of(item) in self.binding.human_members
                        and isinstance(item.get("id"), str)):
                    source_id = item["id"]
                    with self.store._transaction():
                        self.store.db.execute("UPDATE native_mcp_tasks SET source_id=?,state='sent',error=NULL,updated_at=? WHERE task_id=?",
                                              (source_id, self.store.clock(), task_id))
                    row["state"], row["source_id"], row["error"] = "sent", source_id, None
                    break
        if source_id and row["state"] in {"sent", "uncertain"}:
            try:
                page = await self.dot.messages(self.binding.room_id, limit=100,
                                               account_id=self.binding.account_id)
            except Exception:
                page = []
            for item in page:
                reply_to = item.get("reply_to")
                if (sender_of(item) in self.binding.dot_members and isinstance(reply_to, dict)
                        and reply_to.get("message_id") == source_id and not item.get("deleted_at")):
                    reply = message_text(item)[:16000]
                    with self.store._transaction():
                        self.store.db.execute("UPDATE native_mcp_tasks SET state='completed',reply_text=?,error=NULL,updated_at=? WHERE task_id=?",
                                              (reply, self.store.clock(), task_id))
                    row["state"], row["reply_text"], row["error"] = "completed", reply, None
                    break
        result = {"task_id": row["task_id"], "state": row["state"],
                  "source_message_id": row["source_id"], "error": row["error"]}
        if row["state"] == "completed":
            result["reply_text"] = row["reply_text"]
        return result


class HTTPMCPAdapter(SDKAdapter):
    """Official MCP SDK adapter exposing only this native owner's tool allowlist."""

    def __init__(self, tasks: DotTasks, store):
        self.tasks, self.store = tasks, store
        super().__init__(MCPServer(store, None))
        self.server.middleware[:] = [self._middleware]

    async def _middleware(self, ctx, call_next):
        result = await super()._middleware(ctx, call_next)
        if isinstance(result, dict) and isinstance(result.get("capabilities"), dict):
            result["capabilities"].pop("events", None)
        return result

    async def _events(self, ctx, params):
        from wechat_dot_bridge.errors import BridgeError
        raise BridgeError("unknown_method")

    async def _list_tools(self, ctx, params):
        return types.ListToolsResult(tools=[types.Tool.model_validate(tool) for tool in TASK_TOOLS])

    async def _call_tool(self, ctx, params):
        from jsonschema import Draft202012Validator
        from wechat_dot_bridge.errors import BridgeError
        schemas = {tool["name"]: tool["inputSchema"] for tool in TASK_TOOLS}
        arguments = params.arguments or {}
        if (params.name not in schemas
                or not Draft202012Validator(schemas[params.name]).is_valid(arguments)):
            raise BridgeError("invalid_params")
        if params.name == "submit_dot_task":
            value = await self.tasks.submit(arguments["task_key"], arguments["text"])
        elif params.name == "get_dot_task":
            value = await self.tasks.get(arguments["task_id"])
        else:
            with getattr(self.store, "lock", nullcontext()):
                status = self.store.status(self.tasks.window)
                value = {"bound": bool(self.store.get_binding()), "paused": bool(self.store.get("paused")),
                         "healthy": bool(status.get("healthy", False)),
                         "online": bool(status.get("online", False)),
                         "dot_socket": bool(status.get("socket", False))}
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(value, ensure_ascii=False))],
                                    structuredContent=value, isError=False)


async def serve_http_mcp(host: str, port: int, key: str, tasks: DotTasks, store, allowed_hosts=(),
                         tls_cert: str = "", tls_key: str = ""):
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.applications import Starlette
    from starlette.routing import Mount
    from uvicorn import Config as UvicornConfig, Server as UvicornServer
    from wechat_dot_bridge.sdk_adapter import _private_sdk_logging

    validate_listener(host, port, key, tls_cert, tls_key)
    if tls_cert:
        validate_tls_files(tls_cert, tls_key)
    adapter = HTTPMCPAdapter(tasks, store)
    host_header = f"[{host}]:*" if ":" in host else f"{host}:*"
    host_allowlist = [host_header, *(f"{name}:*" for name in allowed_hosts)]
    manager = StreamableHTTPSessionManager(
        adapter.server, json_response=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=host_allowlist, allowed_origins=[]),
        max_request_body_size=1024 * 1024, max_sessions=64,
    )

    @asynccontextmanager
    async def lifespan(_app):
        with _private_sdk_logging():
            async with manager.run():
                yield

    app = Starlette(routes=[Mount("/mcp", app=manager.handle_request)], lifespan=lifespan)
    if key:
        app = BearerAuth(app, key)
    app = RequestRateLimit(app)
    server = UvicornServer(UvicornConfig(
        app, host=host, port=port, log_config=None,
        access_log=False, proxy_headers=False, log_level="warning", lifespan="on",
        ssl_certfile=tls_cert or None, ssl_keyfile=tls_key or None,
    ))
    server.install_signal_handlers = lambda: None
    serve_task = asyncio.create_task(server.serve())
    try:
        await asyncio.shield(serve_task)
    except asyncio.CancelledError:
        server.should_exit = True
        await serve_task
        raise
