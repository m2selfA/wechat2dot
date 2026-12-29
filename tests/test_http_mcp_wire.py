import json
import tempfile
import unittest
from pathlib import Path

from wechat2dot.http_mcp import HTTPMCPAdapter
from wechat_dot_bridge.store import Store


class HTTPMCPWireTests(unittest.TestCase):
    def test_sdk_server_exposes_only_owner_task_allowlist_without_events(self):
        with tempfile.TemporaryDirectory() as path:
            store = Store(Path(path) / "state")
            try:
                adapter = HTTPMCPAdapter(None, store)
                initialized = adapter.handle({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "fixture", "version": "1"}},
                })
                self.assertNotIn("events", initialized["result"]["capabilities"])
                listed = adapter.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                self.assertIn("result", listed, json.dumps(listed))
                names = {tool["name"] for tool in listed["result"]["tools"]}
                self.assertEqual(names, {"submit_dot_task", "get_dot_task", "get_wechat_status"})
                events = adapter.handle({"jsonrpc": "2.0", "id": 3, "method": "events/list", "params": {}})
                self.assertIn("error", events, json.dumps(events))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
