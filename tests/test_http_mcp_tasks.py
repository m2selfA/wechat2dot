import sqlite3
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from wechat2dot.http_mcp import DotTasks
from wechat_dot_bridge.errors import BridgeError


class MemoryStore:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row

    @contextmanager
    def _transaction(self):
        with self.db:
            yield

    @staticmethod
    def clock():
        return time.time()


class FakeDot:
    def __init__(self):
        self.calls = []
        self.page = []
        self.response_status = 201

    async def send(self, room_id, text, request_id, account_id=None):
        self.calls.append((room_id, text, request_id, account_id))
        if self.response_status == 201:
            return SimpleNamespace(status=201, body={"id": "source-1", "request_id": request_id})
        return SimpleNamespace(status=self.response_status, body={})

    async def messages(self, room_id, limit=100, account_id=None):
        return self.page


class DotTaskTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.dot = FakeDot()
        self.binding = SimpleNamespace(room_id="room-1", account_id="account-1",
                                       human_members=("human-1",), dot_members=("dot-1",))
        self.tasks = DotTasks(self.store, self.dot, self.binding, 3600)

    async def test_submission_is_idempotent_and_key_reuse_with_new_text_conflicts(self):
        first = await self.tasks.submit("cycle_20261228", "Do a task")
        second = await self.tasks.submit("cycle_20261228", "Do a task")
        self.assertEqual(first["task_id"], second["task_id"])
        self.assertEqual(first["state"], "sent")
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(self.dot.calls), 1)
        with self.assertRaises(BridgeError) as error:
            await self.tasks.submit("cycle_20261228", "Different task")
        self.assertEqual(error.exception.code, "task_key_conflict")
        self.assertEqual(len(self.dot.calls), 1)

    async def test_only_explicit_dot_reply_to_submitted_message_completes_task(self):
        submitted = await self.tasks.submit("cycle_1", "Do it")
        self.dot.page = [{"id": "reply-1", "account_user_id": "dot-1",
                          "reply_to": {"message_id": "source-1"},
                          "content": {"text": "Done"}}]
        result = await self.tasks.get(submitted["task_id"])
        self.assertEqual(result["state"], "completed")
        self.assertEqual(result["reply_text"], "Done")

    async def test_unlinked_dot_message_never_claims_completion(self):
        submitted = await self.tasks.submit("cycle_2", "Do it")
        self.dot.page = [{"id": "reply-1", "account_user_id": "dot-1",
                          "content": {"text": "Unrelated message"}}]
        result = await self.tasks.get(submitted["task_id"])
        self.assertEqual(result["state"], "sent")
        self.assertNotIn("reply_text", result)

    async def test_rejected_post_is_failed_without_retry(self):
        self.dot.response_status = 403
        result = await self.tasks.submit("cycle_3", "Do it")
        self.assertEqual(result["state"], "failed")
        await self.tasks.submit("cycle_3", "Do it")
        self.assertEqual(len(self.dot.calls), 1)

    async def test_5xx_post_is_uncertain_and_never_replayed(self):
        self.dot.response_status = 503
        first = await self.tasks.submit("cycle_5xx", "Do it")
        again = await self.tasks.submit("cycle_5xx", "Do it")
        self.assertEqual(first["state"], "uncertain")
        self.assertEqual(again["task_id"], first["task_id"])
        self.assertEqual(len(self.dot.calls), 1)

    async def test_task_history_full_fails_closed_without_dot_side_effect(self):
        from wechat2dot import http_mcp
        original = http_mcp.MAX_TASKS
        http_mcp.MAX_TASKS = 0
        try:
            with self.assertRaises(BridgeError) as error:
                await self.tasks.submit("cycle_full", "Do it")
            self.assertEqual(error.exception.code, "task_history_full")
            self.assertEqual(self.dot.calls, [])
        finally:
            http_mcp.MAX_TASKS = original

    async def test_unknown_task_is_not_readable(self):
        with self.assertRaises(BridgeError):
            await self.tasks.get("0" * 32)


if __name__ == "__main__":
    unittest.main()
