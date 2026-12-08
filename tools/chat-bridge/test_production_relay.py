from contextlib import ExitStack, closing
import io
import json
from pathlib import Path
import queue
import sqlite3
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from delta_chat import DeltaError, McpClient
from production_relay import (ROOMS, SESSION_ID, CursorStore, dry_run, relay_once,
                              read_log_row, read_production_connection, subscribe_rooms)
from room_input import SOCKET_NAME, parse_request, publication_key, request_publish, start_room_input
from test_delta_chat import serve_mcp


def row(room, msg_id, text, sender=11, own=False):
    return {"id": msg_id, "chatId": room, "fromContactId": sender, "fromSelf": own,
            "isInfo": False, "text": text}


class ProductionFixture:
    def __init__(self):
        self.history = {r: [row(r, boundary, "already handled")]
                        for r, (_, _, boundary) in ROOMS.items()}
        self.send_behavior = {}
        self.sent, self.subscribed = [], []

    def call(self, tool, **args):
        if tool == "list_chats":
            return {"chats": [{"id": room, "name": name, "contactIds": [1, 11], "type": "Group",
                               "isEncrypted": True, "lastMessageId": self.history[room][-1]["id"]}
                              for room, (name, _, _) in ROOMS.items()]}
        room = args["chat_id"]
        assert room in ROOMS
        if tool == "room_subscribe":
            assert args["session_id"] == SESSION_ID
            self.subscribed.append(room)
            return {"currentRecipient": True}
        if tool == "read_messages":
            history = self.history[room]
            after = next(i for i, msg in enumerate(history) if msg["id"] == args["after_id"])
            return {"messages": history[after + 1:][:args["limit"]]}
        if tool == "send_message":
            self.sent.append((room, args["text"]))
            action = self.send_behavior.get(room, "normal")
            msg_id = 700 + len(self.sent)
            if action != "missing":
                self.history[room].append(row(room, msg_id, args["text"], sender=1, own=True))
            # An unverifiable receipt exercises the same durable recovery path
            # as losing the response, without disrupting the fixture HTTP stream.
            return {"chat_id": room, "message_id": msg_id if action == "normal" else None}
        raise AssertionError(tool)


def make_log(path, *rows):
    with path.open("w", encoding="utf-8") as file:
        for i, bot in enumerate(["ark"] * 11):
            file.write(json.dumps({"bot": bot, "text": "old", "entry_id": f"{i:064x}"}) + "\n")
        for i, (bot, text) in enumerate(rows, 11):
            file.write(json.dumps({"bot": bot, "text": text, "entry_id": f"{i:064x}"}) + "\n")


class ProductionTests(unittest.TestCase):
    def test_production_overlay_selects_only_runtime_relay(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "overlay.json"
            plugins = [{}] * 8 + [{"options": {"relays": {"delta-chat": {
                "url": "http://delta-chat-mcp.home:8080/mcp", "headers": {"Authorization": "Bearer example"},
            }}}}]
            path.write_text(json.dumps({"plugins": plugins}))
            self.assertEqual(read_production_connection(path)[1], "Bearer example")
            path.write_text(json.dumps({"plugins": plugins[:8]}))
            with self.assertRaisesRegex(DeltaError, "OpenCode overlay"):
                read_production_connection(path)

    def test_room_input_receipt_is_keyed_and_owner_only(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            events, received = queue.Queue(), []
            start_room_input(stack, root, events)

            def receive():
                role, (key, text, receipt) = events.get(timeout=8)
                received.append((role, key, text))
                receipt.put_nowait(key)

            thread = Thread(target=receive)
            thread.start()
            self.assertTrue(request_publish(root / SOCKET_NAME, 22, 500, "@ark line\nnext"))
            thread.join()
            key = publication_key(22, 500)
            self.assertEqual(received, [("room_publish", key, "@ark line\nnext")])
            self.assertNotEqual(key, publication_key(23, 500))
            self.assertEqual((root / SOCKET_NAME).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            parse_request(b'{"room":22,"message":false,"text":"bad"}')

    def test_fake_mcp_migration_two_directions_and_reopen(self):
        fixture = ProductionFixture()
        for room in ROOMS:
            fixture.history[room].extend([row(room, 500 + room, "own", sender=1, own=True),
                                          row(room, 600 + room, "actual user input")])
        with tempfile.TemporaryDirectory() as temp, serve_mcp(fixture) as connection:
            root = Path(temp)
            log, path = root / "incoming.jsonl", root / "relay.sqlite3"
            make_log(log, ("ark", "Linux answer"), ("antonych", "Mac answer"), ("windows", "Windows answer"))
            mcp = McpClient(*connection)
            mcp.initialize()
            dry_run(mcp)
            self.assertEqual(fixture.sent, [])
            self.assertEqual(fixture.subscribed, [])
            subscribe_rooms(mcp)
            self.assertEqual(fixture.subscribed, [22, 23, 24])
            requests = []

            def publish(room, msg_id, text):
                requests.append((room, msg_id, text))
                return msg_id != 622 or requests.count((room, msg_id, text)) > 1

            for _ in range(3):
                with closing(sqlite3.connect(path)) as db:
                    store = CursorStore(db, log)
                    relay_once(mcp, store, log, publish)
            self.assertEqual(requests, [
                (22, 622, "@ark actual user input"), (23, 623, "@antonych actual user input"),
                (24, 624, "@windows actual user input"), (22, 622, "@ark actual user input"),
            ])
            self.assertEqual(fixture.sent, [(22, "Linux answer"), (23, "Mac answer"), (24, "Windows answer")])
            with closing(sqlite3.connect(path)) as db:
                store = CursorStore(db, log)
                for room in ROOMS:
                    self.assertEqual(store.get(room)["incoming"], 600 + room)
                    self.assertEqual(store.get(room)["line"], 14)
                current = store.get(22)
                log.write_text("")
                with self.assertRaisesRegex(DeltaError, "replaced or truncated"):
                    read_log_row(log, current["inode"], current["offset"])

    def test_fake_mcp_lost_receipt_recovers_and_unverified_room_pauses(self):
        fixture = ProductionFixture()
        fixture.send_behavior = {22: "lost", 23: "missing"}
        with tempfile.TemporaryDirectory() as temp, serve_mcp(fixture) as connection:
            root = Path(temp)
            log, path = root / "incoming.jsonl", root / "relay.sqlite3"
            make_log(log, ("ark", "exact\nanswer"), ("antonych", "ambiguous reply"),
                     ("windows", "Windows answer"), ("windows", "Another answer"))
            mcp = McpClient(*connection)
            mcp.initialize()
            errors = io.StringIO()
            for _ in range(4):
                with closing(sqlite3.connect(path)) as db, patch("sys.stderr", errors):
                    store = CursorStore(db, log)
                    relay_once(mcp, store, log, lambda *_: True)
            self.assertEqual(fixture.sent.count((22, "exact\nanswer")), 1)
            self.assertEqual(fixture.sent.count((23, "ambiguous reply")), 2)
            self.assertIn((24, "Another answer"), fixture.sent)
            self.assertIn("room 23 paused: log line 13", errors.getvalue())
            with closing(sqlite3.connect(path)) as db:
                store = CursorStore(db, log)
                self.assertEqual(store.get(23)["paused"], 1)
                self.assertEqual(store.get(23)["line"], 12)
                self.assertEqual(store.get(22)["last_send"], 701)


if __name__ == "__main__":
    unittest.main()
