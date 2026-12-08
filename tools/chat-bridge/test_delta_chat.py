from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import queue
from pathlib import Path
import sqlite3
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

import chat
from delta_chat import (CONTACT, PROTOCOL, ROOM, DeltaError, McpClient, Progress,
                        architect_text, bind_room, forward_bot, parse_jsonc, publish_history,
                        read_connection, select_room)


ROOM_ID = 33
AUTHORIZATION = "Bearer example-fixture"


def history_row(msg_id, text, sender=CONTACT, *, own=False, info=False):
    return {"id": msg_id, "chatId": ROOM_ID, "fromContactId": sender,
            "text": text, "fromSelf": own, "isInfo": info}


def room_row(room_id=ROOM_ID, name=ROOM, members=(1, CONTACT), last=None):
    return {"id": room_id, "name": name, "type": "Group", "isEncrypted": True,
            "contactIds": list(members), "lastMessageId": last}


class FixtureMcp:
    def __init__(self):
        self.created = False
        self.history = []
        self.sends = []
        self.reads = []
        self.forwarded = queue.Queue()
        self.created_rooms = []

    def call(self, tool, **args):
        if tool == "status":
            return {"configured": True, "displayName": "Agent"}
        if tool == "list_contacts":
            return {"contacts": [{"id": CONTACT, "keyContact": True, "encryptionAvailable": True}]}
        if tool == "list_chats":
            chats = [room_row(21, "Ark - airgraph")]
            if self.created:
                chats.append(room_row(last=self.history[-1]["id"] if self.history else None))
            return {"chats": chats}
        if tool == "create_room":
            assert not self.created and args == {"name": ROOM, "contact_ids": [CONTACT]}
            self.created = True
            self.created_rooms.append(ROOM_ID)
            return {"chat_id": ROOM_ID}
        assert args["chat_id"] == ROOM_ID
        if tool == "read_messages":
            self.reads.append(dict(args))
            rows = self.history[:]
            if "before_id" in args:
                rows = rows[:next(i for i, row in enumerate(rows) if row["id"] == args["before_id"])]
            return {"messages": rows[-args["limit"]:]}
        if tool == "send_message":
            # During the send, an unread human message is already older than
            # the new outgoing message. Using the send receipt would skip it.
            if args["text"].startswith("ark:"):
                self.history.append(history_row(56, "reply waiting during send"))
            msg_id = 800 + len(self.sends)
            self.history.append(history_row(msg_id, args["text"], 1, own=True))
            self.sends.append(args["text"])
            self.forwarded.put(args["text"])
            return {"message_id": msg_id, "chat_id": ROOM_ID}
        raise AssertionError(tool)


@contextmanager
def serve_mcp(fixture):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/mcp" and self.headers["Authorization"] == AUTHORIZATION
            assert self.headers["Accept"] == "application/json, text/event-stream"
            body = json.load(io.BytesIO(self.rfile.read(int(self.headers["Content-Length"]))))
            assert body["jsonrpc"] == "2.0"
            method = body["method"]
            if method == "initialize":
                assert not self.headers["Mcp-Session-Id"]
                row = {"protocolVersion": PROTOCOL}
            else:
                assert self.headers["Mcp-Session-Id"] == "fixture-session"
                assert self.headers["MCP-Protocol-Version"] == PROTOCOL
                if method == "notifications/initialized":
                    assert "id" not in body
                    self.send_response(202)
                    self.end_headers()
                    return
                assert method == "tools/call"
                params = body["params"]
                row = {"structuredContent": fixture.call(params["name"], **params["arguments"])}
            payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": row})
            use_sse = method != "initialize"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if use_sse else "application/json")
            if not use_sse:
                self.send_header("Mcp-Session-Id", "fixture-session")
            self.end_headers()
            if use_sse:
                self.wfile.write(f'data: {{"method":"notifications/progress"}}\n\ndata: {payload}\n\n'.encode())
            else:
                self.wfile.write(payload.encode())

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/mcp", AUTHORIZATION
        finally:
            server.shutdown()
            worker.join()


class DeltaUnitTests(unittest.TestCase):
    def test_read_connection_from_exact_legacy_entry_without_logging_token(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "opencode.jsonc"
            path.write_text('''{"mcp": {/* do not change the OpenCode toggle */
                "delta-chat-live": {"type":"remote", "enabled":false,
                    "url":"http://localhost/mcp", "headers":{"Authorization":"Bearer example-fixture",},},},}''')
            self.assertEqual(read_connection(path), ("http://localhost/mcp", AUTHORIZATION))
            path.write_text('{"mcp":{"delta-chat-live":{"url":"Bearer example-fixture"}}}')
            with self.assertRaisesRegex(DeltaError, "OpenCode config") as error:
                read_connection(path)
            self.assertNotIn(AUTHORIZATION, str(error.exception))
        self.assertEqual(parse_jsonc(r'{"literal":"/* \\\" // ,}",}'), {"literal": '/* \\" // ,}'})

    def test_room_identity_refuses_protected_room_duplicates_or_other_members(self):
        safe = room_row()
        self.assertEqual(select_room([room_row(21, "Other"), safe]), safe)
        for chats in ([room_row(21)], [safe, room_row(35)], [room_row(members=(1, CONTACT, 12))], []):
            with self.subTest(chats=chats), self.assertRaises(DeltaError):
                select_room(chats, ROOM_ID)

    def test_architect_text_uses_author_not_display_name_and_preserves_lines(self):
        self.assertEqual(architect_text(history_row(5, "first\nsecond  line ")), "first\nsecond  line ")
        for row in (history_row(5, "text", 7), history_row(5, "text", own=True),
                    history_row(5, "text", info=True), history_row(5, "")):
            self.assertIsNone(architect_text(row))
        self.assertEqual(chat.keyed_publish_command(42, 'first\nquit "'), 'publish-once 42 "first\\nquit \\""')

    def test_failed_publication_never_advances_past_unprocessed_history(self):
        mcp = FixtureMcp()
        mcp.history = [history_row(55, "first"), history_row(12, "next")]
        with closing(sqlite3.connect(":memory:")) as db:
            progress = Progress(db)
            failed = []
            publish_history(mcp, progress, ROOM_ID, lambda msg_id, _: failed.append(msg_id))
            self.assertEqual(failed, [55])
            self.assertFalse(progress.processed(55))
            self.assertFalse(progress.processed(12))


class DeltaIntegrationTests(unittest.TestCase):
    def test_fake_mcp_room_history_restart_and_bot_send_order(self):
        fixture = FixtureMcp()
        with serve_mcp(fixture) as connection, tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "delta-chat.sqlite3"
            mcp = McpClient(*connection)
            mcp.initialize()
            published = []

            def publish(msg_id, text):
                published.append((msg_id, text))
                return True

            with closing(sqlite3.connect(path)) as db:
                progress = Progress(db)
                self.assertEqual(bind_room(mcp, progress), ROOM_ID)
                fixture.history += [history_row(95, "a\n b "), history_row(90, "other", 5),
                                    history_row(23, "b"), history_row(5, "info", info=True)]
                forward_bot(mcp, progress, ROOM_ID, "ark", ("entry1", "bot reply\nline two"))
                publish_history(mcp, progress, ROOM_ID, publish, limit=2)
                self.assertEqual(published, [(95, "a\n b "), (23, "b"), (56, "reply waiting during send")])
                self.assertGreaterEqual(len(fixture.reads), 4)
                self.assertEqual(fixture.sends[1:], ["ark: bot reply\nline two"])

            mcp = McpClient(*connection)
            mcp.initialize()
            fixture.history.insert(1, history_row(118, "late, before the old anchor"))
            with closing(sqlite3.connect(path)) as db:
                progress = Progress(db)
                self.assertEqual(bind_room(mcp, progress), ROOM_ID)
                forward_bot(mcp, progress, ROOM_ID, "ark", ("entry1", "bot reply\nline two"))
                publish_history(mcp, progress, ROOM_ID, publish, limit=2)
                self.assertEqual(published[3:], [(118, "late, before the old anchor")])
                self.assertEqual(fixture.created_rooms, [ROOM_ID])
                self.assertEqual(len(fixture.sends), 2)

    def test_wrapper_uses_same_writer_for_terminal_and_delta_chat(self):
        fixture = FixtureMcp()
        fixture.created = True
        fixture.history = [history_row(47, "phone\nline two")]
        commands, terminal = queue.Queue(), queue.Queue()

        def start_node(stack, root, binary, role, bind, events):
            if role in chat.BOT_NAMES:
                events.put((role, {"event": "message", "entry_id": {"ark": "a", "antonych": "b", "windows": "c"}[role] * 64,
                                   "text": f"hi from {role}"}))
            return role, events

        def send_command(child, command):
            role, events = child
            if command.startswith("publish-once "):
                _, key, text = command.split(" ", 2)
                commands.put((role, int(key), json.loads(text)))
                events.put((role, {"event": "publish_committed", "key": int(key)}))
            elif command.startswith("publish "):
                commands.put((role, None, command[8:]))

        def read_console(events, stream):
            for line in iter(terminal.get, None):
                events.put(("console", line))

        def run_wrapper(root, connection, result):
            try:
                chat.run_chat(root, chat.USER, "127.0.0.1", 1701, connection)
            except BaseException as error:
                result.append(error)

        with serve_mcp(fixture) as connection, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for role in chat.roles_for(chat.USER):
                (root / "state" / role).mkdir(parents=True)
            (root / "state" / chat.WRITER / "current.agstore").touch()
            result = []
            with patch.multiple(chat, start_node=start_node, send_command=send_command,
                                read_console=read_console), patch("sys.stdout", io.StringIO()):
                worker = Thread(target=run_wrapper, args=(root, connection, result))
                worker.start()
                try:
                    self.assertEqual(commands.get(timeout=30), (chat.WRITER, 47, "phone\nline two"))
                    terminal.put("terminal input\n")
                    # The exact arrival order of terminal input and a concurrent
                    # phone event is not specified; they share the same writer.
                    self.assertCountEqual([commands.get(timeout=30), commands.get(timeout=30)],
                                          [(chat.WRITER, None, "terminal input"),
                                           (chat.WRITER, 56, "reply waiting during send")])
                    self.assertEqual([fixture.forwarded.get(timeout=30) for _ in chat.BOT_NAMES],
                                     [f"{role}: hi from {role}" for role in chat.BOT_NAMES])
                finally:
                    terminal.put("/quit\n")
                    terminal.put(None)
                    worker.join()
            self.assertEqual(result, [])
            self.assertTrue(commands.empty())


if __name__ == "__main__":
    unittest.main()
