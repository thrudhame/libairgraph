"""The Architect relay's MCP connection and persisted room progress."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import queue
import re
import sqlite3
from threading import Event, Thread
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


ROOM = "Ark \N{EM DASH} airgraph chat"
CONTACT = 11
RELAY = 1  # Delta Chat's self contact, not the account id.
PROTECTED_ROOM = 21
PAGE_SIZE = 100
PROTOCOL = "2025-11-25"


class DeltaError(RuntimeError):
    """Safe diagnostics only; never include the request, headers, or response body."""


class ToolError(DeltaError):
    def __init__(self, tool, detail):
        super().__init__(f"Delta Chat MCP tool failed: {tool}")
        self.detail = detail


class ExpiredSession(DeltaError):
    pass


def parse_jsonc(text):
    # Tokenize strings before comments and keep them opaque through both passes.
    string = r'"(?:\\.|[^"\\])*"'
    uncommented = re.sub(string + r'|//[^\r\n]*|/\*.*?\*/',
                         lambda m: m[0] if m[0].startswith('"') else ' ', text, flags=re.S)
    return json.loads(re.sub(string + r'|,(?=\s*[}\]])',
                             lambda m: m[0] if m[0].startswith('"') else '', uncommented))


def read_connection(path):
    try:
        mcp = parse_jsonc(path.read_text(encoding="utf-8-sig"))["mcp"]
        # The explicitly selected remote lives in the legacy flat V1 syntax on
        # Ark. OpenCode's enabled flag does not change the MCP endpoint itself.
        entry = mcp.get("servers", {}).get("delta-chat-live", mcp.get("delta-chat-live"))
        if entry["type"] != "remote":
            raise ValueError()
        url = entry["url"]
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.fragment):
            raise ValueError()
        authorization, = [v for k, v in entry["headers"].items() if k.lower() == "authorization"]
        substitution = re.fullmatch(r"Bearer \{env:([A-Za-z_][A-Za-z0-9_]*)\}", authorization)
        if substitution:
            authorization = "Bearer " + os.environ[substitution[1]]
        if not re.fullmatch(r"Bearer [A-Za-z0-9._~+/=-]+", authorization):
            raise ValueError()
        return url, authorization
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise DeltaError("Could not load the Delta Chat remote from OpenCode config") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def rpc_response(stream, request_id):
    kind = stream.headers.get_content_type()
    if kind == "application/json":
        row = json.load(stream)
        if isinstance(row, dict) and row.get("id") == request_id:
            return row
    elif kind == "text/event-stream":
        data = []
        for raw in stream:
            line = raw.decode("utf-8").rstrip("\r\n")
            if line.startswith("data:"):
                data.append(line[5:].lstrip(" "))
            elif not line and data:
                row = json.loads("\n".join(data))
                if isinstance(row, dict) and row.get("id") == request_id:
                    return row
                data.clear()
    raise DeltaError("Missing Delta Chat MCP response")


class McpClient:
    def __init__(self, url, authorization):
        self.url, self.authorization = url, authorization
        self.session, self.protocol, self.next_id = None, None, 0
        # Do not disclose the bearer credential to redirects or HTTP proxies.
        self.http = build_opener(ProxyHandler({}), NoRedirect())

    def exchange(self, method, params=None, *, notification=False):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notification:
            self.next_id += 1
            body["id"] = self.next_id
        headers = {"Authorization": self.authorization, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.protocol:
            headers["MCP-Protocol-Version"] = self.protocol
        try:
            request = Request(self.url, data=json.dumps(body).encode(), headers=headers, method="POST")
            with self.http.open(request, timeout=15) as response:
                if notification:
                    return None
                row = rpc_response(response, body["id"])
                if "error" in row or not isinstance(row.get("result"), dict):
                    raise DeltaError(f"Delta Chat MCP rejected {method}")
                if method == "initialize":
                    self.session = response.headers.get("Mcp-Session-Id")
                return row["result"]
        except HTTPError as error:
            error.close()
            if error.code == 404 and self.session:
                raise ExpiredSession("Delta Chat MCP session expired") from None
            raise DeltaError(f"Delta Chat MCP HTTP {error.code} during {method}") from None
        except (OSError, URLError, http.client.HTTPException, ValueError):
            raise DeltaError(f"Delta Chat MCP transport failed during {method}") from None

    def initialize(self):
        self.session, self.protocol = None, None
        row = self.exchange("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                           "clientInfo": {"name": "airgraph-chat", "version": "1"}})
        version = row.get("protocolVersion")
        if version not in (PROTOCOL, "2025-06-18", "2025-03-26"):
            raise DeltaError("Unsupported Delta Chat MCP protocol version")
        self.protocol = version
        self.exchange("notifications/initialized", notification=True)

    def call(self, tool, **args):
        try:
            result = self.exchange("tools/call", {"name": tool, "arguments": args})
        except ExpiredSession:
            # This specific response rejects the old session before dispatch.
            self.initialize()
            result = self.exchange("tools/call", {"name": tool, "arguments": args})
        detail = result.get("structuredContent")
        if result.get("isError"):
            raise ToolError(tool, detail)
        if not isinstance(detail, dict):
            raise DeltaError(f"Invalid Delta Chat MCP result for {tool}")
        return detail


def valid_id(value):
    return type(value) is int and 0 < value <= 0xffffffff


def select_room(chats, bound=None):
    matches = [chat for chat in chats if chat.get("name") == ROOM or chat.get("id") == bound]
    if not matches and bound is None:
        return None
    if len(matches) == 1:
        chat = matches[0]
        if (valid_id(chat.get("id")) and chat["id"] != PROTECTED_ROOM
                and (bound is None or chat["id"] == bound) and chat.get("name") == ROOM
                and chat.get("type") == "Group" and chat.get("isEncrypted") is True
                and set(chat.get("contactIds", ())) == {RELAY, CONTACT}):
            return chat
    raise DeltaError("Delta Chat room identity or membership does not match")


def recover_room_setup(mcp, error, chats):
    detail = error.detail or {}
    room = detail.get("room", {})
    candidate = room.get("chatId")
    if (detail.get("error") != "incomplete" or not valid_id(candidate) or candidate == PROTECTED_ROOM
            or room.get("completionStopped") or room.get("intendedContactIds") != [CONTACT]):
        raise error
    matches = [chat for chat in chats if chat.get("name") == ROOM]
    if len(matches) != 1 or matches[0].get("id") != candidate:
        raise error
    return mcp.call("create_room", name=ROOM, contact_ids=[CONTACT], resume_chat_id=candidate)


class Progress:
    def __init__(self, db):
        self.db = db
        db.executescript("""
            CREATE TABLE IF NOT EXISTS room (singleton INTEGER PRIMARY KEY CHECK (singleton=1), id INTEGER);
            CREATE TABLE IF NOT EXISTS processed (message INTEGER PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS sent (entry TEXT PRIMARY KEY);
        """)

    def binding(self):
        return self.db.execute("SELECT id FROM room WHERE singleton=1").fetchone()

    def bind(self, room_id):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO room VALUES (1, ?)", (room_id,))

    def processed(self, message_id):
        return self.db.execute("SELECT 1 FROM processed WHERE message=?", (message_id,)).fetchone() is not None

    def process(self, message_id):
        with self.db:
            self.db.execute("INSERT INTO processed VALUES (?)", (message_id,))

    def was_sent(self, entry):
        return self.db.execute("SELECT 1 FROM sent WHERE entry=?", (entry,)).fetchone() is not None

    def sent(self, entry):
        with self.db:
            self.db.execute("INSERT INTO sent VALUES (?)", (entry,))


def list_chats(mcp):
    return mcp.call("list_chats")["chats"]


def send_to_room(mcp, room_id, text):
    if not valid_id(room_id) or room_id == PROTECTED_ROOM:
        raise DeltaError("Invalid Delta Chat send target")
    reply = mcp.call("send_message", chat_id=room_id, text=text)
    if reply.get("chat_id") != room_id or not valid_id(reply.get("message_id")):
        raise DeltaError("Delta Chat send receipt did not match the room")


def bind_room(mcp, progress):
    status = mcp.call("status")
    if status.get("configured") is not True or status.get("displayName") != "Agent":
        raise DeltaError("Delta Chat MCP is not the Agent relay")
    contacts = mcp.call("list_contacts")["contacts"]
    if not any(c.get("id") == CONTACT and c.get("keyContact") is True
               and c.get("encryptionAvailable") is True for c in contacts):
        raise DeltaError("Architect contact 11 is not encryption-ready")

    binding = progress.binding()
    room = select_room(list_chats(mcp), binding[0] if binding else None)
    if room is None:
        if binding:
            raise DeltaError("Previous Delta Chat room creation is uncertain; inspect before retrying")
        progress.bind(None)  # A lost response must never trigger a second creation.
        try:
            created = mcp.call("create_room", name=ROOM, contact_ids=[CONTACT])
        except ToolError as error:
            created = recover_room_setup(mcp, error, list_chats(mcp))
        if not valid_id(created.get("chat_id")) or created["chat_id"] == PROTECTED_ROOM:
            raise DeltaError("Invalid Delta Chat room creation receipt")
        room = select_room(list_chats(mcp), created["chat_id"])
    progress.bind(room["id"])
    if room.get("lastMessageId") is None:
        send_to_room(mcp, room["id"], "Airgraph test chat. Send a text here to publish as Architect.")
    return room["id"]


def read_history(mcp, room_id, limit=PAGE_SIZE, cancelled=lambda: False):
    # Without after_id the server returns the newest page, but orders each page
    # oldest first. Backfill to the beginning, then process the pages in order.
    # A late arrival can sort before any previously seen ID, so use a set as the
    # cursor and revisit history rather than skipping based on a single anchor.
    pages, ids = [], set()
    args = {"chat_id": room_id, "limit": limit}
    while not cancelled():
        page = mcp.call("read_messages", **args)["messages"]
        if not page:
            break
        for message in page:
            msg_id = message.get("id")
            if not valid_id(msg_id) or message.get("chatId") != room_id or msg_id in ids:
                raise DeltaError("Delta Chat history changed during pagination")
            ids.add(msg_id)
        pages.append(page)
        # A page can be short after a concurrent deletion; stop only on empty.
        args["before_id"] = page[0]["id"]
    return (message for page in reversed(pages) for message in page)


def architect_text(message):
    if message.get("fromSelf") or message.get("fromContactId") != CONTACT or message.get("isInfo"):
        return None
    text = message.get("text")
    if not isinstance(text, str):
        raise DeltaError("Missing text field in Architect history")
    return text if text else None


def publish_history(mcp, progress, room_id, publish, *, limit=PAGE_SIZE, cancelled=lambda: False):
    for message in read_history(mcp, room_id, limit, cancelled):
        if cancelled():
            return
        msg_id = message["id"]
        if progress.processed(msg_id):
            continue
        text = architect_text(message)
        if text is not None and not publish(msg_id, text):
            return
        progress.process(msg_id)


def forward_bot(mcp, progress, room_id, bot, message):
    entry, text = message
    if not progress.was_sent(entry):
        select_room(list_chats(mcp), room_id)
        send_to_room(mcp, room_id, f"{bot}: {text}")
        progress.sent(entry)


class RelayWorker:
    def __init__(self, events):
        self.events = events
        self.outbound, self.acks, self.stop = queue.Queue(), queue.Queue(), Event()

    def relay_bot(self, role, message):
        self.outbound.put((role, message))

    def committed(self, msg_id):
        self.acks.put(msg_id)

    def publish(self, msg_id, text):
        if self.stop.is_set():
            return False
        self.events.put(("delta_publish", (msg_id, text)))
        return self.acks.get() == msg_id

    def run(self, db_path, mcp):
        try:
            mcp.initialize()
            with closing(sqlite3.connect(db_path)) as db:
                progress = Progress(db)
                room_id = bind_room(mcp, progress)
                self.events.put(("delta_ready", room_id))
                while not self.stop.is_set():
                    try:
                        publish_history(mcp, progress, room_id, self.publish, cancelled=self.stop.is_set)
                    except ToolError as error:
                        # A before_id removed during a sweep: no rows have been
                        # published from that sweep. Reread on the next iteration.
                        if error.detail != {"error": "not_found"}:
                            raise
                    try:
                        work = self.outbound.get(timeout=2)
                    except queue.Empty:
                        continue
                    if work is not None and not self.stop.is_set():
                        forward_bot(mcp, progress, room_id, *work)
        except DeltaError as error:
            self.events.put(("delta_error", str(error)))
        except Exception:
            # Malformed remote data/sqlite errors must not leak credential values.
            self.events.put(("delta_error", "Delta Chat worker failed; check the relay and local state"))

    def close(self, thread):
        self.stop.set()
        self.outbound.put(None)
        self.acks.put(None)
        thread.join()


def start_relay(stack, state, events, connection):
    relay = RelayWorker(events)
    thread = Thread(target=relay.run, args=(state / "delta-chat.sqlite3", McpClient(*connection)))
    thread.start()
    stack.callback(relay.close, thread)
    return relay


def open_code_path():
    return Path.home() / ".config" / "opencode" / "opencode.jsonc"
