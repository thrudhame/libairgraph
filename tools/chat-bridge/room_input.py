"""Owner-only local request/reply interface to the Architect writer."""

import json
import os
import queue
import socket
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer
import stat
from threading import Thread


SOCKET_NAME = "room-input.sock"
NAMESPACE = 1 << 63


def publication_key(room, message):
    if type(room) is not int or not 0 < room < (1 << 31):
        raise ValueError("Invalid room ID")
    if type(message) is not int or not 0 < message < (1 << 32):
        raise ValueError("Invalid message ID")
    return NAMESPACE | (room << 32) | message


def parse_request(line):
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("Invalid publication request")
    key = publication_key(data.get("room"), data.get("message"))
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Publication text is empty")
    return key, text


def request_publish(path, room, message, text):
    key = publication_key(room, message)
    request = json.dumps({"room": room, "message": message, "text": text}).encode() + b"\n"
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(8)
            client.connect(str(path))
            client.sendall(request)
            with client.makefile("rb") as response:
                return json.loads(response.readline()) == {"committed": key}
    except (OSError, ValueError):
        # Airgraph may have committed without returning the receipt. Repeat
        # the same key, never a plain publish.
        return False


class WriterRequest(StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            key, text = parse_request(self.rfile.readline())
            receipt = queue.Queue(maxsize=1)
            self.server.events.put(("room_publish", (key, text, receipt)))
            response = {"committed": receipt.get(timeout=7)}
        except (OSError, ValueError, queue.Empty):
            response = {"error": "publication not confirmed"}
        try:
            self.wfile.write(json.dumps(response).encode() + b"\n")
        except OSError:
            pass


class WriterSocket(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, events):
        self.events = events
        super().__init__(str(path), WriterRequest)


def stop_room_input(server, thread, path):
    server.shutdown()
    thread.join()
    server.server_close()
    path.unlink()


def start_room_input(stack, control, events):
    path = control / SOCKET_NAME
    try:
        old = path.lstat()
    except FileNotFoundError:
        pass
    else:
        # The Architect writer lock is already held when this runs.
        if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.getuid():
            raise ValueError("Unsafe Architect room input path")
        path.unlink()
    server = WriterSocket(path, events)
    path.chmod(0o600)
    thread = Thread(target=server.serve_forever)
    thread.start()
    stack.callback(stop_room_input, server, thread, path)
