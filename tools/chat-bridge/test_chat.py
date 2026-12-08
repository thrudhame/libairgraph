from contextlib import closing
import io
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import tempfile
from threading import Event, Thread, get_ident
import unittest
from unittest.mock import Mock, call, patch

import chat


ENTRY = "f" * 64
MESSAGE = {"event": "message", "entry_id": ENTRY, "text": "hello from architect"}
CONFIG = {"model": "opencode/test-free", "argv": ["podman", "run", "--rm", "image"]}


class ChatTests(unittest.TestCase):
    def test_roles_are_one_way_and_each_has_a_writer(self):
        self.assertEqual(chat.roles_for("architect"), ("writer", "ark", "antonych", "windows"))
        for peer in ("ark", "antonych", "windows"):
            self.assertEqual(chat.roles_for(peer), ("writer", "architect"))

    def test_only_actual_text_messages_are_used(self):
        self.assertEqual(chat.message_from(MESSAGE), (ENTRY, MESSAGE["text"]))
        for row in ({}, dict(MESSAGE, event="show"), dict(MESSAGE, entry_id="bad"), dict(MESSAGE, text=None)):
            self.assertIsNone(chat.message_from(row))

    def test_console_and_one_line_publish(self):
        self.assertEqual(chat.console_action(None), ("quit", None))
        self.assertEqual(chat.console_action("/quit\n"), ("quit", None))
        self.assertEqual(chat.console_action("/status\n"), ("status", None))
        self.assertEqual(chat.console_action("\r\n"), ("ignore", None))
        self.assertEqual(chat.console_action("quit\n"), ("publish", "publish quit"))
        self.assertEqual(chat.publish_command("line\nquit\x1b"), "publish line quit")
        with self.assertRaises(ValueError):
            chat.publish_command("\n")

    def test_durable_claim_survives_reopen(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "db"
            first = sqlite3.connect(path)
            self.assertTrue(chat.claim_entry(first, ENTRY))
            first.close()
            again = sqlite3.connect(path)
            self.assertFalse(chat.claim_entry(again, ENTRY))
            self.assertTrue(chat.claim_entry(again, "a" * 64))
            again.close()

    def test_bot_only_replies_once_to_architect_reader(self):
        claim, jobs = Mock(side_effect=[True, False]), queue.Queue()
        message = chat.message_from(MESSAGE)
        for source in ("writer", "ark", "antonych", "windows"):
            chat.queue_reply(source, message, "windows", claim, jobs)
        claim.assert_not_called()
        for _ in range(2):
            chat.queue_reply("architect", message, "windows", claim, jobs)
        self.assertEqual(claim.call_args_list, [call(ENTRY), call(ENTRY)])
        self.assertEqual(jobs.get_nowait(), message)
        self.assertTrue(jobs.empty())

    def test_model_queue_selects_addressed_bot_and_strips_address(self):
        for text, expected in (("@windows ping", {"windows": "ping"}),
                               ("@antonych hello\nagain", {"antonych": "hello\nagain"}),
                               ("@ark hi", {"ark": "hi"}),
                               ("@unknown ping", {}), ("@windows ", {}),
                               ("say @windows ping", dict.fromkeys(chat.BOT_NAMES, "say @windows ping")),
                               ("ping", dict.fromkeys(chat.BOT_NAMES, "ping"))):
            for name in chat.BOT_NAMES:
                with self.subTest(text=text, name=name):
                    claim, jobs = Mock(return_value=True), queue.Queue()
                    chat.queue_reply(chat.USER, (ENTRY, text), name, claim, jobs)
                    if name in expected:
                        claim.assert_called_once_with(ENTRY)
                        self.assertEqual(jobs.get_nowait(), (ENTRY, expected[name]))
                    else:
                        claim.assert_not_called()
                    self.assertTrue(jobs.empty())

    @unittest.skipUnless(sys.platform.startswith("linux"), "local control uses Linux FIFO semantics")
    def test_control_fifo_and_log_flow_through_architect_event_loop(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for role in chat.roles_for(chat.USER):
                (root / "state" / role).mkdir(parents=True)
            (root / "state" / chat.WRITER / "current.agstore").touch()
            log = root / "control" / "incoming.jsonl"
            log.parent.mkdir(mode=0o700)
            log.write_text('{"prior":true}\n', encoding="utf-8")
            log.chmod(0o600)
            ready, received = Event(), queue.Queue()
            errors = []
            reply = 'pong\nsecond line "quoted"'

            def start_node(stack, root, binary, role, bind, events):
                return role, events

            def send_command(node, command):
                role, events = node
                if command == "status":
                    if role == chat.WRITER:
                        received.put(log.read_text(encoding="utf-8"))
                else:
                    events.put(("windows", dict(MESSAGE, text=reply)))
                    received.put((role, command))

            def read_console(events, stream):
                events.put(("console", None))
                ready.set()

            def run_wrapper():
                try:
                    chat.run_chat(root, chat.USER, "127.0.0.1", 1701, local_control=True)
                except BaseException as error:
                    errors.append(error)
                    ready.set()

            with patch.multiple(chat, start_node=start_node, send_command=send_command,
                                read_console=read_console), patch("sys.stdout", io.StringIO()):
                worker = Thread(target=run_wrapper)
                worker.start()
                self.assertTrue(ready.wait(10))  # deadlock guard, not a speed assertion
                self.assertFalse(errors)
                fifo = root / "control" / "publish.fifo"
                fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                try:
                    os.write(fd, b"@windows")
                    os.write(fd, b" ping\n")
                    self.assertEqual(received.get(timeout=10), (chat.WRITER, "publish @windows ping"))
                    os.write(fd, b"/status\n")
                    prior, row = map(json.loads, received.get(timeout=10).splitlines())
                    self.assertEqual(prior, {"prior": True})
                    self.assertEqual({k: v for k, v in row.items() if k != "ts"},
                                     {"bot": "windows", "text": reply, "entry_id": ENTRY})
                    self.assertIsInstance(row["ts"], str)
                finally:
                    os.write(fd, b"/quit\n")
                    os.close(fd)
                    worker.join(timeout=10)
                self.assertFalse(worker.is_alive())
            self.assertFalse(errors)
            self.assertEqual(fifo.stat().st_mode & 0o777, 0o600)
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)

    def test_model_args_are_fresh_free_and_not_shell(self):
        args = chat.model_args(CONFIG, "ark", "--auto; hi")
        self.assertEqual(args[:-1], CONFIG["argv"] + ["--standalone", "run", "--model",
                                                      "opencode/test-free", "--format", "json"])
        self.assertIn("Architect: --auto; hi", args[-1])
        with self.assertRaises(ValueError):
            chat.model_args(dict(CONFIG, model="opencode/paid"), "ark", "hi")

    def test_model_args_request_brief_friendly_replies_without_reasoning(self):
        prompt = chat.model_args(CONFIG, "antonych", "hi", "Machine: Apple Silicon Mac.")[-1]
        self.assertIn("You are antonych, a friendly test participant", prompt)
        self.assertIn("Reply in one or two sentences, no reasoning shown.", prompt)
        self.assertIn("Answer from these facts only; if something is not in them, say you don't know.", prompt)
        self.assertIn("Machine: Apple Silicon Mac.", prompt)
        self.assertTrue(prompt.endswith("\n\nArchitect: hi"))

    def test_node_observations_scope_contacts_pulls_and_capacity_to_one_ring(self):
        view = chat.NodeObservations()
        view.observe({"event": "local_ready", "ring_id": "one", "edition": 7})
        view.observe({"event": "remote_joined", "pointer": "10.0.0.1:1700"})
        view.observe({"event": "pull_finished", "pull": 3, "depth": 4})
        view.observe({"event": "request_path", "reason": "session_slots", "occupied": 128, "bound": 128})
        self.assertEqual(view.snapshot({"ring_id": "one"}), {
            "edition": 7, "peers": ("10.0.0.1:1700",), "pulls": ((3, 4),),
            "capacity": {"session_slots": "128/128"},
        })
        self.assertEqual(view.snapshot({"ring_id": "two"}), {})
        view.observe({"event": "durable_ring", "ring_id": "two", "edition": 8})
        self.assertEqual(view.snapshot({"ring_id": "two"}), {"edition": 8, "peers": (), "pulls": (), "capacity": {}})

    def test_prompt_facts_only_include_selected_config_and_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "seeds.txt").write_text("10.0.0.1:1700\n")
            (root / "bot-setup.json").write_text(json.dumps({
                "machine": "Mac", "revision": "abc123", "server": "http://models.home/v1", "seed_label": "CT 814",
                "headers": "credential fixture must not appear",
            }))
            setup = chat.bot_setup(root, CONFIG, "10.0.0.2:1700", "10.0.0.2:1701")
            status = {"sampled_at": "test time", "online": True, "airplane": False, "ring_id": "one", "foreground": 2,
                      "observations": {"edition": 7, "peers": ("10.0.0.1:1700",), "pulls": ((3, 4),),
                                       "capacity": {"queue_count": "64/64"}}}
            facts = chat.prompt_facts(setup, status)
            for expected in ("CT 814 at 10.0.0.1:1700", "abc123", "edition=7", "open foreground asks=2",
                             "not current membership", "completed pulls: 3 (depth 4)", "queued transfers 64/64"):
                self.assertIn(expected, facts)
            self.assertNotIn("credential", facts)
            self.assertNotIn("podman", facts)
            missing = chat.prompt_facts(setup, None)
            self.assertIn("Current network state is unknown", missing)
            self.assertNotIn("64/64", missing)

    def test_writer_status_timeout_does_not_reuse_an_old_sample(self):
        events = queue.Queue()
        self.assertIsNone(chat.request_writer_status(events, timeout=0))
        role, receipt = events.get_nowait()
        self.assertEqual(role, "model_status")
        receipt.put_nowait({"ring_id": "old"})
        self.assertIsNone(chat.request_writer_status(events, timeout=0))

    def test_model_timeout_seconds_requires_a_positive_integer_if_present(self):
        self.assertEqual(chat.model_timeout_seconds(CONFIG), 180)
        self.assertEqual(chat.model_timeout_seconds(dict(CONFIG, timeout_seconds=1)), 1)
        for value in (0, -1, True, False, 600.0, "600", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "timeout_seconds.*positive integer"):
                    chat.model_timeout_seconds(dict(CONFIG, timeout_seconds=value))

    def test_ask_model_uses_default_or_configured_timeout(self):
        for name, config, seconds in (("ark", CONFIG, 180),
                                      ("antonych", dict(CONFIG, timeout_seconds=600), 600)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as workspace:
                child = Mock(args=["model"], **{"poll.return_value": None})
                stop = Mock(**{"is_set.return_value": False, "wait.return_value": False})
                with (patch("chat.subprocess.Popen") as spawn,
                      patch("chat.monotonic", side_effect=[1000, 1000 + seconds - 1, 1000 + seconds])):
                    spawn.return_value.__enter__.return_value = child
                    with self.assertRaises(subprocess.TimeoutExpired) as error:
                        chat.ask_model(config, name, "hi", workspace, io.StringIO(), stop)
                self.assertEqual(error.exception.timeout, seconds)
                stop.wait.assert_called_once_with(0.1)
                child.terminate.assert_called_once_with()
                child.wait.assert_called_once_with(timeout=2)

    def test_run_chat_rejects_invalid_timeout_before_starting_processes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            writer = root / "state" / "writer"
            writer.mkdir(parents=True)
            (writer / "current.agstore").touch()
            (root / "model.json").write_text(json.dumps(dict(CONFIG, timeout_seconds=True)))
            with (patch("chat.subprocess.run", side_effect=AssertionError("reader import launched")),
                  patch("chat.subprocess.Popen", side_effect=AssertionError("child launched"))):
                with self.assertRaisesRegex(ValueError, "timeout_seconds.*positive integer"):
                    chat.run_chat(root, "antonych", "10.1.2.3", 1700)

    def test_model_output_ignores_thinking_tools_and_non_json(self):
        self.assertEqual(chat.model_text('preamble\n{"type":"tool_use"}\n'
                                         '{"type":"reasoning","part":{"text":"secret"}}\n'
                                         '{"type":"text","part":{"text":"hello"}}'), "hello")
        for bad in ('{}', '{"type":"error","error":"unavailable"}'):
            with self.assertRaises(RuntimeError):
                chat.model_text(bad)

    def test_chat_lan_models_are_allowlisted(self):
        for model in ("chat-lan/gemma-4-12b-it-Q4_K_M", "chat-lan/Qwen3.5-9B-Q4_K_M",
                      "chat-lan/Qwen3-4B-Q4_K_M",
                      "chat-lan/gemma4:12b-it-q8_0"):
            self.assertIn(model, chat.model_args(dict(CONFIG, model=model), "ark", "hi"))
        with self.assertRaises(ValueError):
            chat.model_args(dict(CONFIG, model="chat-lan/other"), "ark", "hi")

    def test_catalog_big_pickle_is_allowlisted(self):
        args = chat.model_args(dict(CONFIG, model="opencode/big-pickle"), "ark", "hi")
        self.assertEqual(args[args.index("--model") + 1], "opencode/big-pickle")
        with self.assertRaises(ValueError):
            chat.model_args(dict(CONFIG, model="other/big-pickle"), "ark", "hi")

    def test_structured_429_survives_nonzero_exit(self):
        row = json.dumps({"type": "error", "error": {"status": 429, "retryAfterMs": 85473000}})
        config = dict(CONFIG, argv=[sys.executable, "-c", f"print({row!r}); raise SystemExit(1)"])
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryFile(mode="w+") as log:
            try:
                chat.ask_model(config, "ark", "hi", temp, log)
            except Exception as error:
                self.assertEqual(getattr(error, "status", None), 429, repr(error))
                self.assertEqual(error.retry_after_ms, 85473000)
            else:
                self.fail("429 was ignored")
            log.seek(0)
            self.assertIn(row, log.read())

    def test_retry_delays_budget_terminal_errors_and_cancellation(self):
        def limited(hint):
            try:
                chat.model_text(json.dumps({"type": "error", "error": {"status": 429, "retryAfterMs": hint}}))
            except RuntimeError as error:
                return error
            self.fail("429 was ignored")

        for attempts, waits, cancel, result, reason in (
            ([limited(None), limited(1000), "ok"], [2, 4], False, "ok", "retry"),
            ([limited(6500), limited(23500), "ok"], [6.5, 23.5], False, "ok", "retry"),
            ([limited(25000), limited(5100)], [25], False, None, "budget"),
            ([limited(85473000)], [], False, None, "budget"),
            ([limited(None)] * 3, [2, 4], False, None, "attempts"),
            ([RuntimeError("terminal 429 in text")], [], False, None, "drop"),
            ([limited(None)], [2], True, None, "cancel"),
        ):
            with self.subTest(waits=waits, cancel=cancel, reason=reason):
                answer = Mock(side_effect=attempts)
                stop = Mock(**{"is_set.return_value": False, "wait.return_value": cancel})
                report = Mock()
                self.assertEqual(chat.answer_with_retries(ENTRY, "hi", answer, stop, report), result)
                self.assertEqual(answer.call_args_list, [call("hi")] * len(attempts))
                self.assertEqual(stop.wait.call_args_list, [call(delay) for delay in waits])
                self.assertIn(reason, str(report.call_args_list).lower())

    def test_chat_publishes_fifo_on_main_thread_without_blocking_console(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            writer = root / "state" / "writer"
            writer.mkdir(parents=True)
            (writer / "current.agstore").touch()
            (root / "model.json").write_text(json.dumps(CONFIG))
            owner = get_ident()
            started, status, published = Event(), Event(), Event()
            commands, requests, fact_samples = [], [], []
            channel = None

            def start_node(stack, root, binary, role, bind, events):
                nonlocal channel
                channel = events
                return role

            def read_console(events, stream):
                events.put(("writer", dict(MESSAGE, entry_id="a" * 64)))
                events.put(("architect", dict(MESSAGE, entry_id="bad")))
                events.put(("architect", MESSAGE))
                events.put(("architect", MESSAGE))
                for digit, text in (("b", "malformed"), ("c", "terminal"), ("d", "last")):
                    events.put(("architect", dict(MESSAGE, entry_id=digit * 64, text=text)))
                started.wait(2)
                events.put(("console", "/status"))
                published.wait(2)
                events.put(("console", "/quit"))

            def ask_model(config, name, text, workspace, log, *args, facts):
                requests.append((get_ident(), text))
                fact_samples.append(facts)
                if text == MESSAGE["text"]:
                    with closing(sqlite3.connect(root / "handled.sqlite3")) as db:
                        self.assertEqual(db.execute("SELECT entry FROM handled WHERE entry = ?", (ENTRY,)).fetchone(),
                                         (ENTRY,))
                    started.set()
                    if not status.wait(1):
                        raise RuntimeError("console was blocked by the model")
                if text == "malformed":
                    return chat.model_text("{not JSON")
                if text == "terminal":
                    return chat.model_text('{"type":"error","error":{"status":500}}')
                return "reply\nto " + text

            def send_command(child, command):
                commands.append((get_ident(), child, command))
                if child == "writer" and command == "status":
                    channel.put((child, {"event": "status", "sampled_at": "now", "foreground": len(commands)}))
                if child == "architect" and command == "status":
                    status.set()
                if command == "publish reply to last":
                    published.set()

            with (patch("chat.start_node", start_node), patch("chat.init_reader"),
                  patch("chat.read_console", read_console), patch("chat.ask_model", ask_model),
                  patch("chat.send_command", send_command), patch("chat.sys.stdout", io.StringIO()),
                  patch("chat.sys.stderr", io.StringIO()) as errors):
                chat.run_chat(root, "ark", "10.1.2.3", 1700)
            self.assertEqual([row for row in commands if row[2] != "status"],
                             [(owner, "writer", "publish reply to hello from architect"),
                              (owner, "writer", "publish reply to last")])
            self.assertEqual(commands.count((owner, "writer", "status")), 5)
            self.assertEqual(commands.count((owner, "architect", "status")), 1)
            self.assertEqual(len(set(fact_samples)), 4)
            self.assertTrue(all("Writer status at now" in facts for facts in fact_samples))
            self.assertEqual([text for _, text in requests], [MESSAGE["text"], "malformed", "terminal", "last"])
            self.assertEqual(len({thread for thread, _ in requests}), 1)
            self.assertNotEqual(requests[0][0], owner)
            self.assertIn("no reply text", errors.getvalue())
            self.assertIn("500", errors.getvalue())
            with closing(sqlite3.connect(root / "handled.sqlite3")) as db:
                self.assertFalse(chat.claim_entry(db, ENTRY))
                self.assertTrue(chat.claim_entry(db, "a" * 64))

    def test_quit_cancels_and_reaps_running_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            writer = root / "state" / "writer"
            writer.mkdir(parents=True)
            (writer / "current.agstore").touch()
            row = '{"type":"text","part":{"text":"late reply"}}'
            fake = f"import time; time.sleep(2); print({row!r})"
            (root / "model.json").write_text(json.dumps(dict(CONFIG, argv=[sys.executable, "-c", fake])))
            spawned = Event()
            processes = []
            channel = None
            popen = subprocess.Popen

            def start_node(stack, root, binary, role, bind, events):
                nonlocal channel
                channel = events
                return role

            def send_command(role, command):
                self.assertEqual((role, command), (chat.WRITER, "status"))
                channel.put((role, {"event": "status", "sampled_at": "now"}))

            def start_child(*args, **kwargs):
                child = popen(*args, **kwargs)
                processes.append(child)
                spawned.set()
                return child

            def read_console(events, stream):
                events.put(("architect", MESSAGE))
                spawned.wait(5)
                events.put(("console", "/quit"))

            with (patch("chat.start_node", start_node), patch("chat.init_reader"), patch("chat.read_console", read_console),
                  patch("chat.subprocess.Popen", start_child), patch("chat.send_command", send_command),
                  patch("chat.sys.stdout", io.StringIO()), patch("chat.sys.stderr", io.StringIO())):
                chat.run_chat(root, "ark", "10.1.2.3", 1700)
            for child in processes:
                if child.returncode is None:
                    child.kill()
                    child.wait()
                    self.fail("the model subprocess had not been reaped")
            self.assertEqual(len(processes), 1)
            self.assertNotEqual(processes[0].returncode, 0)
            self.assertIn("cancelled", (root / "logs" / "opencode.log").read_text())

    def test_node_and_console_threads_demultiplex(self):
        events, log = queue.Queue(), io.StringIO()
        source = '{"event":"index_listing"}\n{"event":"message"}\n'
        chat.read_node("ark", io.StringIO(source), log, events)
        self.assertEqual(events.get_nowait(), ("ark", {"event": "message"}))
        self.assertEqual(events.get_nowait(), ("ark", None))
        self.assertEqual(log.getvalue(), source)
        chat.read_console(events, io.StringIO("hello\n"))
        self.assertEqual(events.get_nowait(), ("console", "hello\n"))
        self.assertEqual(events.get_nowait(), ("console", None))

    def test_distinct_state_paths_and_pinned_import(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "airgraph"
            self.assertIn(str(root / "state" / "ark"), chat.node_args(root, binary, "ark", "10.1.2.3:1700"))
            with patch("chat.subprocess.run", return_value=Mock(stdout='{"event":"imported"}\n')) as run:
                chat.init_reader(root, binary, "ark")
                args = run.call_args.args[0]
                self.assertIn(str(root / "bundles" / "ark" / "author.txt"), args)
                self.assertIn(str(root / "bundles" / "ark" / "knowledge.cbor"), args)
                (root / "state" / "ark").mkdir(parents=True)
                chat.init_reader(root, binary, "ark")
                run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
