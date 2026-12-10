"""Five-minute samples of the active CLI process, not the Python/model RSS."""
import os
from pathlib import Path
import subprocess
import sys
from time import time_ns


STORE_FIELDS = ('store_bytes', 'image_bytes', 'body_bytes', 'reference_bytes', 'journal_bytes',
                'body_files', 'reference_files', 'held_for_others')
FIELDS = ('time_ms', 'pid', 'rss_bytes', 'open_files', 'windows_handles', 'threads',
          'cpu_seconds', 'sessions', 'outbound_transfers', 'foreground_asks', 'conversations',
          *STORE_FIELDS, 'messages_sent', 'messages_received')


def cpu_seconds(text):
    days, sep, clock = text.partition('-')
    parts = list(map(float, (clock if sep else days).split(':')))
    return sum(x * 60**i for i, x in enumerate(reversed(parts))) + (int(days) * 86400 if sep else 0)


def windows_metrics(text):
    rss, handles, threads, millis = text.split(',')
    return int(rss), '', int(handles), int(threads), float(millis) / 1000


def process_metrics(pid):
    def run(*argv):
        return subprocess.check_output(argv, text=True, timeout=10).strip()

    if sys.platform.startswith('linux'):
        root = Path(f'/proc/{pid}')
        stat = (root / 'stat').read_text().rsplit(')', 1)[1].split()
        return (int(stat[21]) * os.sysconf('SC_PAGE_SIZE'), len(list((root / 'fd').iterdir())),
                '', int(stat[17]), (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK'))
    if sys.platform == 'darwin':
        rss, cpu = run('/bin/ps', '-p', str(pid), '-o', 'rss=', '-o', 'time=').split()
        files = run('/usr/sbin/lsof', '-w', '-a', '-p', str(pid), '-Ff').splitlines()
        fds = sum(line[1:].isdigit() for line in files if line.startswith('f'))
        threads = len(run('/bin/ps', '-M', '-p', str(pid), '-o', 'pid=').splitlines())
        return int(rss) * 1024, fds, '', threads, cpu_seconds(cpu)
    if os.name == 'nt':
        command = (f'$p = Get-Process -Id {pid}; '
                   '"$($p.WorkingSet64),$($p.HandleCount),$($p.Threads.Count),$($p.TotalProcessorTime.TotalMilliseconds)"')
        return windows_metrics(run('powershell.exe', '-NoProfile', '-Command', command))
    raise ValueError(f'unsupported system {sys.platform}')


def sample_row(pid, resource, status, conversations, now, sent=0, received=0):
    store = status.get('store', {})
    return (now, pid, *resource, sum(m['occupied'] for m in status['session_slots']),
            status['outbound_transfers'], status['foreground'], conversations,
            *(store.get(field, '') for field in STORE_FIELDS), sent, received)


class StatusSampler:
    def __init__(self, pid, destination):
        self.pid = pid
        self.destination = destination
        self.waiting = False

    def request(self):
        self.waiting = True

    def observe(self, status, conversations, sent, received):
        if not self.waiting or not conversations:
            return
        self.waiting = False
        try:
            row = sample_row(self.pid, process_metrics(self.pid), status, conversations,
                             time_ns() // 1_000_000, sent, received)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            print(f'resource sample failed: {type(error).__name__}: {error}', file=sys.stderr, flush=True)
            return
        with self.destination.open('a', encoding='utf-8', newline='') as stream:
            if stream.tell() == 0:
                stream.write('\t'.join(FIELDS) + '\n')
            stream.write('\t'.join(map(str, row)) + '\n')
