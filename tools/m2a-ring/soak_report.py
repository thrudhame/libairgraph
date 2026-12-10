"""Match the three soak pairs by authenticated entry ID and render a report."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import json
from pathlib import Path
from statistics import median
import time
from zoneinfo import ZoneInfo


PEERS = ('ark', 'mac', 'windows')
PAIRS = (('ark', 'mac'), ('ark', 'windows'), ('mac', 'windows'))
HOUR = 3_600_000
WINDOW = 4 * HOUR
STORE_MEASURING_LINE = 8 * 1024 * 1024


def events(path):
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            if line.endswith('\n'):
                yield json.loads(line)


def group_deliveries(rows, offsets, start, now, send_cutoff=None):
    sends, receives = defaultdict(list), defaultdict(list)
    for row in rows:
        node, peer = row['node'], row['peer']
        pair = tuple(sorted((node, peer)))
        if pair not in PAIRS:
            continue
        when = row['time_ms'] - offsets[node]
        if when > now:
            continue
        if row['event'] == 'sent' and start <= when <= (send_cutoff if send_cutoff is not None else now):
            sends[(pair, row['conversation'], row['entry_id'], node)].append(when)
        elif row['event'] == 'received':
            receives[(pair, row['conversation'], row['entry_id'], peer)].append(when)
    result = {pair: [] for pair in PAIRS}
    for (pair, conv, entry, sender), times in sends.items():
        result[pair].append((sender, min(times), sorted(receives[(pair, conv, entry, sender)]), len(times), entry))
    return result


def delivery_stats(rows):
    directions = Counter(sender for sender, _, recv, _, _ in rows if recv)
    delay = sorted((recv[0] - when) / 1000 for _, when, recv, _, _ in rows if recv)
    duplicates = sum((count - 1) + max(0, len(recv) - 1) for _, _, recv, count, _ in rows)
    return directions, delay, duplicates


def quantiles(values):
    if not values:
        return '-'
    return ' / '.join(f'{value:.3f}' for value in (values[0], median(values), values[len(values)-len(values)//10-1], values[-1]))


def slope_per_hour(values):
    if len(values) < 2:
        return None
    t = [(x - values[0][0]) / HOUR for x, _ in values]
    avg = sum(t) / len(t)
    mean = sum(v for _, v in values) / len(values)
    denom = sum((x - avg)**2 for x in t)
    return sum((a - avg) * (v - mean) for a, (_, v) in zip(t, values)) / denom if denom else None


def resource_lines(path, peer):
    samples = defaultdict(list)
    with path.open(encoding='utf-8', newline='') as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            for key, scale in [('rss_bytes', 1/1048576), ('open_files', 1), ('windows_handles', 1),
                               ('threads', 1), ('cpu_seconds', 1), ('sessions', 1),
                               ('outbound_transfers', 1), ('foreground_asks', 1), ('conversations', 1)]:
                if value := row.get(key):
                    samples[key].append((int(row['time_ms']), float(value)*scale, row['pid']))
    for key, full in samples.items():
        seq = [(t, v) for t, v, pid in full if pid == full[-1][2]]
        slope = slope_per_hour(seq)
        newest = seq[-max(2, len(seq)//2):]
        recent = slope_per_hour(newest)
        f = lambda v: '-' if v is None else f'{v:.3f}'
        flag = 'rising in both spans' if len(seq) >= 5 and key != 'cpu_seconds' and slope and recent and slope > 0 and recent > 0 else '-'
        yield f'| {peer} | {"rss_mib" if key == "rss_bytes" else key} | {full[-1][2]} | {len(seq)} | {seq[0][1]:.3f} | {seq[-1][1]:.3f} | {f(slope)} | {f(recent)} | {flag} |'


def store_samples(path, offset, start, now):
    fields = ('store_bytes', 'messages_sent', 'messages_received', 'held_for_others')
    with path.open(encoding='utf-8', newline='') as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            if not all(row.get(key) for key in fields):
                continue  # Includes a trailing partial row and pre-fill logs.
            when = int(row['time_ms']) - offset
            if start <= when <= now:
                yield (when, *(int(row[key]) for key in fields))


def fill_crossings(samples):
    return [(pct, next((row for row in samples if row[1] * 100 >= STORE_MEASURING_LINE * pct), None))
            for pct in (25, 50, 75, 100)]


def crossed_measuring_line(directory, start, now):
    for node in PEERS:
        clock = json.loads((directory / f'clock-{node}.json').read_text())['best']
        samples = store_samples(directory / f'{node}-resources.tsv', clock['local_minus_ref_ms'], start, now)
        if any(row[1] >= STORE_MEASURING_LINE for row in samples):
            return True
    return False


def fill_growth(samples):
    if len(samples) < 2:
        return None, None
    _, first_bytes, first_sent, _, _ = samples[0]
    _, last_bytes, last_sent, _, _ = samples[-1]
    per_sent = (last_bytes - first_bytes) / (last_sent - first_sent) if last_sent > first_sent else None
    per_hour = slope_per_hour([(when, size) for when, size, *_ in samples])
    return per_sent, per_hour


def fill_lines(directory, offsets, start, now, local):
    yield '## Store fill'
    yield ''
    yield 'Times are the first five-minute observations at or above each share of 8 MiB. Growth is net store growth, not a count of bytes caused by own messages alone.'
    yield ''
    yield '| Node | Line | First observed | Store bytes | Own sent | Received | Held for others |'
    yield '|---|---:|---|---:|---:|---:|---:|'
    growth = []
    for node in PEERS:
        history = list(store_samples(directory / f'{node}-resources.tsv', offsets[node], start, now))
        for pct, crossing in fill_crossings(history):
            if crossing is None:
                yield f'| {node} | {pct}% | - | - | - | - | - |'
            else:
                when, size, sent, received, others = crossing
                yield f'| {node} | {pct}% | {local(when)} | {size} | {sent} | {received} | {others} |'
        per_sent, per_hour = fill_growth(history)
        fmt = lambda rate: '-' if rate is None else f'{rate:.1f}'
        growth.append(f'| {node} | {fmt(per_sent)} | {fmt(per_hour)} |')
    yield ''
    yield '| Node | Bytes per own message | Bytes per hour |'
    yield '|---|---:|---:|'
    yield from growth


def render(directory, start, now, checkpoint):
    clocks = {node: json.loads((directory / f'clock-{node}.json').read_text())['best'] for node in PEERS}
    offsets = {p: clocks[p]['local_minus_ref_ms'] for p in PEERS}
    cutoff = start + 30*60_000 if checkpoint else None
    report = group_deliveries((row for p in PEERS for row in events(directory / f'{p}-messages.jsonl')),
                              offsets, start, now, cutoff)
    local = lambda ms: datetime.fromtimestamp(ms/1000, ZoneInfo('America/Los_Angeles')).strftime('%Y-%m-%d %H:%M:%S %Z')
    passed = True
    lines = ['# Morning-ring soak', '', f'Run began {local(start)}. Observed through {local(now)}.', '']
    for pair, rows in report.items():
        ways, delay, duplicates = delivery_stats(rows)
        # A trailing pending entry is not yet proof of loss. A sent entry
        # followed by another send in the same direction without a receive is
        # an independent anomaly; pure ping-pong does not generate one.
        missing = [r for r in rows if not r[2]]
        last = max(rows, key=lambda r: r[1], default=None)
        first_window = Counter(s for s, _, recv, _, _ in rows if recv and cutoff is not None and recv[0] <= cutoff)
        passed &= min(first_window[p] for p in pair) >= 3 and not duplicates and not missing
        lines.append(f'- {" / ".join(pair)}: {len(rows)} sent, {len(delay)} delivered, {len(missing)} not observed, {duplicates} duplicates. Received by direction: {pair[0]} sent {ways[pair[0]]}, {pair[1]} sent {ways[pair[1]]}.')
        if last:
            latest_delivery = max((row for row in rows if row[2]), key=lambda r: r[2][-1], default=None)
            lines.append(f'  Last sent `{last[4]}` at {local(last[1])}; ' + (f'last received `{latest_delivery[4]}` at {local(latest_delivery[2][-1])}.' if latest_delivery else 'no receive observed.'))
            last_activity = max(last[1], latest_delivery[2][-1] if latest_delivery else 0)
            if now-last_activity >= 5*60_000:
                lines.append('  No activity for at least five minutes. Left stopped/idle; no restart message was sent.')
    if checkpoint:
        passed &= now - start >= 30*60_000
        lines.extend(['', f'30-minute gate: {"PASS" if passed else "FAIL"}.'])
    lines.extend(['', '## Delivery by time window', '', 'Seconds; min / median / p90 / max, matched by conversation, authenticated entry ID and sender. A not-yet-observed delivery is not necessarily lost.', '',
                  '| Window start | Pair | Observed / sent | Duplicates | Delay (s) |', '|---|---|---:|---:|---|'])
    for pair, rows in report.items():
        for begin in [None, *range(start, max(start+1, now), WINDOW)]:
            selected = rows if begin is None else [r for r in rows if begin <= r[1] < begin + WINDOW]
            _, delay, duplicates = delivery_stats(selected)
            lines.append(f'| {"Whole run" if begin is None else local(begin)} | {" / ".join(pair)} | {len(delay)} / {len(selected)} | {duplicates} | {quantiles(delay)} |')
    lines.extend(['', 'Clock: preflight offsets (local minus common NTP reference) and uncertainties: ' + ', '.join(
        f'{p} {offsets[p]:+.2f} +/- {clocks[p]["uncertainty_ms"]:.2f} ms' for p in PEERS) + '.', '',
        '## Resources', '', 'Slopes use the current PID only; tail slope uses the newer half of its samples. Windows handles include more than files. CPU seconds are cumulative, not a leak indicator.', '',
        '| Node | Metric | PID | Samples | Start | Current | Per hour | Tail per hour | Signal |', '|---|---|---:|---:|---:|---:|---:|---:|---|'])
    for node in PEERS:
        lines.extend(resource_lines(directory / f'{node}-resources.tsv', node))
    lines.append('')
    lines.extend(fill_lines(directory, offsets, start, now, local))
    return '\n'.join(lines) + '\n', passed


def main():
    args = argparse.ArgumentParser()
    args.add_argument('directory', type=Path)
    args.add_argument('--start-ms', type=int, required=True)
    args.add_argument('--through-ms', type=int)
    mode = args.add_mutually_exclusive_group()
    mode.add_argument('--checkpoint', action='store_true')
    mode.add_argument('--when-full', action='store_true', help='exit 3 without a report before any node reaches 8 MiB')
    opt = args.parse_args()
    now = opt.through_ms or time.time_ns() // 1_000_000
    if opt.when_full and not crossed_measuring_line(opt.directory, opt.start_ms, now):
        return 3
    report, passed = render(opt.directory, opt.start_ms, now, opt.checkpoint)
    print(report, end='')
    return 0 if passed or not opt.checkpoint else 1


if __name__ == '__main__':
    raise SystemExit(main())
