"""
Learns which programs run and what they connect to, then reports anything new
"""
import json
import os
import sys

from utils.ccdc import COLUMNS, DATA_DIR, Findings, is_internal, is_local, latest_rows, to_ip
from utils.dotdict import dotdictify

FILTER = "evt.name in ('CreateProcess', 'Connect')"

PATH = os.path.join(DATA_DIR, 'baseline.json')
LEARN = sys.argv[:2] == ['baseline', 'learn']

findings = Findings('baseline')
known = set()


def load():
    """Reads the saved baseline. Returns False when there is none."""
    try:
        with open(PATH) as f:
            known.update(json.load(f))
        return True
    except (OSError, ValueError):
        return False


def save():
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(PATH + '.tmp', 'w') as f:
        json.dump(sorted(known), f, indent=1)
    os.replace(PATH + '.tmp', PATH)


def check(event):
    if event.name == 'CreateProcess':
        process, pid = event.params.name, event.params.pid
        item = 'program %s' % (event.params.exe or process)
    else:
        ip = to_ip(event.params.dip)
        if is_local(ip):
            return
        process, pid = event.exe, event.pid
        where = 'internal' if is_internal(ip) else 'internet'
        item = 'connection %s to %s port %s' % (process, where, event.params.dport)
    item = item.lower()
    if item in known:
        return
    if LEARN:
        known.add(item)
    else:
        findings.add(item, event, process, pid, 'new ' + item)


def on_init():
    if not load() and not LEARN:
        raise RuntimeError('no baseline yet, run: fibratus run -f "baseline,learn"')
    set_filter(FILTER)
    columns(COLUMNS)
    interval(2)


@dotdictify
def on_next_event(event):
    check(event)


def on_interval():
    if LEARN:
        save()
        add_row(['', 'baseline', '', '', 'learning, %d items saved' % len(known)])
    for row in latest_rows(findings):
        add_row(row)
    render_table()


def on_stop():
    if LEARN:
        save()
