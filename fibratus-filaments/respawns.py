"""
Finds the same program being started again and again at regular intervals
"""
from collections import deque

from utils.ccdc import COLUMNS, Findings, event_time, latest_rows, regular
from utils.dotdict import dotdictify

FILTER = "evt.name = 'CreateProcess'"

MIN_STARTS = 5
IGNORE = {'conhost.exe'}    # starts alongside every console program

findings = Findings('respawns')
starts = {}                 # (path, command line) -> recent start times


def check(event):
    p = event.params
    if (p.name or '').lower() in IGNORE:
        return
    key = (p.exe or p.name, p.cmdline)
    times = starts.setdefault(key, deque(maxlen=20))
    times.append(event_time(event))
    rhythm = regular(times, MIN_STARTS)
    if rhythm:
        findings.add(key, event, p.name, p.pid, 'started every %.0fs: %s' % (rhythm[0], p.cmdline or p.exe))


def on_init():
    set_filter(FILTER)
    columns(COLUMNS)
    interval(2)


@dotdictify
def on_next_event(event):
    check(event)


def on_interval():
    for row in latest_rows(findings):
        add_row(row)
    render_table()
