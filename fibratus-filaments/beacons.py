"""
Finds processes that connect to the same address at regular intervals
"""
from collections import deque

from utils.ccdc import COLUMNS, Findings, event_time, is_local, latest_rows, regular, to_ip
from utils.dotdict import dotdictify

FILTER = "evt.name = 'Connect'"

MIN_CONNECTIONS = 6
BURST = 2            # connections this close together count as one check-in

findings = Findings('beacons')
checkins = {}        # (process, ip, port) -> recent times


def check(event):
    ip = to_ip(event.params.dip)
    if is_local(ip):
        return
    key = (event.exe, str(ip), event.params.dport)
    times = checkins.setdefault(key, deque(maxlen=20))
    now = event_time(event)
    if times and now - times[-1] < BURST:
        return
    times.append(now)
    rhythm = regular(times, MIN_CONNECTIONS)
    if rhythm:
        findings.add(key, event, event.exe, event.pid,
                     'connects to %s:%s every %.0fs, jitter %.0f%%' % (ip, key[2], rhythm[0], rhythm[1] * 100))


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
