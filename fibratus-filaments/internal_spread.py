"""
Finds one process connecting to many internal hosts, or to many ports on one host
"""
from utils.ccdc import COLUMNS, Findings, event_time, is_internal, is_local, latest_rows, to_ip
from utils.dotdict import dotdictify

FILTER = "evt.name = 'Connect'"

WINDOW = 60       # seconds
MAX_HOSTS = 5     # internal hosts contacted on the same port
MAX_PORTS = 10    # ports contacted on the same internal host
IGNORE = set()    # lowercase names of your own tools, such as {'ansible.exe'}

findings = Findings('internal_spread')
recent = {}       # pid -> {(ip, port): last time}


def check(event):
    ip = to_ip(event.params.dip)
    if is_local(ip) or not is_internal(ip) or (event.exe or '').lower() in IGNORE:
        return
    now = event_time(event)
    port = event.params.dport
    targets = {k: ts for k, ts in recent.get(event.pid, {}).items() if now - ts <= WINDOW}
    targets[(str(ip), port)] = now
    recent[event.pid] = targets
    hosts = [i for i, p in targets if p == port]
    ports = [p for i, p in targets if i == str(ip)]
    if len(hosts) >= MAX_HOSTS:
        findings.add((event.pid, 'hosts', port), event, event.exe, event.pid,
                     'reached %d internal hosts on port %s' % (len(hosts), port))
    if len(ports) >= MAX_PORTS:
        findings.add((event.pid, 'ports', str(ip)), event, event.exe, event.pid,
                     'reached %d ports on %s' % (len(ports), ip))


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
