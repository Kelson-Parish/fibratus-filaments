"""
Finds domains receiving many long, unique subdomain lookups, a sign of data hidden in DNS
"""
from utils.ccdc import COLUMNS, Findings, event_time, latest_rows
from utils.dotdict import dotdictify

FILTER = "evt.name = 'QueryDns'"

WINDOW = 300          # seconds
MIN_SUBDOMAINS = 25   # unique names under one domain
MIN_LENGTH = 20       # average subdomain length
IGNORE = set()        # known good domains, such as {'windows.com'}

findings = Findings('dns_tunnel')
lookups = {}          # domain -> {subdomain: last time}


def check(event):
    labels = (event.params.name or '').lower().rstrip('.').split('.')
    if len(labels) < 3:
        return
    domain, sub = '.'.join(labels[-2:]), '.'.join(labels[:-2])
    if domain in IGNORE or domain.endswith('.arpa'):
        return
    now = event_time(event)
    subs = {s: ts for s, ts in lookups.get(domain, {}).items() if now - ts <= WINDOW}
    subs[sub] = now
    lookups[domain] = subs
    average = sum(len(s) for s in subs) / len(subs)
    if len(subs) >= MIN_SUBDOMAINS and average >= MIN_LENGTH:
        findings.add(domain, event, event.exe, event.pid,
                     '%d unique lookups under %s, average length %.0f' % (len(subs), domain, average))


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
