"""
Finds one parent process launching several different recon tools in a short time
"""
from utils.ccdc import COLUMNS, Findings, event_time, latest_rows, load_names, names, remember
from utils.dotdict import dotdictify

FILTER = "evt.name = 'CreateProcess'"

TOOLS = {'whoami.exe', 'net.exe', 'nltest.exe', 'ipconfig.exe', 'systeminfo.exe', 'quser.exe',
         'query.exe', 'tasklist.exe', 'netstat.exe', 'arp.exe', 'route.exe', 'nslookup.exe',
         'hostname.exe', 'dsquery.exe', 'setspn.exe', 'klist.exe', 'cmdkey.exe', 'wmic.exe'}
WINDOW = 60       # seconds
THRESHOLD = 4     # different tools

findings = Findings('recon_burst')
seen = {}         # parent pid -> {tool: last time}


def check(event):
    tool = (event.params.name or '').lower()
    remember(event)
    if tool not in TOOLS:
        return
    now = event_time(event)
    parent = event.params.ppid
    tools = {t: ts for t, ts in seen.get(parent, {}).items() if now - ts <= WINDOW}
    tools[tool] = now
    seen[parent] = tools
    if len(tools) >= THRESHOLD:
        findings.add(parent, event, names.get(parent, 'unknown'), parent,
                     'ran %d recon tools: %s' % (len(tools), ', '.join(sorted(tools))))


def on_init():
    load_names()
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
