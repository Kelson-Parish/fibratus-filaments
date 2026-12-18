"""
Shows untrusted addresses using remote access ports, and programs accepting connections that should not
"""
import ipaddress

from utils.ccdc import COLUMNS, Findings, is_local, latest_rows, to_ip
from utils.dotdict import dotdictify

FILTER = "evt.name in ('Accept', 'Connect')"

PORTS = {22: 'SSH', 3389: 'RDP', 5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM HTTPS'}
TRUSTED = []      # your team's addresses, such as ['10.0.0.5', '10.0.10.0/24']
# port -> programs that may use it. IIS uses Windows' own web driver, which shows up as 'system'.
WEB = {'system', 'w3wp.exe', 'httpd.exe', 'nginx.exe'}
EXPECTED = {
    53: {'dns.exe'}, 80: WEB, 88: {'lsass.exe'}, 135: {'svchost.exe'}, 139: {'system'}, 389: {'lsass.exe'}, 443: WEB,
    445: {'system'}, 464: {'lsass.exe'}, 593: {'svchost.exe'}, 636: {'lsass.exe'}, 3268: {'lsass.exe'},
    3269: {'lsass.exe'}, 9389: {'microsoft.activedirectory.webservices.exe'}, 47001: {'system'},
    # add your own services, such as 1433: {'sqlservr.exe'}
}
# Windows RPC listens on random ports from 49152 up
RPC = {'svchost.exe', 'lsass.exe', 'services.exe', 'wininit.exe', 'spoolsv.exe', 'dns.exe', 'dfsrs.exe'}

findings = Findings('inbound_admin')
trusted = [ipaddress.ip_network(t, strict=False) for t in TRUSTED]
own = set()       # this host's addresses, learned from its outbound connections
counts = {}


def local_side(p):
    """(local port, remote address). Events do not say which side is this host."""
    sides = [(p.sport, p.sip, p.dip), (p.dport, p.dip, p.sip)]
    mine = [s for s in sides if str(s[1]) in own]
    if len(mine) != 1:
        # otherwise assume a known remote access port, then the lower port, belongs to this host
        mine = [s for s in sides if s[0] in PORTS] or [min(sides, key=lambda s: s[0] or 0)]
    return mine[0][0], to_ip(mine[0][2])


def check(event):
    if event.name == 'Connect':
        own.add(str(event.params.sip))
        return
    port, remote = local_side(event.params)
    if is_local(remote) or any(remote in net for net in trusted):
        return
    program = 'system' if event.pid == 4 else (event.exe or '').lower()
    if port in PORTS:
        key, text = (str(remote), port), '%s from untrusted address %s' % (PORTS[port], remote)
    elif program in EXPECTED.get(port, ()) or (port >= 49152 and program in RPC):
        return
    else:
        key, text = (event.exe, port), 'not expected to accept connections on port %s, latest from %s' % (port, remote)
    counts[key] = counts.get(key, 0) + 1
    findings.add(key, event, event.exe, event.pid, '%s, %d connections' % (text, counts[key]))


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
