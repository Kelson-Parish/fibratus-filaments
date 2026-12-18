"""
Finds Defender, the firewall, Sysmon or logging being turned off, and settings that make the host easier to attack
"""
import re

from utils.ccdc import COLUMNS, Findings, latest_rows
from utils.dotdict import dotdictify

FILTER = r"""
evt.name in ('CreateProcess', 'TerminateProcess') or
(evt.name = 'RegSetValue' and registry.status = 'Success' and registry.path imatches
  ('*\\Windows Defender\\*', '*\\FirewallPolicy\\*Profile\\EnableFirewall',
   '*\\WindowsFirewall\\*Profile\\EnableFirewall', '*\\Services\\*\\Start', '*\\FirewallPolicy\\FirewallRules\\*',
   '*\\fDenyTSConnections', '*\\WDigest\\UseLogonCredential'))
"""

# start of the name of each service and program to protect, add any other agents you deploy
PROTECTED = ('sysmon', 'windefend', 'msmpeng', 'mpssvc', 'eventlog', 'wazuh', 'splunk', 'winlogbeat', 'fibratus')
NAMES = '|'.join(PROTECTED)

COMMANDS = [(re.compile(p, re.I), what) for p, what in (
    (r'wevtutil.*\s(cl|clear-log)\s|clear-eventlog', 'event log cleared'),
    (r'wevtutil.*\s(sl|set-log)\s.*/e(nabled)?:false', 'event log turned off'),
    (r'auditpol.*(/clear|/remove|/restore|:disable)', 'audit policy changed'),
    (r'advfirewall.*state\s+off|set-netfirewallprofile.*-enabled\s+(false|0|\$false)', 'firewall turned off'),
    (r'set-mppreference.*-disable|(add|set)-mppreference.*-exclusion', 'Defender weakened'),
    (r'sysmon\S*\s+[-/]u', 'Sysmon removed'),
    (r'fltmc\S*\s+unload', 'security driver unloaded'),
    (r'(\bstop\b|\bdelete\b|disabled|taskkill|stop-process|stop-service).*\b(%s)' % NAMES, 'security tool stopped'),
)]

findings = Findings('defense_tampering', urgent=True)


def registry_change(path, data):
    """What a registry write turned off, or None"""
    path = path.lower()
    if '\\windows defender\\exclusions\\' in path:
        return 'Defender exclusion added'
    if '\\windows defender\\' in path and path.split('\\')[-1].startswith('disable') and data == '1':
        return 'Defender feature turned off'
    if path.endswith('\\enablefirewall') and data == '0':
        return 'firewall turned off'
    if path.endswith('\\fdenytsconnections') and data == '0':
        return 'RDP turned on'
    if path.endswith('\\uselogoncredential') and data == '1':
        return 'plaintext passwords kept in memory (WDigest)'
    if '\\firewallrules\\' in path:
        rule = data.lower()
        # Windows adds rules with an owner (LUOwn) for each user's Store apps
        if not rule or ('action=allow' in rule and 'dir=in' in rule and 'active=true' in rule and 'luown=' not in rule):
            return 'firewall rule allows inbound traffic' if rule else 'firewall rule changed, contents unknown'
    service = re.search(r'\\services\\([^\\]+)\\start$', path)
    if service and service.group(1).startswith(PROTECTED) and data == '4':
        return 'security service disabled'
    return None


def check(event):
    p = event.params
    if event.name == 'RegSetValue':
        what = registry_change(p.key_path or '', p.data or '')
        if what:
            detail = ' = %s' % p.data if '\\firewallrules\\' in p.key_path.lower() else ''
            findings.add((what, p.key_path, detail), event, event.exe, event.pid, '%s: %s%s' % (what, p.key_path, detail))
    elif event.name == 'TerminateProcess':
        if (p.name or '').lower().startswith(PROTECTED):
            findings.add(('ended', p.name, p.pid), event, p.name, p.pid, 'security tool stopped running')
    elif event.name == 'CreateProcess':
        for pattern, what in COMMANDS:
            if pattern.search(p.cmdline or ''):
                findings.add((what, p.cmdline), event, p.name, p.pid, '%s: %s' % (what, p.cmdline))
                return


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
