"""
Finds programs started by web servers and databases, remote or logon screen shells, and programs in odd folders
"""
import re

from utils.ccdc import (COLUMNS, Findings, is_local, latest_rows, load_names, made_up_event, names, paths, remember,
                        to_ip)
from utils.dotdict import dotdictify

FILTER = "evt.name in ('CreateProcess', 'Connect')"

NEVER_RUN = {'update.exe'}    # programs that should never run on your hosts

SHELLS = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'cscript.exe', 'wscript.exe', 'mshta.exe', 'rundll32.exe',
          'regsvr32.exe', 'whoami.exe', 'net.exe', 'certutil.exe', 'bitsadmin.exe'}
# anything these start is reported, except NORMAL_CHILDREN
SERVERS = {
    'w3wp.exe': 'web server', 'httpd.exe': 'web server', 'nginx.exe': 'web server', 'php-cgi.exe': 'web server',
    'php.exe': 'web server', 'tomcat8.exe': 'web server', 'tomcat9.exe': 'web server', 'tomcat10.exe': 'web server',
    'sqlservr.exe': 'database', 'mysqld.exe': 'database', 'postgres.exe': 'database',
}
NORMAL_CHILDREN = {'conhost.exe', 'werfault.exe', 'csc.exe', 'vbc.exe', 'cvtres.exe', 'httpd.exe', 'nginx.exe',
                   'php-cgi.exe', 'php.exe', 'mysqld.exe', 'postgres.exe', 'sqldumper.exe'}
# only SHELLS are reported for these
REMOTE = {
    'wsmprovhost.exe': 'WinRM', 'winrshost.exe': 'WinRM', 'wmiprvse.exe': 'WMI', 'psexesvc.exe': 'PsExec',
    'paexec.exe': 'PAExec', 'winlogon.exe': 'logon screen', 'utilman.exe': 'logon screen', 'sethc.exe': 'logon screen',
}
# programs that rarely need their own connections
NO_NETWORK = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'cscript.exe', 'wscript.exe', 'mshta.exe', 'rundll32.exe',
              'regsvr32.exe', 'certutil.exe', 'notepad.exe'}

# folders that any user or web server can usually write to
ODD_FOLDERS = re.compile(r'\\(windows\\temp|windows\\tasks|appdata|programdata|users\\public|downloads|perflogs'
                         r'|inetpub|\$recycle\.bin)\\|^[a-z]:\\(temp|tmp)\\', re.I)
# start of the path of software that belongs in those folders, lowercase
ALLOWED = ('c:\\programdata\\microsoft\\windows defender\\platform\\',)

findings = Findings('suspicious_shells', urgent=True)


def in_odd_folder(path):
    return bool(ODD_FOLDERS.search(path)) and not path.startswith(ALLOWED)


def why_bad(name, path):
    if name in NEVER_RUN:
        return 'should never run'
    return 'runs from an odd folder' if in_odd_folder(path) else None


def setup():
    """Checks what was already running when the hunt started"""
    for pid, name in list(names.items()):
        path = paths.get(pid, '')
        why = why_bad(name, path)
        if why:
            findings.add((why, path), made_up_event(), name, pid, '%s, already running: %s' % (why, path))


def check(event):
    p = event.params
    if event.name == 'CreateProcess':
        remember(event)
        name, path, parent = (p.name or '').lower(), (p.exe or '').lower(), names.get(p.ppid, '')
        source = SERVERS.get(parent) if name not in NORMAL_CHILDREN else None
        if name in SHELLS:
            source = source or REMOTE.get(parent)
        if source and name:
            findings.add((parent, name, p.cmdline), event, p.name, p.pid,
                         'started by %s (%s, %s): %s' % (source, parent, p.ppid, p.cmdline or p.exe))
        why = why_bad(name, path)
        if why:
            findings.add((why, path), event, p.name, p.pid, '%s: %s' % (why, p.cmdline or p.exe))
    elif event.name == 'Connect':
        ip = to_ip(p.dip)
        path = paths.get(event.pid, '')
        if not is_local(ip) and ((event.exe or '').lower() in NO_NETWORK or in_odd_folder(path)):
            findings.add((event.pid, str(ip), p.dport), event, event.exe, event.pid,
                         'connected to %s:%s %s' % (ip, p.dport, path))


def on_init():
    load_names()
    setup()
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
