"""
Finds new ways to keep access being set up: services, tasks, autoruns, hijacks, SSH keys and web scripts
"""
import os
import re
import time

from utils.ccdc import COLUMNS, SYSTEM_ROOT, Findings, files_under, latest_rows, made_up_event, warnings
from utils.dotdict import dotdictify

# folders to check for changed web scripts. IIS sites are found automatically.
WEB_FOLDERS = ['C:\\inetpub\\wwwroot', 'C:\\xampp\\htdocs', 'C:\\wamp64\\www', 'C:\\Apache24\\htdocs']
SCAN_EVERY = 30    # seconds

# Narrow on purpose: file and registry events are far too many to process them all
FILTER = r"""
(evt.name = 'RegSetValue' and registry.status = 'Success' and registry.path imatches
  ('*\\CurrentVersion\\Run\\*', '*\\CurrentVersion\\RunOnce\\*', '*\\Policies\\Explorer\\Run\\*',
   '*\\Services\\*\\ImagePath', '*\\Services\\*\\ServiceDll', '*\\Winlogon\\Shell', '*\\Winlogon\\Userinit',
   '*\\Environment\\UserInitMprLogonScript', '*\\Image File Execution Options\\*\\Debugger',
   '*\\SilentProcessExit\\*\\MonitorProcess', '*\\Control\\Lsa\\*Packages', '*\\Windows\\AppInit_DLLs',
   '*\\Print\\Monitors\\*\\Driver', 'HKEY_USERS\\*\\CLSID\\*Server32*', 'HKEY_CURRENT_USER\\*\\CLSID\\*Server32*')) or
(evt.name = 'CreateFile' and file.operation != 'OPEN' and file.status = 'Success' and
  file.path imatches ('?:\\Windows\\System32\\Tasks\\*', '*\\Start Menu\\Programs\\Startup\\*')) or
(((evt.name = 'CreateFile' and file.operation != 'OPEN' and file.status = 'Success') or evt.name = 'WriteFile') and
  (file.path imatches ('*\\.ssh\\authorized_keys', '*\\ssh\\administrators_authorized_keys', '*\\web.config') or
   file.extension iin ('.asp', '.aspx', '.ashx', '.asmx', '.cshtml', '.php', '.phtml', '.jsp', '.jspx')))
"""

WEB_SCRIPT = r'\.(aspx?|ashx|asmx|cshtml|php|phtml|jspx?)$|\\web\.config$'
KINDS = [(re.compile(p, re.I), kind) for p, kind in (
    (r'\\services\\[^\\]+\\(imagepath|(parameters\\)?servicedll)$', 'service program set'),
    (r'\\currentversion\\(run|runonce)\\|\\policies\\explorer\\run\\', 'runs at logon'),
    (r'\\winlogon\\(shell|userinit)$|\\userinitmprlogonscript$', 'logon program changed'),
    (r'\\image file execution options\\.*\\debugger$|\\silentprocessexit\\.*\\monitorprocess$', 'program hijacked'),
    (r'\\control\\lsa\\[^\\]*packages$', 'DLL added to LSASS'),
    (r'\\windows\\appinit_dlls$', 'DLL added to every program'),
    (r'\\print\\monitors\\[^\\]+\\driver$', 'print monitor DLL set'),
    # one user's own copy of a COM object is used instead of the system's
    (r'^hkey_(users|current_user)\\.*\\clsid\\[^\\]+\\(inproc|local)server32\\?(\(default\))?$', 'COM object hijacked'),
    (r'\\system32\\tasks\\', 'scheduled task written'),
    (r'\\start menu\\programs\\startup\\(?!desktop\.ini$)', 'file in a Startup folder'),
    (r'\\(administrators_)?authorized_keys$', 'SSH keys changed'),
    (r'^(?!.:\\windows\\(winsxs|servicing|softwaredistribution)\\).*(%s)' % WEB_SCRIPT, 'web script written'),
)]
BUILT_IN_TASKS = '\\system32\\tasks\\microsoft\\'

findings = Findings('persistence_changes', urgent=True)
old_tasks = set()     # Windows' own tasks, which it often rewrites
scripts = {}          # web script -> (modified time, size)
scan = {'folders': [], 'next': 0}


def find_web_folders():
    folders = list(WEB_FOLDERS)
    try:
        with open(os.path.join(SYSTEM_ROOT, 'System32', 'inetsrv', 'config', 'applicationHost.config'),
                  encoding='utf-8', errors='replace') as f:
            folders += [os.path.expandvars(x) for x in re.findall(r'physicalPath="([^"]+)"', f.read())]
    except FileNotFoundError:
        pass              # no IIS here
    except OSError as e:
        warnings['IIS settings'] = 'some websites may not be checked: %s' % e
    if any(len(x) <= 3 for x in folders):
        warnings['website folders'] = 'a website uses a whole drive, which is too big to check for changed scripts'
    return sorted({x.lower().rstrip('\\') for x in folders if len(x) > 3})


def web_scripts():
    return {path: info for folder in scan['folders'] for path, info in files_under(folder)
            if re.search(WEB_SCRIPT, path)}


def setup():
    old_tasks.update(path for path, _ in files_under(SYSTEM_ROOT + '\\System32\\Tasks\\Microsoft'))
    if not old_tasks:
        warnings['scheduled tasks'] = "could not list Windows' own tasks, so new ones under Microsoft are not reported"
    scan['folders'] = find_web_folders()
    scripts.update(web_scripts())
    scan['next'] = time.time() + SCAN_EVERY


def poll():
    """Finds scripts that were renamed or moved into place, because rename events only give the old name"""
    if time.time() < scan['next']:
        return
    latest = web_scripts()
    for path, info in latest.items():
        if scripts.get(path) != info and (path, '') not in findings.found:
            what = 'changed' if path in scripts else 'appeared'
            findings.add((path, ''), made_up_event(), 'unknown', '', 'web script %s: %s' % (what, path))
    scripts.clear()
    scripts.update(latest)
    scan['next'] = time.time() + SCAN_EVERY


def check(event):
    target = event.params.key_path if event.name == 'RegSetValue' else event.params.file_path
    for pattern, kind in KINDS:
        if pattern.search(target or ''):
            path = target.lower()
            if BUILT_IN_TASKS in path and (path in old_tasks or not old_tasks):
                return
            data = ' = %s' % event.params.data if event.params.data else ''
            findings.add((path, data), event, event.exe, event.pid, '%s: %s%s' % (kind, target, data))
            return


def on_init():
    setup()
    set_filter(FILTER)
    columns(COLUMNS)
    interval(2)


@dotdictify
def on_next_event(event):
    check(event)


def on_interval():
    poll()
    for row in latest_rows(findings):
        add_row(row)
    render_table()
