"""
BYU CCDC hunt filament: rate, volume and periodicity detections that the
Fibratus rule language cannot express (it has no counters or aggregations).

Detectors (behavior numbers refer to rules.md):
  beacon      15  outbound connections to the same host:port at a regular interval
  dns_volume  14  many unique subdomains of one domain queried by one process
  auth_burst  16  many inbound connections to an auth port from one source IP
  fanout      16/24  one process connecting to many hosts on auth/admin ports
  recon_burst 24  one parent launching many distinct discovery tools quickly
  file_burst  25  one process renaming/deleting many files across many folders
  exfil       28  one process sending a large volume of bytes to remote hosts

IMPORTANT: `fibratus run -f ccdc_hunt` starts its own kernel trace sessions,
which share names with the Fibratus service's sessions. Starting it STOPS the
service's sessions and blinds the rule engine until the service is restarted.
Run it on a box where the service is stopped, for a hunting window, then
restart the service (see README).

Response: every alert writes an evidence folder under C:/ccdc/ccdc_hunt/cases.
Process actions (suspend, kill, quarantine, disable account) only happen in
enforce mode; otherwise the filament says what it WOULD have done (dry-run).
No IP blocking is done anywhere. See RESPONSES below.

Usage:  fibratus run -f ccdc_hunt              (detect + evidence, dry-run)
        fibratus run -f "ccdc_hunt,enforce"    (detect + evidence + response)
Alerts go to every alert sender enabled in fibratus.yml (Eventlog by default).
"""

import ipaddress
import json
import ntpath
import os
import statistics
import subprocess
import sys
import time
from collections import defaultdict, deque

# ----------------------------------------------------------------------------
# Tunables. EDIT TEAM_SUBNETS before the competition.
# ----------------------------------------------------------------------------
TEAM_SUBNETS = [
    '127.0.0.0/8',
    '169.254.0.0/16',
    '224.0.0.0/4',
    # '10.120.0.0/24',   # <- add your team's internal subnets here
]

AUTH_PORTS = {21, 22, 88, 135, 139, 389, 445, 636, 1433, 3389, 5985, 5986}

BEACON_MIN_CONNECTIONS = 8        # connections needed before judging regularity
BEACON_MIN_INTERVAL = 5.0         # seconds; faster than this is normal chatter
BEACON_MAX_INTERVAL = 1800.0      # seconds
BEACON_MAX_JITTER = 0.25          # stdev / mean of intervals
BEACON_IGNORE = {
    'svchost.exe', 'msmpeng.exe', 'mssense.exe', 'chrome.exe', 'msedge.exe',
    'firefox.exe', 'onedrive.exe', 'teams.exe', 'ms-teams.exe', 'searchapp.exe',
    'fibratus.exe', 'lsass.exe', 'compattelrunner.exe', 'wuauclt.exe',
}

DNS_WINDOW = 60.0
DNS_UNIQUE_SUBDOMAINS = 60

AUTH_WINDOW = 60.0
AUTH_CONNECTIONS = 40

FANOUT_WINDOW = 60.0
FANOUT_HOSTS = 15
FANOUT_IGNORE = {'lsass.exe', 'svchost.exe', 'system', 'dfsrs.exe', 'dns.exe', 'ntfrs.exe'}

RECON_WINDOW = 120.0
RECON_DISTINCT_TOOLS = 5
RECON_TOOLS = {
    'whoami.exe', 'net.exe', 'net1.exe', 'nltest.exe', 'ipconfig.exe', 'systeminfo.exe',
    'tasklist.exe', 'quser.exe', 'qwinsta.exe', 'query.exe', 'netstat.exe', 'arp.exe',
    'route.exe', 'hostname.exe', 'dsquery.exe', 'adfind.exe', 'nslookup.exe', 'klist.exe',
    'cmdkey.exe', 'setspn.exe', 'gpresult.exe', 'netsh.exe', 'sc.exe', 'reg.exe',
    'wmic.exe', 'getmac.exe', 'nbtstat.exe', 'csvde.exe', 'ldifde.exe', 'dsget.exe',
    'fsutil.exe', 'driverquery.exe', 'ping.exe',
}

FILE_WINDOW = 30.0
FILE_OPS = 100
FILE_DIRS = 10
FILE_IGNORE = {
    'svchost.exe', 'msmpeng.exe', 'tiworker.exe', 'trustedinstaller.exe', 'msiexec.exe',
    'searchindexer.exe', 'searchprotocolhost.exe', 'chrome.exe', 'msedge.exe',
    'firefox.exe', 'onedrive.exe', 'explorer.exe', 'cleanmgr.exe', 'dismhost.exe',
    'fibratus.exe', 'mrt.exe', 'wuauclt.exe', 'compattelrunner.exe',
}

EXFIL_WINDOW = 300.0
EXFIL_BYTES = 100 * 1024 * 1024
EXFIL_IGNORE = {'svchost.exe', 'msmpeng.exe', 'onedrive.exe', 'fibratus.exe'}

ALERT_COOLDOWN = 900.0            # seconds before the same detector/key alerts again

# ----------------------------------------------------------------------------
# Response. Every alert records evidence. The actions below only run in enforce
# mode (`fibratus run -f "ccdc_hunt,enforce"`); otherwise they are reported as
# "dry-run: would ...". Run dry-run on a normal box first and tune.
# ----------------------------------------------------------------------------
RESPONSE_MODE = 'dry-run'          # 'dry-run' or 'enforce'; the ",enforce" argument overrides

# What to do to the process behind each detector, besides recording evidence:
#   suspend     freeze it at once (stops the damage, keeps it alive for evidence)
#   kill        terminate it once evidence is collected (it is suspended first)
#   quarantine  zip its program file into C:\ccdc\ccdc_hunt\quarantine and disable any
#               service, scheduled task or Run key that starts it. Skipped for programs
#               under Windows or Program Files (powershell.exe, cmd.exe, ...).
RESPONSES = {
    'file_burst':  {'kill', 'quarantine'},
    'exfil':       {'kill', 'quarantine'},
    'beacon':      {'kill', 'quarantine'},
    'dns_volume':  {'kill', 'quarantine'},
    'fanout':      set(),            # your own admin tools trip this: evidence only
    'recon_burst': set(),            # evidence only (records the parent shell)
    'auth_burst':  set(),            # remote attacker, no local process: evidence only
}

# Detectors that also disable the account the process runs as. Leave this empty
# until PROTECTED_ACCOUNTS lists every account your team and the scoring engine use.
DISABLE_USER = set()               # e.g. {'file_burst', 'exfil'}
PROTECTED_ACCOUNTS = {
    'administrator',
    # 'blueteam', 'scoring',       # <- lowercase account names, no domain
}

# Never suspended or killed. Includes services you are scored on: killing w3wp.exe
# takes the website down. Web-shell children are handled by the rules instead.
PROTECTED_PROCESSES = {
    'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
    'services.exe', 'lsass.exe', 'lsaiso.exe', 'svchost.exe', 'fontdrvhost.exe',
    'dwm.exe', 'explorer.exe', 'spoolsv.exe', 'msmpeng.exe', 'nissrv.exe', 'mssense.exe',
    'sysmon.exe', 'sysmon64.exe', 'fibratus.exe', 'vmtoolsd.exe', 'conhost.exe',
    'w3wp.exe', 'httpd.exe', 'nginx.exe', 'php-cgi.exe', 'java.exe', 'tomcat9.exe',
    'sqlservr.exe', 'mysqld.exe', 'postgres.exe', 'dns.exe', 'ntfrs.exe', 'dfsrs.exe',
    'ismserv.exe', 'certsrv.exe', 'dhcpserver.exe', 'inetinfo.exe', 'ftpsvc.exe',
}

KILL_DELAY = 20.0                  # max seconds to wait for evidence before killing
CCDC_DIR = r'C:\ccdc\ccdc_hunt'
RESPOND_SCRIPT = r'C:\ProgramData\ccdc-fibratus\ccdc_hunt_respond.ps1'
KILL_EXIT_CODE = 0xCCDC            # exit code given to processes this filament kills

# ----------------------------------------------------------------------------
# State
# ----------------------------------------------------------------------------
_team_nets = [ipaddress.ip_network(n) for n in TEAM_SUBNETS]
_last_alert = {}
_beacons = defaultdict(lambda: deque(maxlen=BEACON_MIN_CONNECTIONS + 4))
_dns = defaultdict(deque)          # (exe, domain) -> deque[(t, subdomain)]
_auth = defaultdict(deque)         # remote ip -> deque[t]
_fanout = defaultdict(deque)       # (pid, exe) -> deque[(t, dip)]
_recon = defaultdict(deque)        # ppid -> deque[(t, tool)]
_files = defaultdict(deque)        # (pid, exe) -> deque[(t, dir)]
_exfil = defaultdict(deque)        # (pid, exe) -> deque[(t, bytes)]
_enforce = RESPONSE_MODE == 'enforce'
_pending_kills = {}                # pid -> dict(exe, deadline, marker, case, detector)
_last_pending_check = [0.0]
_winapi = []


def _now():
    return time.time()


def _lower(value):
    return str(value).lower() if value is not None else ''


def _is_remote(ip):
    if ip is None:
        return False
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_loopback:
        return False
    return not any(addr in net for net in _team_nets if addr.version == net.version)


def _alert(detector, key, title, text, severity='high', pid=None, exe=None,
           remote=None, context=None):
    now = _now()
    k = (detector, key)
    if now - _last_alert.get(k, 0) < ALERT_COOLDOWN:
        return
    _last_alert[k] = now
    # console line so alerts are visible while `fibratus run -f ccdc_hunt` is open
    print('[CCDC-HUNT ALERT] [%s] %s | %s' % (severity.upper(), title, text), flush=True)
    emit_alert(
        'CCDC hunt - ' + title,
        text,
        severity=severity,
        tags=['ccdc', 'ccdc-hunt', detector],
    )
    try:
        _respond(detector, title, text, severity, pid, exe, remote, context or {})
    except Exception as e:  # a response bug must never stop detection
        print('[CCDC-HUNT RESPONSE] error: %r' % (e,), flush=True)


# ----------------------------------------------------------------------------
# Response helpers
# ----------------------------------------------------------------------------
_QUERY, _SUSPEND, _TERMINATE = 0x1000, 0x0800, 0x0001


def _load_ctypes():
    """Import ctypes inside Fibratus's embedded Python.

    Fibratus sets the module search path to <Fibratus>\\Python\\python37.zip only, so the
    compiled modules next to that zip (_ctypes.pyd and friends) are not importable until
    that folder is added to sys.path. Returns the ctypes module, or None if it still
    cannot be loaded; the response code then falls back to the PowerShell helper.
    """
    candidates = [os.path.dirname(p) for p in sys.path if p.lower().endswith('.zip')]
    exe_dir = os.path.dirname(getattr(sys, 'executable', '') or '')
    if exe_dir:
        candidates.append(os.path.join(exe_dir, '..', 'Python'))
    candidates.append(os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'),
                                   'Fibratus', 'Python'))
    for d in candidates:
        d = os.path.normpath(d)
        if os.path.isfile(os.path.join(d, '_ctypes.pyd')) and d not in sys.path:
            sys.path.append(d)
    try:
        import ctypes as mod
        mod.WinDLL('kernel32')
        return mod
    except Exception:
        return None


ctypes = _load_ctypes()


def _win():
    if not _winapi:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
        k32.CloseHandle.argtypes = (ctypes.c_void_p,)
        k32.QueryFullProcessImageNameW.argtypes = (
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32))
        k32.TerminateProcess.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
        ntdll = ctypes.WinDLL('ntdll')
        ntdll.NtSuspendProcess.argtypes = (ctypes.c_void_p,)
        ntdll.NtSuspendProcess.restype = ctypes.c_long
        _winapi.extend((k32, ntdll))
    return _winapi[0], _winapi[1]


def _image_name_tasklist(pid):
    """Fallback when ctypes is unavailable: the image *name* (no folder) from tasklist."""
    exe = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'tasklist.exe')
    try:
        out = subprocess.run([exe, '/FI', 'PID eq %d' % int(pid), '/FO', 'CSV', '/NH'],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=10,
                             creationflags=0x08000000).stdout
    except Exception:
        return None
    for line in out.decode('mbcs', 'replace').splitlines():
        line = line.strip()
        if line.startswith('"'):  # "INFO: No tasks ..." means the pid is gone
            return line.split('","')[0].strip('"') or None
    return None


def _image_path(pid):
    if ctypes is None:
        return _image_name_tasklist(pid)
    k32, _ = _win()
    h = k32.OpenProcess(_QUERY, False, int(pid))
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_uint32(len(buf))
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        k32.CloseHandle(h)


def _suspend(pid):
    """True if suspended, 'requested' if handed to the helper, False on failure."""
    if ctypes is None:
        return 'requested' if _run_helper(['-Suspend', '-ProcessId', str(int(pid))]) else False
    k32, ntdll = _win()
    h = k32.OpenProcess(_SUSPEND, False, int(pid))
    if not h:
        return False
    try:
        return ntdll.NtSuspendProcess(h) == 0
    finally:
        k32.CloseHandle(h)


def _terminate(pid, expect=None, case=None):
    """True if killed, 'requested' if handed to the helper, False on failure."""
    if ctypes is None:
        args = ['-Kill', '-ProcessId', str(int(pid))]
        if expect:
            args += ['-ExpectName', expect]
        if case:
            args += ['-CaseDir', case]
        return 'requested' if _run_helper(args) else False
    k32, _ = _win()
    h = k32.OpenProcess(_TERMINATE, False, int(pid))
    if not h:
        return False
    try:
        return bool(k32.TerminateProcess(h, KILL_EXIT_CODE))
    finally:
        k32.CloseHandle(h)


def _check_target(pid, exe):
    """Return (image_path, None) if pid may be acted on, else (None, reason)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None, 'no process id'
    if pid <= 4 or pid in (os.getpid(), os.getppid()):
        return None, 'pid %d is the system or Fibratus itself' % pid
    image = _image_path(pid)
    if not image:
        return None, 'pid %d already exited or cannot be opened' % pid
    name = ntpath.basename(image).lower()
    if exe and name != ntpath.basename(exe).lower():
        return None, 'pid %d now belongs to %s, not %s' % (pid, name, exe)
    if name in PROTECTED_PROCESSES:
        return None, '%s is in PROTECTED_PROCESSES' % name
    return image, None


def _log(record):
    try:
        os.makedirs(CCDC_DIR, exist_ok=True)
        with open(os.path.join(CCDC_DIR, 'actions.jsonl'), 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, default=str) + '\n')
    except OSError:
        pass


def _case_note(case, line):
    try:
        with open(os.path.join(case, 'response.txt'), 'a', encoding='utf-8') as f:
            f.write('%s  %s\n' % (time.strftime('%H:%M:%S'), line))
    except OSError:
        pass


def _run_helper(args):
    if not os.path.isfile(RESPOND_SCRIPT):
        return False
    ps = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                      r'System32\WindowsPowerShell\v1.0\powershell.exe')
    subprocess.Popen(
        [ps, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
         '-WindowStyle', 'Hidden', '-File', RESPOND_SCRIPT] + list(args),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=0x08000000)  # CREATE_NO_WINDOW
    return True


def _launch_helper(case):
    return _run_helper(['-CaseDir', case])


def _respond(detector, title, text, severity, pid, exe, remote, context):
    now = _now()
    target = pid if pid is not None else str(remote or 'na').replace(':', '-')
    case = os.path.join(CCDC_DIR, 'cases', '%s_%s_%s' % (
        time.strftime('%Y%m%d-%H%M%S'), detector, target))
    planned = set(RESPONSES.get(detector, ()))
    if detector in DISABLE_USER:
        planned.add('disable_user')
    done, notes, image = [], [], None

    if planned:
        image, why = _check_target(pid, exe) if pid is not None else (None, 'no local process')
        if why:
            notes.append('no process action: ' + why)
            planned = set()

    if planned & {'suspend', 'kill'}:
        if not _enforce:
            notes.append('dry-run: would suspend%s' % (' then kill' if 'kill' in planned else ''))
        else:
            r = _suspend(pid)
            if r is True:
                done.append('suspended')
            elif r:
                notes.append('suspend handed to PowerShell helper (ctypes unavailable)')
            else:
                notes.append('suspend failed')
    later = sorted(planned & {'quarantine', 'disable_user'})
    if later and not _enforce:
        notes.append('dry-run: would ' + ' and '.join(later))

    alert = {
        'time': time.strftime('%Y-%m-%d %H:%M:%S'), 'detector': detector, 'title': title,
        'text': text, 'severity': severity, 'pid': pid, 'exe': exe, 'image': image,
        'remote': str(remote) if remote is not None else None, 'context': context,
        'enforce': _enforce, 'planned': sorted(planned), 'done': done, 'notes': notes,
        'protected_accounts': sorted(PROTECTED_ACCOUNTS), 'ccdc_dir': CCDC_DIR,
        'kill_exit_code': KILL_EXIT_CODE,
    }
    launched = False
    try:
        os.makedirs(case, exist_ok=True)
        with open(os.path.join(case, 'alert.json'), 'w', encoding='utf-8') as f:
            json.dump(alert, f, indent=2, default=str)
        launched = _launch_helper(case)
        if not launched:
            notes.append('evidence helper missing: %s' % RESPOND_SCRIPT)
    except OSError as e:
        notes.append('could not write evidence folder: %s' % e)

    if 'kill' in planned and _enforce:
        _pending_kills[int(pid)] = {
            'exe': ntpath.basename(image).lower(), 'case': case, 'detector': detector,
            'marker': os.path.join(case, 'evidence.done'),
            'deadline': now + (KILL_DELAY if launched else 0)}
        if not launched:
            _process_pending_kills(now)

    _log({'time': alert['time'], 'detector': detector, 'pid': pid, 'exe': exe,
          'remote': alert['remote'], 'enforce': _enforce, 'planned': sorted(planned),
          'done': done, 'notes': notes, 'case': case})
    summary = ', '.join(done + notes) or 'evidence only'
    print('[CCDC-HUNT RESPONSE] %s: %s | evidence: %s' % (detector, summary, case), flush=True)


def _process_pending_kills(now):
    _last_pending_check[0] = now
    for pid in list(_pending_kills):
        p = _pending_kills[pid]
        if now < p['deadline'] and not os.path.exists(p['marker']):
            continue
        del _pending_kills[pid]
        image = _image_path(pid)
        if not image:
            result = 'already exited'
        elif ntpath.basename(image).lower() != p['exe']:
            result = 'not killed: pid now belongs to %s' % ntpath.basename(image)
        else:
            r = _terminate(pid, p['exe'], p['case'])
            if r is True:
                result = 'killed'
            elif r:
                result = 'kill handed to PowerShell helper (result in response.txt)'
            else:
                result = 'kill failed'
        _case_note(p['case'], '%s (pid %s): %s' % (p['exe'], pid, result))
        _log({'time': time.strftime('%Y-%m-%d %H:%M:%S'), 'detector': p['detector'],
              'pid': pid, 'exe': p['exe'], 'kill': result, 'case': p['case']})
        print('[CCDC-HUNT RESPONSE] %s %s (pid %s): %s'
              % (p['detector'], p['exe'], pid, result), flush=True)


def _prune(dq, window, now):
    while dq and now - (dq[0][0] if isinstance(dq[0], tuple) else dq[0]) > window:
        dq.popleft()


def _base_domain(name):
    labels = name.rstrip('.').split('.')
    if len(labels) < 3:
        return None, None
    return '.'.join(labels[-2:]), '.'.join(labels[:-2])


# ----------------------------------------------------------------------------
# Detectors
# ----------------------------------------------------------------------------
def _on_connect(event, params, now):
    exe = _lower(event.get('exe'))
    dip, dport = params.get('dip'), params.get('dport')

    # beaconing
    if exe not in BEACON_IGNORE and _is_remote(dip):
        key = (exe, str(dip), dport)
        times = _beacons[key]
        times.append(now)
        if len(times) >= BEACON_MIN_CONNECTIONS:
            ts = list(times)
            intervals = [b - a for a, b in zip(ts, ts[1:])]
            mean = statistics.mean(intervals)
            if BEACON_MIN_INTERVAL <= mean <= BEACON_MAX_INTERVAL:
                jitter = statistics.pstdev(intervals) / mean
                if jitter <= BEACON_MAX_JITTER:
                    _alert('beacon', key, 'Possible C2 beaconing',
                           '%s (pid %s) connected to %s:%s %d times every %.1fs '
                           '(jitter %.0f%%). cmdline: %s'
                           % (exe, event.get('pid'), dip, dport, len(ts), mean,
                              jitter * 100, event.get('cmdline')),
                           pid=event.get('pid'), exe=exe,
                           context={'destination': '%s:%s' % (dip, dport),
                                    'intervals_s': [round(i, 1) for i in intervals],
                                    'cmdline': event.get('cmdline')})

    # fan-out to many hosts on auth / admin ports
    if dport in AUTH_PORTS and exe not in FANOUT_IGNORE:
        key = (event.get('pid'), exe)
        dq = _fanout[key]
        dq.append((now, str(dip)))
        _prune(dq, FANOUT_WINDOW, now)
        hosts = {d for _, d in dq}
        if len(hosts) >= FANOUT_HOSTS:
            _alert('fanout', key, 'Process connecting to many hosts on auth/admin ports',
                   '%s (pid %s) reached %d hosts on ports like %s within %ds '
                   '(scanning, spraying or lateral movement). cmdline: %s'
                   % (exe, event.get('pid'), len(hosts), dport, FANOUT_WINDOW,
                      event.get('cmdline')),
                   pid=event.get('pid'), exe=exe,
                   context={'hosts': sorted(hosts)[:100], 'port': dport,
                            'cmdline': event.get('cmdline')})


def _on_accept(event, params, now):
    sport, dport = params.get('sport'), params.get('dport')
    if dport in AUTH_PORTS:
        remote, port = params.get('sip'), dport
    elif sport in AUTH_PORTS:
        remote, port = params.get('dip'), sport
    else:
        return
    if remote is None or not _is_remote(remote):
        return
    key = (str(remote), port)
    dq = _auth[key]
    dq.append(now)
    _prune(dq, AUTH_WINDOW, now)
    if len(dq) >= AUTH_CONNECTIONS:
        _alert('auth_burst', key, 'Inbound connection burst to authentication port',
               '%s opened %d connections to local port %s within %ds '
               '(password guessing / spraying / brute force?)'
               % (remote, len(dq), port, AUTH_WINDOW),
               remote=remote, context={'remote': str(remote), 'port': port,
                                       'connections': len(dq)})


def _on_send(event, params, now):
    exe = _lower(event.get('exe'))
    if exe in EXFIL_IGNORE or not _is_remote(params.get('dip')):
        return
    try:
        size = int(params.get('size') or 0)
    except (TypeError, ValueError):
        return
    key = (event.get('pid'), exe)
    dq = _exfil[key]
    dq.append((now, size))
    _prune(dq, EXFIL_WINDOW, now)
    total = sum(s for _, s in dq)
    if total >= EXFIL_BYTES:
        _alert('exfil', key, 'Large outbound data transfer',
               '%s (pid %s) sent %.1f MB to remote hosts (last: %s:%s) within %ds. '
               'cmdline: %s'
               % (exe, event.get('pid'), total / 1048576.0, params.get('dip'),
                  params.get('dport'), EXFIL_WINDOW, event.get('cmdline')),
               pid=event.get('pid'), exe=exe,
               context={'bytes': total, 'last_destination': '%s:%s' % (
                   params.get('dip'), params.get('dport')), 'cmdline': event.get('cmdline')})


def _on_dns(event, params, now):
    name = _lower(params.get('name'))
    domain, sub = _base_domain(name)
    if not domain or name.endswith('.arpa'):
        return
    exe = _lower(event.get('exe'))
    key = (exe, domain)
    dq = _dns[key]
    dq.append((now, sub))
    _prune(dq, DNS_WINDOW, now)
    unique = {s for _, s in dq}
    if len(unique) >= DNS_UNIQUE_SUBDOMAINS:
        _alert('dns_volume', key, 'High volume of unique DNS subdomains',
               '%s queried %d unique subdomains of %s within %ds (DNS tunneling?). '
               'Example: %s' % (exe, len(unique), domain, DNS_WINDOW, name),
               pid=event.get('pid'), exe=exe,
               context={'domain': domain, 'sample': sorted(unique)[:25]})


def _on_process(event, params, now):
    child = _lower(params.get('name') or event.get('exe'))
    if child not in RECON_TOOLS:
        return
    ppid = params.get('ppid') or event.get('ppid')
    dq = _recon[ppid]
    dq.append((now, child))
    _prune(dq, RECON_WINDOW, now)
    tools = sorted({t for _, t in dq})
    if len(tools) >= RECON_DISTINCT_TOOLS:
        _alert('recon_burst', ppid, 'Burst of discovery commands',
               'Parent pid %s launched %d distinct discovery tools within %ds: %s. '
               'Latest: %s' % (ppid, len(tools), RECON_WINDOW, ', '.join(tools),
                               params.get('cmdline') or event.get('cmdline')),
               severity='medium', pid=ppid,
               exe=_lower(event.get('exe')) if str(event.get('pid')) == str(ppid) else None,
               context={'tools': tools,
                        'latest_cmdline': params.get('cmdline') or event.get('cmdline')})


def _on_file(event, params, now):
    exe = _lower(event.get('exe'))
    if exe in FILE_IGNORE:
        return
    path = str(params.get('file_path') or '')
    if not path:
        return
    folder = path.rsplit('\\', 1)[0].lower()
    key = (event.get('pid'), exe)
    dq = _files[key]
    dq.append((now, folder))
    _prune(dq, FILE_WINDOW, now)
    dirs = {d for _, d in dq}
    if len(dq) >= FILE_OPS and len(dirs) >= FILE_DIRS:
        _alert('file_burst', key, 'Mass file rename/delete (ransomware-like)',
               '%s (pid %s) renamed/deleted %d files across %d folders within %ds. '
               'Latest: %s. cmdline: %s'
               % (exe, event.get('pid'), len(dq), len(dirs), FILE_WINDOW, path,
                  event.get('cmdline')),
               severity='critical', pid=event.get('pid'), exe=exe,
               context={'folders': sorted(dirs)[:50], 'latest': path,
                        'cmdline': event.get('cmdline')})


_HANDLERS = {
    'Connect': _on_connect,
    'Accept': _on_accept,
    'Send': _on_send,
    'QueryDns': _on_dns,
    'CreateProcess': _on_process,
    'RenameFile': _on_file,
    'DeleteFile': _on_file,
}


# ----------------------------------------------------------------------------
# Fibratus entry points
# ----------------------------------------------------------------------------
def on_init():
    global _enforce
    args = [str(a).lower() for a in getattr(sys, 'argv', [])[1:]]
    if 'enforce' in args:
        _enforce = True
    elif 'dry-run' in args or 'dryrun' in args:
        _enforce = False
    set_filter("evt.name in ('Connect', 'Accept', 'Send', 'QueryDns', "
               "'CreateProcess', 'RenameFile', 'DeleteFile')")
    interval(10)
    print('[CCDC-HUNT] filament loaded; watching Connect/Accept/Send/QueryDns/'
          'CreateProcess/RenameFile/DeleteFile events', flush=True)
    if _enforce:
        print('[CCDC-HUNT] response mode: ENFORCE (suspend/kill/quarantine are live)', flush=True)
    else:
        print('[CCDC-HUNT] response mode: dry-run (evidence only; add ",enforce" to act)',
              flush=True)
    if not os.path.isfile(RESPOND_SCRIPT):
        print('[CCDC-HUNT] WARNING: %s not found; evidence collection is off' % RESPOND_SCRIPT,
              flush=True)
    if ctypes is None:
        print('[CCDC-HUNT] note: ctypes could not be loaded from the Fibratus Python folder; '
              'suspend/kill will go through the PowerShell helper (a second or two slower)',
              flush=True)


def on_next_event(event):
    handler = _HANDLERS.get(event.get('name'))
    if handler is None:
        return
    now = _now()
    handler(event, event.get('params') or {}, now)
    if _pending_kills and now - _last_pending_check[0] >= 1.0:
        _process_pending_kills(now)


def on_interval():
    now = _now()
    if _pending_kills:
        _process_pending_kills(now)
    for store, window in ((_dns, DNS_WINDOW), (_auth, AUTH_WINDOW),
                          (_fanout, FANOUT_WINDOW), (_recon, RECON_WINDOW),
                          (_files, FILE_WINDOW), (_exfil, EXFIL_WINDOW)):
        for key in list(store.keys()):
            _prune(store[key], window, now)
            if not store[key]:
                del store[key]
    for key in list(_beacons.keys()):
        if now - _beacons[key][-1] > BEACON_MAX_INTERVAL * 2:
            del _beacons[key]
    for key in list(_last_alert.keys()):
        if now - _last_alert[key] > ALERT_COOLDOWN:
            del _last_alert[key]
