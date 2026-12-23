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

Usage:  fibratus run -f ccdc_hunt
Alerts go to every alert sender enabled in fibratus.yml (Eventlog by default).
"""

import ipaddress
import statistics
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


def _alert(detector, key, title, text, severity='high'):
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
                              jitter * 100, event.get('cmdline')))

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
                      event.get('cmdline')))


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
               % (remote, len(dq), port, AUTH_WINDOW))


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
                  params.get('dport'), EXFIL_WINDOW, event.get('cmdline')))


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
               'Example: %s' % (exe, len(unique), domain, DNS_WINDOW, name))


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
               severity='medium')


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
               severity='critical')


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
    set_filter("evt.name in ('Connect', 'Accept', 'Send', 'QueryDns', "
               "'CreateProcess', 'RenameFile', 'DeleteFile')")
    interval(10)
    print('[CCDC-HUNT] filament loaded; watching Connect/Accept/Send/QueryDns/'
          'CreateProcess/RenameFile/DeleteFile events', flush=True)


def on_next_event(event):
    handler = _HANDLERS.get(event.get('name'))
    if handler is None:
        return
    handler(event, event.get('params') or {}, _now())


def on_interval():
    now = _now()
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
