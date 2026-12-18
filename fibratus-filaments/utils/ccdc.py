"""Shared helpers for the CCDC filaments. Uses only Python 3.7 standard library."""
import csv
import datetime
import ipaddress
import json
import os
import subprocess
import time
from types import SimpleNamespace

# internal networks that use public addresses, such as ['203.0.113.0/24']. Private addresses always count as internal.
INTERNAL = []

DATA_DIR = r'C:\ccdc'
COLUMNS = ['Time', 'Filament', 'Process', 'PID', 'Finding']
MAX_ROWS = 25
SYSTEM_ROOT = os.environ.get('SystemRoot', r'C:\Windows')

warnings = {}    # filament -> problem, shown at the top of the table
names = {}       # pid -> lowercase program name
paths = {}       # pid -> lowercase program path
_internal = [ipaddress.ip_network(n, strict=False) for n in INTERNAL]


def event_time(event):
    """Seconds taken from the event itself, so that replayed captures time correctly."""
    try:
        return event.timestamp.timestamp()
    except (AttributeError, OSError, ValueError):
        return time.time()


def to_ip(value):
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def is_local(ip):
    """True for addresses that never leave this host."""
    return ip is None or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local


def is_internal(ip):
    return ip.is_private or any(ip in net for net in _internal)


def load_names():
    """Learns what is already running, because events only give the parent's process id."""
    try:
        exe = os.path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        out = subprocess.run([exe, '-NoProfile', '-NonInteractive', '-Command',
                              'Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | '
                              'ConvertTo-Csv -NoTypeInformation'],
                             stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60, check=True)
        for row in csv.reader(out.stdout.decode(errors='replace').splitlines()):
            if len(row) == 3 and row[0].isdigit():
                names[int(row[0])] = row[1].lower()
                paths[int(row[0])] = row[2].lower()
        if not names:
            raise ValueError('PowerShell listed nothing')
    except Exception as e:
        warnings['process names'] = 'programs that were already running are unknown, so some can be missed: %s' % e


def remember(event):
    names[event.params.pid] = (event.params.name or '').lower()
    paths[event.params.pid] = (event.params.exe or '').lower()


def files_under(folder):
    """(lowercase path, (modified time, size)) of every file in a folder and the folders below it"""
    waiting = [folder]
    while waiting:
        try:
            with os.scandir(waiting.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        waiting.append(entry.path)
                    else:
                        info = entry.stat(follow_symlinks=False)
                        yield entry.path.lower(), (info.st_mtime, info.st_size)
        except OSError:    # removed meanwhile, or not readable
            continue


def made_up_event():
    """Stands in for an event when a finding comes from looking at the host instead"""
    return SimpleNamespace(timestamp=datetime.datetime.now(), host=os.environ.get('COMPUTERNAME', ''))


def regular(times, at_least, shortest=5, most_jitter=0.35):
    """(average gap, jitter) when times are evenly spaced, otherwise None. Random timing has a jitter of about 1."""
    t = list(times)
    if len(t) < at_least:
        return None
    gaps = [b - a for a, b in zip(t, t[1:])]
    mean = sum(gaps) / len(gaps)
    if mean < shortest:
        return None
    jitter = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean
    return (mean, jitter) if jitter <= most_jitter else None


class Findings:
    """Keeps one table row per finding and logs each finding to a file once. Urgent ones are listed first."""

    def __init__(self, filament, urgent=False):
        self.filament = filament
        self.urgent = urgent
        self.found = {}

    def add(self, key, event, process, pid, text):
        now = event_time(event)
        is_new = key not in self.found
        clock = time.strftime('%H:%M:%S', time.localtime(now))
        self.found[key] = ((self.urgent, now), [clock, self.filament, str(process), str(pid), text])
        if is_new:
            self._log(event, process, pid, text)

    def _log(self, event, process, pid, text):
        record = {'time': str(event.timestamp), 'host': event.host, 'filament': self.filament,
                  'process': str(process), 'pid': pid, 'finding': text}
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(os.path.join(DATA_DIR, 'findings.jsonl'), 'a') as f:
                f.write(json.dumps(record, default=str) + '\n')
        except OSError as e:    # keep hunting even if the disk is full or the folder is locked
            warnings['findings file'] = 'could not save: %s' % e


def latest_rows(*groups):
    """Warnings, then urgent findings, then the rest, newest first."""
    rows = [item for group in groups for item in list(group.found.values())]
    rows.sort(key=lambda item: item[0], reverse=True)
    table = [['', name, '', '', 'WARNING ' + text] for name, text in list(warnings.items())]
    table += [row for _, row in rows[:MAX_ROWS]]
    if len(rows) > MAX_ROWS:
        table.append(['', '', '', '', '%d more are only in findings.jsonl' % (len(rows) - MAX_ROWS)])
    return table
