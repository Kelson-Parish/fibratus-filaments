"""
Finds one process renaming or deleting many files in a short time
"""
from utils.ccdc import COLUMNS, Findings, event_time, latest_rows
from utils.dotdict import dotdictify

FILTER = "evt.name in ('RenameFile', 'DeleteFile')"

WINDOW = 30       # seconds
THRESHOLD = 50    # different files
IGNORE = {'tiworker.exe', 'trustedinstaller.exe', 'msmpeng.exe'}

findings = Findings('mass_file_changes')
changed = {}      # pid -> {path: last time}
last_prune = {}   # pid -> time old entries were last removed


def check(event):
    path = event.params.file_path
    if not path or (event.exe or '').lower() in IGNORE:
        return
    now = event_time(event)
    files = changed.setdefault(event.pid, {})
    files[path] = now
    # removing old entries for every event would be slow during a real attack
    if now - last_prune.get(event.pid, 0) >= 1 or len(files) == THRESHOLD:
        files = {p: ts for p, ts in files.items() if now - ts <= WINDOW}
        changed[event.pid] = files
        last_prune[event.pid] = now
    if len(files) >= THRESHOLD:
        findings.add(event.pid, event, event.exe, event.pid,
                     'changed %d files in %ds, latest %s' % (len(files), WINDOW, path))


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
