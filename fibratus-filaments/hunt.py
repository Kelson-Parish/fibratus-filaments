"""
Runs all the CCDC filaments at once, since Fibratus runs only one filament per host
"""
import baseline
import beacons
import defense_tampering
import dns_tunnel
import inbound_admin
import internal_spread
import mass_file_changes
import persistence_changes
import recon_burst
import respawns
import suspicious_shells
from utils.ccdc import COLUMNS, latest_rows, load_names, warnings
from utils.dotdict import dotdictify

HANDLERS = {
    'CreateProcess': [suspicious_shells, defense_tampering, recon_burst, respawns],
    'TerminateProcess': [defense_tampering],
    'Connect': [suspicious_shells, beacons, internal_spread, inbound_admin],
    'Accept': [inbound_admin],
    'QueryDns': [dns_tunnel],
    'RegSetValue': [persistence_changes, defense_tampering],
    'CreateFile': [persistence_changes],
    'WriteFile': [persistence_changes],
    'RenameFile': [mass_file_changes],
    'DeleteFile': [mass_file_changes],
}


def active():
    """Every module in HANDLERS, once each"""
    return list({m.__name__: m for modules in HANDLERS.values() for m in modules}.values())


def attempt(module, step, *args):
    """Runs one step of a filament, because one broken check must not stop the others"""
    try:
        getattr(module, step, lambda: None)(*args)
    except Exception as e:
        warnings[module.__name__] = '%s failed: %r' % (step, e)


def on_init():
    load_names()
    for module in active():
        attempt(module, 'setup')
    # baseline joins in only when one has been recorded on this host
    if baseline.load():
        HANDLERS['CreateProcess'].append(baseline)
        HANDLERS['Connect'].append(baseline)
    # use each filament's own filter, because unfiltered file and registry events would be too many
    set_filter(' or '.join('(%s)' % m.FILTER for m in active()))
    columns(COLUMNS)
    interval(2)


@dotdictify
def on_next_event(event):
    for module in HANDLERS.get(event.name, []):
        attempt(module, 'check', event)


def on_interval():
    for module in active():
        attempt(module, 'poll')
    for row in latest_rows(*[m.findings for m in active()]):
        add_row(row)
    render_table()
