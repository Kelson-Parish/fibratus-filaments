# CCDC Windows hunting and incident response

Tools for finding an attacker on a Windows host, and for writing up what they did.

> **Status: not yet tested on Windows.** The filaments pass tests with simulated events, but have not run
> inside Fibratus. The PowerShell scripts have never been run. Work through the
> [lab checklist](#lab-checklist) before relying on any of this.

## Which tool do I need?

| Question | Run | Fibratus rules stay on? |
|---|---|---|
| Is this host compromised? | `check_host.ps1` | Yes |
| What happened, and when? | `ir_sysmon.ps1` | Yes |
| What is the attacker doing right now? | `start-hunt.ps1` | **No** |

Every tool works on one host at a time and only reports. None of them block, kill or fix anything. Findings are
leads, so a person has to decide what is malicious. **No findings does not mean a host is clean.**

## Requirements

- Windows PowerShell 5.1, run as administrator
- For `ir_sysmon.ps1`: Sysmon, with a configuration that records the events listed [below](#what-it-needs)
- For hunting: Fibratus, from the **full** installer. The slim one leaves out filaments.

Python does not need to be installed. Fibratus includes its own copy for filaments.

## Setup

1. Copy `host-checks` to the host.
2. Copy the contents of `fibratus-filaments` into `C:\Program Files\Fibratus\Filaments`. `ccdc.py` goes into the
   `utils` folder that is already there.
3. Edit the settings for your environment:

| File | Setting | What to put there |
|---|---|---|
| `check_host.ps1` | `$ExpectedAdmins` | Accounts that should be administrators |
| | `$ExpectedPorts` | Ports this host should listen on |
| | `$WebRoots` | Website folders. IIS sites are found automatically. |
| `inbound_admin.py` | `TRUSTED` | Your team's IP addresses |
| | `EXPECTED` | Each port your services use, and the programs allowed to use it. Common Windows and web ports are already listed. |
| `suspicious_shells.py` | `NEVER_RUN` | Programs that should never run. Starts with `update.exe`. |
| | `ALLOWED` | Folders of your own software that runs from `ProgramData`, `AppData` or similar |
| `persistence_changes.py` | `WEB_FOLDERS` | Website folders. IIS sites are found automatically. |
| `defense_tampering.py` | `PROTECTED` | Any other security agents you deploy |
| `utils/ccdc.py` | `INTERNAL` | Your internal networks, if they use public IP addresses |
| `internal_spread.py` | `IGNORE` | Your own tools that contact many hosts |


Windows may block the scripts. This allows them in the current PowerShell window only:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

## check_host.ps1: is this host compromised?

Looks for what an attacker leaves behind: accounts, services, scheduled tasks, autoruns, WMI subscriptions, web
shells, network connections and logon screen backdoors.

```powershell
.\check_host.ps1                      # every check
.\check_host.ps1 services,tasks       # only some checks
.\check_host.ps1 -Compare C:\ccdc\check-WEB1-20270110-090000.json    # also show what is new
```

- **ALERT** is a strong sign of a backdoor. **REVIEW** is unusual and needs a person to decide.
- If it ends with `THESE CHECKS FAILED`, those checks say nothing about the host.
- Each run saves a report in `C:\ccdc`. Run it again with `-Compare` after cleaning up.

It can miss autoruns of users who are not logged in, malware that exists only in memory, rootkits, UDP listeners, and
backdoors in Active Directory permissions or Group Policy.

## ir_sysmon.ps1: what happened?

Drafts an incident report from Sysmon and the Windows event logs, including a timeline, process tree, network
activity, remote logons and suspicious changes. Parts marked TODO need a person.

```powershell
.\ir_sysmon.ps1 web1                                                    # last 24 hours
.\ir_sysmon.ps1 web1-shell -From '14:05' -To '14:30' -ProcessId 4120    # one process and what it started
.\ir_sysmon.ps1 web1 -Export                                            # only save copies of the logs
.\ir_sysmon.ps1 web1 -LogFolder D:\evidence\web1                        # analyse saved logs
```

Results go to `C:\ccdc\cases\<name>`. **Run `-Export` before cleaning a host**, and copy the files somewhere else.

### What it needs

| Source | Events |
|---|---|
| Sysmon | 1, 3, 5, 11, 13 and 22. Ideally also 8, 10 and 19-21. |
| Security log | Auditing for logons, account and group management, and scheduled tasks |
| PowerShell log | Script block logging |

Sysmon does not record network connections (event 3) unless its configuration says so. The end of each report lists
which events were found, which logs could not be read, and whether a log goes back far enough.

## start-hunt.ps1: what is happening right now?

Stops the Fibratus service, opens `check_host.ps1` in a second window, and starts the `hunt` filament.

```powershell
.\start-hunt.ps1
```

**Fibratus rules are off on that host while it runs**, because only one copy of Fibratus can run at a time. Keep hunts to 10-15 minutes, on one host at a time.

**Always stop with Ctrl+C**, this turns the rules back on. Closing the window may leave them off. The last line
should say `Running`. To check later, run `Get-Service fibratus`.

`hunt` runs these filaments together. The table shows warnings first, then the three **urgent** filaments, then the rest.
It holds 25 findings; all of them are saved to `C:\ccdc\findings.jsonl`. A `WARNING` row means part of the hunt is not
working.

| Filament | Finds |
|---|---|
| `persistence_changes` (urgent) | New or changed services, scheduled tasks, autoruns, logon and COM hijacks, SSH keys and web scripts |
| `suspicious_shells` (urgent) | Anything unusual started by a web server or database, shells started by WinRM, WMI, PsExec or the logon screen, shells making network connections, programs in folders like `Temp` and `ProgramData`, and programs in `NEVER_RUN` |
| `defense_tampering` (urgent) | Defender, the firewall, Sysmon, auditing or event logs being turned off or cleared. Also new inbound firewall rules, RDP being turned on and WDigest storing plaintext passwords. |
| `recon_burst` | One parent process starting 4 or more different recon tools within a minute |
| `beacons` | A process connecting to the same address at regular intervals |
| `internal_spread` | A process reaching 5 or more internal hosts on one port, or 10 or more ports on one host |
| `inbound_admin` | RDP, WinRM, SSH or VNC connections from addresses not in `TRUSTED`, and programs accepting connections on ports they are not listed for in `EXPECTED` |
| `dns_tunnel` | Many long, unique lookups under one domain |
| `respawns` | The same command starting 5 or more times at regular intervals |
| `mass_file_changes` | A process renaming or deleting 50 or more files in 30 seconds |
| `baseline` | Programs and connections that were not seen before. Used only if you recorded a baseline. |

To run just one, stop the service first and start it again afterward:

```powershell
Stop-Service fibratus
fibratus run -f beacons       # Ctrl+C to stop
Start-Service fibratus
```

The limits are at the top of each file. Your own work can trigger findings too: remote administration, software installs,
monitoring agents and the scoring engine. Installers often run from `Temp`.

Hunting only sees what happens while it runs. It also misses:

- C2 that keeps a single connection open
- Programs that restart less often than about every 3 minutes, in a 15-minute hunt
- New WMI subscriptions and accounts. `check_host.ps1` looks for those.
- Changes to the scheduled tasks that come with Windows. New tasks in the same folders are reported.
- Backdoors that run inside `svchost.exe` or IIS, because their ports look normal
- Code injection and password theft from LSASS
- Attacks on Active Directory, such as DCSync and Kerberoasting

Web scripts that were renamed or moved into place are found by checking the website folders every 30 seconds, so those
findings do not say which program did it.

### Recording a baseline (optional)

Only do this on a host you are confident is clean, or the attacker's tools could be added to the baseline.

```powershell
Stop-Service fibratus
fibratus run -f "baseline,learn"     # use the host normally for 15-30 minutes, then Ctrl+C
Start-Service fibratus
```

This creates `C:\ccdc\baseline.json`, and `hunt` uses it from then on. Read through it for anything odd, and keep a
copy off the host. Delete the file to stop using it.

## Lab checklist

Use a clean member server and a domain controller.

- [ ] `check_host.ps1` finishes with no failed checks, and Defender does not block it
- [ ] `check_host.ps1 tasks` reports a harmless planted task as an ALERT:
  ```powershell
  schtasks /create /tn ccdctest /tr "powershell -enc AAAA" /sc once /st 23:59
  .\check_host.ps1 tasks
  schtasks /delete /tn ccdctest /f
  ```
- [ ] `fibratus list filaments` includes `hunt`
- [ ] With `hunt` running, starting `whoami`, `ipconfig`, `tasklist` and `nltest` from one command prompt within a
      minute shows a `recon_burst` finding
- [ ] With `hunt` running, the table has no `WARNING` rows
- [ ] With `hunt` running, planting and deleting the `ccdctest` task above shows a `persistence_changes` finding
- [ ] With `hunt` running, `powershell -c "iwr http://<another lab host>"` shows a `suspicious_shells` finding
- [ ] With `hunt` running, adding a Defender exclusion shows a `defense_tampering` finding. Remove it afterward:
  ```powershell
  Add-MpPreference -ExclusionPath C:\ccdctest
  Remove-MpPreference -ExclusionPath C:\ccdctest
  ```
- [ ] With `hunt` running normally, `inbound_admin` does not report your own services. Add any it does to `EXPECTED`.
- [ ] With `hunt` running, a copy of `whoami.exe` named `C:\Windows\Temp\update.exe` shows a `suspicious_shells` finding
      when you run it. Delete it afterward.
- [ ] With `hunt` running, renaming a `.txt` file in a website folder to `.aspx` shows a `persistence_changes` finding
      within about 30 seconds. Delete it afterward.
- [ ] After Ctrl+C, `Get-Service fibratus` says `Running`
- [ ] `ir_sysmon.ps1 test` shows the same activity as a recon burst, with no `NOT READ` warnings
- [ ] `ir_sysmon.ps1 test2 -Export` saves the logs, and `-LogFolder` can read them

## CCDC detection rules and the ccdc_hunt filament

[`ccdc-detections/`](ccdc-detections/README.md) has 59 Fibratus detection rules for the service, plus the
`ccdc_hunt` filament and a script that tests it. To install them, run this from an Administrator PowerShell:

```powershell
# installs ccdc_hunt, then runs it alongside the self-test (the service stays off until you press Q in that window)
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1))) -Test
```

Add `-WithRules` to also install the rules. Add `-Run -Respond` to hunt with automatic response: suspend, kill and quarantine, plus an evidence folder per alert in `C:\ccdc\ccdc_hunt\cases`. See [ccdc-detections/README.md](ccdc-detections/README.md).

**Testing for the WindowsHardening module:** `Install-Fibratus`, `Start-FibratusHunt` and `Get-FibratusCase` are being prepared as a pull request to BYU-CCDC's WindowsHardening module. To try them on a test VM, run `load-test-module.ps1` from an Administrator PowerShell:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/load-test-module.ps1)))
Install-Fibratus
```

See [the module section](ccdc-detections/README.md#windowshardening-module-testing).
