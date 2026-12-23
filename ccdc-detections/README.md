# BYU CCDC – Fibratus detections

Custom Fibratus detections for the 28 attacker behaviors in [rules.md](rules.md).

```
rules/                 59 detection rules (YAML), loaded by the Fibratus service (the EDR)
rules/macros/          ccdc_macros.yml: shared lists and macros used by the rules
filaments/ccdc_hunt.py Python filament for the counting, rate and periodicity detections rules can't express
filaments/ccdc_hunt_respond.ps1  evidence + response helper the filament launches for each alert
filaments/test_ccdc_hunt.ps1  harmless activity that should trip every filament detector
../install.ps1         one-shot installer at the repo root (downloads this repo and installs into Fibratus)
module/Public/TH-IR/   Install-Fibratus, Start-FibratusHunt, Get-FibratusCase for BYU-CCDC's WindowsHardening module
../load-test-module.ps1 loads WindowsHardening with those cmdlets applied, for testing before the PR
```

## WindowsHardening module (testing)

The plan is to add these to BYU-CCDC's `WindowsHardening` module (public-ccdc-resources) by pull request once tested. They replace the old `Dev/Install-Fibratus.ps1`, which streamed raw events to Splunk/NXLog with the rule engine off and wrote a config the current Fibratus rejects.

| Cmdlet | What it does |
|---|---|
| `Install-Fibratus [-SkipRules]` | Installs or upgrades to the latest full Fibratus MSI (SHA256 + signature checked), installs the 59 rules + macros (validated; rolled back if they fail), the filament and its helper, removes the old event-stream task, and leaves the service (rules) running. Alerts go to the Application event log. |
| `Start-FibratusHunt [-Respond]` | Pauses the service, runs the filament in the window until you press Q, then turns the service back on. `-Respond` enforces suspend/kill/quarantine. |
| `Get-FibratusCase [-Latest] [-Name text]` | Lists evidence folders newest first, or prints one case's summary and kill results. |

To try it on a test VM (Administrator PowerShell; this replaces the installed WindowsHardening module until you run the official `loader.ps1` again):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/load-test-module.ps1)))
Install-Fibratus
Start-FibratusHunt -Respond
Get-FibratusCase -Latest
```

The module does not include the self-test. To check the filament on a test VM while `Start-FibratusHunt -Respond` is running, run this in a second Administrator window; it starts a throwaway process that should be killed:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/ccdc-detections/filaments/test_ccdc_hunt.ps1))) -Test respond
```

`load-test-module.ps1 -OutPath <public-ccdc-resources>\windows` writes the patched module folder instead of installing it, ready for the PR.

## Quick install

From an **Administrator** PowerShell on a box with the **full** Fibratus 3.x MSI installed (the slim MSI has no filament support):

```powershell
# install the filament only
irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1 | iex

# install, then run the filament and the self-test (the service stays off until you press Q in that window)
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1))) -Test

# also install the 59 rules + macros and validate them
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1))) -WithRules
```

`-Run` runs the filament without the test. Add `-Respond` to `-Run` to hunt with automatic response, or to `-Test` to check that response works (see [Filament response](#filament-response)). `-Source C:\path\to\repo` installs from a local copy instead of downloading. The repo has to be public for the download to work.

## Rules vs. filaments

* **Rules** (`rules/*.yml`) are what the Fibratus service evaluates continuously. They alert and can `kill` / `isolate`. This is the EDR, and almost all coverage lives here.
* **Filaments** (`filaments/*.py`) are Python scripts run with `fibratus run -f <name>`. The rule language has no counters or aggregation, so anything shaped like "N events in X seconds" or "regular interval" (beaconing, spraying bursts, DNS volume, mass renames, exfil volume) is in `ccdc_hunt.py`.

> **Warning:** `fibratus run -f ccdc_hunt` starts its own kernel trace sessions with the **same names** the service uses. Starting it stops the service's sessions, and the rule engine stays blind until you restart the service. Use the filament as a **hunting window** on a box: stop the service, run the filament for a while, then restart the service.

## Setup (do this before the competition)

`Install-Fibratus` in the WindowsHardening module (see [below](#windowshardening-module-testing)) does steps 1, 2, 4 and 5 for you.

1. **The latest Fibratus 3.x, full MSI** is required (rules use `evt.*`, `module.*`, `dll.*` field names; the slim MSI cannot run filaments).
2. Copy `rules\ccdc_*.yml` to `C:\Program Files\Fibratus\Rules\`, `rules\macros\ccdc_macros.yml` to `C:\Program Files\Fibratus\Rules\Macros\`, and `filaments\ccdc_hunt.py` to `C:\Program Files\Fibratus\Filaments\`. The service loads `Rules\*` and `Rules\Macros\*` by default (not subfolders), so `fibratus.yml` needs no changes.
3. **Edit your subnets** in two places:
   * `rules/macros/ccdc_macros.yml`: add the team's internal CIDRs to `ccdc_remote_dip`.
   * `filaments/ccdc_hunt.py`: add the same CIDRs to `TEAM_SUBNETS`.

   Until you do this, the "outbound connection" rules treat traffic between your own boxes as remote and get noisy.
4. Keep the **stock** rules and macros in `Rules\` and `Rules\Macros\`: the CCDC rules use stock macros such as `spawn_process` and `open_file`.
5. Run `fibratus rules validate`. **One rule that fails to compile stops the whole engine from loading**, so always validate after editing.
6. Restart the service (`Restart-Service fibratus`). Alerts go to the Windows Event Log by default (configure Slack/email in `alertsenders`).
7. Keep call-stack enrichment on (the default). `ccdc_07_registry_hive_saved_to_disk` depends on it.

## Coverage

Status: **Covered** = solid endpoint signal. **Partial** = some signal, with known blind spots. **Skipped** = no meaningful Fibratus signal; only tooling command lines are caught, and the real detection needs other telemetry.

| # | Behavior | Status | Rules | Notes |
|---|---|---|---|---|
| 1 | Kerberoasting | Partial | `01_kerberos_traffic_from_unusual_process`, `01_kerberos_attack_tooling_commandline` | Fibratus can't see the TGS requests. Real signal = DC Security 4769 with RC4 (0x17), many SPNs per account. |
| 2 | Golden / silver ticket | Partial | `01_*` (both), `02_kerberos_ticket_file_written` | Forged-ticket *use* looks like normal Kerberos. Needs DC 4768/4769 anomalies. Only tooling, ticket files and direct KDC traffic are caught. |
| 3 | AS-REP roasting | Partial | `01_*` (both) | Covered by direct port-88 traffic and GetNPUsers/asreproast/UAC-bit queries. Authoritative signal = 4768 with pre-auth type 0. |
| 4 | DCSync | Partial | `04_dcsync_tooling_commandline` | Replication is DRSUAPI RPC, invisible to Fibratus. Real signal = DC 4662 with replication GUIDs from a non-DC account. Misses secretsdump run from Linux. |
| 5 | AD CS abuse | Partial | `05_adcs_abuse_tooling_commandline`, `05_adcs_ca_configuration_modified`, `05_certificate_private_key_exported` | CA registry changes (ESC6/ESC7) are solid. Enrollment itself needs CA events 4886/4887. |
| 6 | GPO abuse | Covered | `06_gpo_sysvol_execution_settings_modified`, `06_gpo_script_spawned_suspicious_child` (+ `19_*` for GPO immediate tasks) | Fires when your team edits GPOs too. |
| 7 | NTDS / hive theft | Covered | `07_ntds_dit_access_or_copy`, `07_credential_hive_or_ntds_dump_commandline`, `07_registry_hive_saved_to_disk` | Hive-save rule also catches remote secretsdump via Remote Registry. |
| 8 | DLL side-loading / hijack | Covered | `08_trusted_binary_loaded_untrusted_dll_from_writable_path`, `08_system_dll_name_loaded_from_unusual_path` | Stock rules add phantom-DLL and copied-binary variants. |
| 9 | Process injection / hollowing | Covered | `09_remote_thread_created_by_suspicious_process`, `09_thread_context_set_after_spawning_child` | The stock ruleset is much deeper here (unbacked memory, APC, section mapping). Keep it on. |
| 10 | WMI persistence / execution | Covered | `10_wmi_provider_host_spawned_suspicious_child`, `10_wmi_event_subscription_persistence`, `10_wmi_process_creation_commandline` | No WMI-Activity provider. Subscriptions created remotely are seen when they fire. |
| 11 | Unusual named pipes | Partial | `11_known_offensive_named_pipe`, `11_remote_smb_access_to_admin_rpc_pipe` | Default pipe names only. **Verify in lab** that pipe opens arrive as `CreateFile` + `file.type = 'Pipe'` + `\Device\NamedPipe\` paths. |
| 12 | Driver loading abuse | Covered | `12_untrusted_or_unusual_path_driver_loaded`, `12_known_vulnerable_driver_loaded`, `12_driver_dropped_then_loaded` | Drivers loaded at boot (before Fibratus starts) aren't seen. |
| 13 | Rare logon / delegation abuse | **Skipped** | `13_alternate_credential_use_commandline` (tooling only) | Fibratus has no logon telemetry. Needs Security 4624 (type 3/9/10 + source IP), 4648, 4769 S4U. |
| 14 | DNS tunneling / covert channels | Covered | `14_dns_query_with_encoded_subdomain`, `14_direct_dns_traffic_from_unusual_process` + filament `dns_volume` | Per-process query volume is filament-only. |
| 15 | C2 beaconing | Partial | `15_outbound_connection_from_unusual_process` + filament `beacon` | Interval regularity is filament-only. The rule flags the processes implants usually live in. |
| 16 | Password guessing / spraying | **Skipped** (rules) | `16_password_spray_tooling_commandline` + filament `auth_burst`, `fanout` | Failed logons (4625/4771/4776) aren't Fibratus telemetry. The filament gives connection-burst heuristics. |
| 17 | RDP / SMB lateral movement | Covered | `17_executable_or_script_dropped_over_smb`, `17_winrm_remote_session_suspicious_child`, `17_rdp_hijack_or_rdp_settings_changed`, plus `10_*`, `11_remote_smb_*`, `18_service_control_manager_*` | "Remote logon" itself isn't visible. Detected through what follows it (drops, service/WMI/WinRM children). |
| 18 | Service execution / persistence | Covered | `18_service_imagepath_suspicious_command`, `18_service_control_manager_spawned_suspicious_process`, `18_service_registered_directly_in_registry` | |
| 19 | Scheduled task persistence | Covered | `19_task_changed_then_suspicious_task_launch`, `19_scheduled_task_created_with_suspicious_action` | Task file and launched process are correlated by time only. |
| 20 | PowerShell / script host abuse | Covered | `20_script_interpreter_unusual_parent`, `20_powershell_suspicious_commandline`, `20_script_host_network_then_child_process` | |
| 21 | Living off the land | Covered | `21_lolbin_download_or_proxy_execution`, `21_renamed_windows_utility`, `22_sensitive_credential_file_read` | Renamed-utility rule also catches the sticky-keys `cmd.exe → sethc.exe` swap. |
| 22 | Credential access | Covered | `22_credential_dumping_commandline`, `22_lsass_access_by_untrusted_or_script_process`, `22_sensitive_credential_file_read`, plus `07_*` | Stock ruleset has ~25 more credential-access rules. |
| 23 | Privilege escalation | Partial | `23_system_process_spawned_by_service_account`, `23_privileged_account_or_ad_permission_change_commandline`, `23_security_policy_or_debugger_hijack_registry` | Broad behavior. Potato exploits, account/ACL changes, UAC/IFEO/WDigest/DnsAdmins are covered. Kernel exploits are mostly not. Stock UAC-bypass rules help. |
| 24 | Discovery and staging | Partial | `24_active_directory_recon_tooling`, `24_archive_created_in_staging_location` + filament `recon_burst`, `fanout` | "Bursts" need counting, so filament only. Rules flag high-signal recon and staging. |
| 25 | Ransomware-like file activity | Covered | `25_recovery_inhibition_commandline`, `25_rename_followed_by_ransom_note` + filament `file_burst` | Mass-change rate is filament-only. |
| 26 | Defense evasion | Covered | `26_security_tool_or_logging_tampering_commandline`, `26_security_or_logging_registry_tampering` | Also watches attempts to stop or delete the Fibratus service itself. Stock rule covers log clearing at the file level. |
| 27 | Web server compromise | Covered | `27_web_server_spawned_shell_or_recon`, `27_web_server_wrote_executable_content`, `27_script_file_written_to_web_root` | Includes SQL Server (`xp_cmdshell`). Add non-default web roots. |
| 28 | Data theft | Partial | `28_exfiltration_tool_commandline`, `28_archive_then_outbound_connection`, `24_archive_created_in_staging_location` + filament `exfil` | Byte volume is filament-only. Exfil over an existing C2 channel has no command line. |

All rule files are prefixed `ccdc_`. Every rule carries `tags` and a `notes:` field with its specific caveats and tuning hints.

### Skipped or partial because of missing telemetry

Fibratus sees kernel ETW (process, thread, image, file, registry, network, DNS client, memory). It does **not** see Windows Security log, Directory Service, CA or WMI-Activity events. For behaviors 1–4, 13 and 16, forward these from the DCs to whatever SIEM/log box you have: **4624, 4625, 4648, 4662, 4768, 4769, 4771, 4776, 4886, 4887**.

## Turning on automatic response

No rule ships with an `action`, so nothing gets killed until you decide. These are the lowest-noise candidates for `kill`:

```yaml
action:
  - name: kill
```

* `ccdc_21_renamed_windows_utility`
* `ccdc_22_lsass_access_by_untrusted_or_script_process`
* `ccdc_23_system_process_spawned_by_service_account`
* `ccdc_25_recovery_inhibition_commandline`
* `ccdc_18_service_control_manager_spawned_suspicious_process`
* `ccdc_09_remote_thread_created_by_suspicious_process`
* `ccdc_27_web_server_spawned_shell_or_recon` (test first so you don't kill a scored service)

Don't use the `isolate` action: it cuts the host off the network, which counts as blocking and takes scored services down.

## Filament response

Every filament alert gets an evidence folder, `C:\ccdc\ccdc_hunt\cases\<time>_<detector>_<pid>\`. Start with `summary.txt`. The folder also holds:

* `process.json`: the process, its parent chain, its children and other processes of the same user
* `network.txt`, `modules.txt`
* `binary.txt` (SHA256, signature) and `binary.zip`
* `persistence.txt`: services, scheduled tasks, Run keys and WMI consumers that start the binary
* for auth bursts, `logons.txt`: successful and failed logons from the attacking IP, with the accounts that got in flagged
* `undo.ps1`: reverses every change made for that case

Every action is also appended to `C:\ccdc\ccdc_hunt\actions.jsonl`.

Actions run only in **enforce** mode (`fibratus run -f "ccdc_hunt,enforce"`, or the installer's `-Run -Respond`). Otherwise the filament prints `dry-run: would ...`. Nothing ever blocks an IP.

| Detector | Enforce-mode default (`RESPONSES` in `ccdc_hunt.py`) |
|---|---|
| file_burst, exfil, beacon, dns_volume | **suspend** immediately, collect evidence, **kill** (exit code `0xCCDC`), **quarantine** |
| fanout, recon_burst, auth_burst | evidence only |

* **Suspend** freezes the process at once. It stays in memory while evidence is collected, and the kill follows within 20 seconds.
* **Quarantine** zips the program into `C:\ccdc\ccdc_hunt\quarantine\`, deletes the original, and disables any service, scheduled task or Run key that launches it. It is skipped for programs under Windows or Program Files, so `powershell.exe` is killed but never quarantined.
* **Disable account** disables the account the process ran as. It is off until you list detectors in `DISABLE_USER`. Fill in `PROTECTED_ACCOUNTS` with every team and scoring account first. SYSTEM, service accounts and the built-in RID-500 Administrator are always skipped.
* **Safety:** a process is only touched after its PID is re-checked to still be the same program. Anything in `PROTECTED_PROCESSES` is never touched, including system processes, Fibratus itself and scored services like `w3wp.exe`, `sqlservr.exe` and `dns.exe`.
* **Undo a suspend-only action:** `C:\ProgramData\ccdc-fibratus\ccdc_hunt_respond.ps1 -Resume -ProcessId <pid>`.

Run dry-run on a normal box first. Anything that would have been killed by mistake goes in the detector's ignore list or in `PROTECTED_PROCESSES`. To prove enforce mode works, run the installer with `-Test -Respond`. It starts a throwaway PowerShell that mass-renames files, and passes if the filament kills it with exit code `0xCCDC`.

## Lab checks before game day

These assumptions could not be tested without a live sensor:

1. **Named pipes**: confirm a pipe connect shows up as `CreateFile` with `file.type = 'Pipe'` and a `\Device\NamedPipe\…` path (`ccdc_11_*`).
2. **SMB server events**: confirm files and pipes opened by a remote SMB client appear with `evt.pid = 4` (`ccdc_17_executable_or_script_dropped_over_smb`, `ccdc_11_remote_smb_*`).
3. **Registry paths**: rules use `*ControlSet*` so both `CurrentControlSet` and `ControlSet001` match. Spot-check one service change.
4. **Filament `Accept` direction**: the `auth_burst` detector handles either local/remote orientation of `sip`/`dip`. Run an RDP brute force in the lab and confirm one alert per source.
5. Run Atomic Red Team or the red-team tools named in each rule's description against a test VM. Confirm each rule fires and note anything noisy.

## Tuning the filament

Thresholds are constants at the top of `ccdc_hunt.py` (`BEACON_*`, `DNS_*`, `AUTH_*`, `FANOUT_*`, `RECON_*`, `FILE_*`, `EXFIL_*`, plus per-detector ignore lists). Each detector/key pair alerts at most once per `ALERT_COOLDOWN` (15 min).
