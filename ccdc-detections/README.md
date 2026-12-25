# BYU CCDC – Fibratus detections

Fibratus detections for the 28 attacker behaviors in [rules.md](rules.md): 59 rules for the Fibratus service, and the `ccdc_hunt` filament for what rules can't count (beaconing, bursts, volumes). The filament and three cmdlets are in a pull request to BYU-CCDC's `WindowsHardening` module ([#130](https://github.com/BYU-CCDC/public-ccdc-resources/pull/130)). The module does not install the rules in `rules/`; the team's module rules are the YARA and behavior rules in BYU-CCDC's `Data/Fibratus`. To try these by hand, copy `rules/*.yml` to `C:\Program Files\Fibratus\Rules\` and `rules/macros/*.yml` to `Rules\Macros\`, run `fibratus rules validate`, then `Restart-Service fibratus`.

```
rules/                      59 rules (ccdc_*.yml) and rules/macros/ccdc_macros.yml
filaments/ccdc_hunt.py      the filament: rate, volume and periodicity detectors + response
filaments/ccdc_hunt_respond.ps1   evidence/response helper the filament runs for each alert
filaments/test_ccdc_hunt.ps1      harmless activity that trips every detector (Start-FibratusHunt -SelfTest)
module/Public/TH-IR/        Install-Fibratus, Start-FibratusHunt, Get-FibratusCase
../load-test-module.ps1     loads WindowsHardening with these cmdlets, for testing before the PR
```

## Use

| Cmdlet | What it does |
|---|---|
| `Install-Fibratus` | Installs or upgrades to the latest Fibratus (download checked against its SHA256 and signature), installs the filament and its helper, and leaves the service running with Fibratus's built-in rules. |
| `Start-FibratusHunt` | Pauses the service, runs the filament in this window until you press **Q**, then turns the service back on. Dry-run (report only) unless you add `-Respond` (experimental). `-SelfTest` also opens a window of harmless test activity; it never runs otherwise. |
| `Get-FibratusCase` | Lists the filament's evidence folders, newest first. `-Latest` or `-Name <text>` prints one case. |

**Alerts** from the rules and from hunts go to the Application event log (source `Fibratus`). The team's Splunk UF (`Install-Splunk`) and NXLog (`Install-NXLog`) already forward that log, so the alerts reach Splunk (`index=windows SourceName=Fibratus`) or Graylog (`SourceName:Fibratus`); `Install-Fibratus` reports which, and warns if the forwarder doesn't collect that log.

**Test on a VM** (Administrator PowerShell):

```powershell
irm https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows/loader.ps1 | iex
Install-Fibratus
Start-FibratusHunt -Respond -SelfTest    # PASS = the test process was killed; press Q when done
Get-FibratusCase -Latest
```

Until the PR is merged, replace the first line with `irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/load-test-module.ps1 | iex`, which loads the module with these cmdlets added.

**In competition:** once a box is hardened and stable, run `Install-Fibratus` (it isn't part of `Invoke-WindowsHardening`), then `Start-FibratusHunt` for a hunting window. Add `-Respond` (experimental) only after a dry-run hunt on that box looks clean.

## Before the competition

1. **Set your subnets** in `TEAM_SUBNETS` in `filaments/ccdc_hunt.py`, including the Splunk/log server, and in `rules/macros/ccdc_macros.yml` (`ccdc_remote_dip`) if you use these rules. Addresses in `TEAM_SUBNETS` count as your own: `beacon` and `exfil` ignore traffic to them and `auth_burst` ignores connections from them. Until then, traffic between your own boxes counts as remote and the network detections get noisy.
2. **Hunt in dry-run on a normal box.** Anything it says it *would* kill that is legitimate goes in that detector's ignore list or in `PROTECTED_PROCESSES` in `ccdc_hunt.py`.
3. **If you edit a rule,** run `fibratus rules validate`: one rule that fails to compile stops the whole engine.
4. Work through the [lab checks](#lab-checks-before-game-day).

## How it fits together

* **Rules** run continuously in the Fibratus service. Almost all coverage is here. Fibratus loads `<Fibratus>\Rules\*` and `Rules\Macros\*` (not subfolders) and the CCDC rules depend on the stock macros, so keep the stock files in place. Leave call-stack enrichment on (the default); `ccdc_07_registry_hive_saved_to_disk` needs it.
* **The filament** covers anything shaped like "N events in X seconds" or "a regular interval", which the rule language can't express.
* **Only one can run at a time:** the filament uses the same kernel trace sessions as the service. `Start-FibratusHunt` stops the service while it hunts and starts it again when you press Q.

## Filament response

Every filament alert gets an evidence folder, `C:\ccdc\ccdc_hunt\cases\<time>_<detector>_<pid or IP>\`, and every action is logged to `C:\ccdc\ccdc_hunt\actions.jsonl`. Read a case with `Get-FibratusCase`. The folder holds `summary.txt` (read first), `process.json`, `network.txt`, `modules.txt`, `binary.txt` + `binary.zip`, `persistence.txt` (services, tasks, Run keys, WMI consumers that start the program), `logons.txt` for auth bursts, and `undo.ps1`, which reverses every change made for that case.

Actions happen only with `-Respond`, which is experimental; otherwise each case notes what *would* have been done. Nothing ever blocks an IP.

| Detector | With `-Respond` (`RESPONSES` in `ccdc_hunt.py`) |
|---|---|
| file_burst, exfil, beacon, dns_volume | suspend at once, collect evidence, kill (exit code `0xCCDC`), quarantine |
| fanout, recon_burst, auth_burst | evidence only |

* **Quarantine** zips the program into `C:\ccdc\ccdc_hunt\quarantine\`, deletes it, and disables any service, scheduled task or Run key that starts it. Programs under Windows or Program Files are killed but never quarantined.
* **Disable account** is off until you list detectors in `DISABLE_USER`. Fill in `PROTECTED_ACCOUNTS` with every team and scoring account first. SYSTEM, service accounts and the built-in Administrator are always skipped.
* **Safety:** the PID is re-checked to still be the same program before anything is done to it, and nothing in `PROTECTED_PROCESSES` is touched. That covers system processes, scored services such as `w3wp.exe`, `sqlservr.exe` and `dns.exe`, and the monitoring agents in `MONITORING_AGENTS` (Splunk UF, Wazuh, NXLog, ClamAV, Sysmon, Fibratus), which `beacon` and `exfil` also ignore. Add any other agent you deploy there.
* **Resume a suspended process:** `C:\ProgramData\ccdc-fibratus\ccdc_hunt_respond.ps1 -Resume -ProcessId <pid>`.

**Tuning:** thresholds are constants at the top of `ccdc_hunt.py` (`BEACON_*`, `DNS_*`, `AUTH_*`, `FANOUT_*`, `RECON_*`, `FILE_*`, `EXFIL_*`) next to each detector's ignore list. Each detector alerts at most once per `ALERT_COOLDOWN` (15 min) for the same process or source.

## Rule actions

No rule ships with an `action`, so rules only alert. The lowest-noise candidates to add `action: [{name: kill}]` to are `ccdc_21_renamed_windows_utility`, `ccdc_22_lsass_access_by_untrusted_or_script_process`, `ccdc_23_system_process_spawned_by_service_account`, `ccdc_25_recovery_inhibition_commandline`, `ccdc_18_service_control_manager_spawned_suspicious_process`, `ccdc_09_remote_thread_created_by_suspicious_process` and `ccdc_27_web_server_spawned_shell_or_recon` (test that one first so it can't kill a scored service). Don't use `isolate`: it cuts the host off the network, which counts as blocking and takes scored services down.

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

## Lab checks before game day

These assumptions could not be tested without a live sensor:

1. **Named pipes**: confirm a pipe connect shows up as `CreateFile` with `file.type = 'Pipe'` and a `\Device\NamedPipe\…` path (`ccdc_11_*`).
2. **SMB server events**: confirm files and pipes opened by a remote SMB client appear with `evt.pid = 4` (`ccdc_17_executable_or_script_dropped_over_smb`, `ccdc_11_remote_smb_*`).
3. **Registry paths**: rules use `*ControlSet*` so both `CurrentControlSet` and `ControlSet001` match. Spot-check one service change.
4. **Filament `Accept` direction**: the `auth_burst` detector handles either local/remote orientation of `sip`/`dip`. Run an RDP brute force in the lab and confirm one alert per source.
5. Run Atomic Red Team or the red-team tools named in each rule's description against a test VM. Confirm each rule fires and note anything noisy.
