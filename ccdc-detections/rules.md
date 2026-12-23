	
Kerberoasting	Unusual Kerberos service-ticket requests; strongest detection usually needs domain controller or Windows Security event data
Golden ticket or silver ticket use	Kerberos authentication patterns that don’t fit the account, host, or ticket context; requires domain authentication telemetry
AS-REP roasting	Unusual Kerberos requests for accounts that do not require pre-authentication
DCSync-style credential replication	Replication activity by an account or host that should not perform it
AD CS abuse	Unexpected certificate enrollment or use tied to account or privilege changes
GPO abuse	Changes to Group Policy that introduce startup, logon, or other execution behavior
NTDS or registry-hive theft	Unexpected access to directory database files or sensitive registry hives
DLL side-loading or hijacking	A trusted program loading an unexpected library from a writable location
Process injection or hollowing	A process exhibiting suspicious memory, thread, or module behavior
WMI-based persistence or execution	Unexpected WMI activity associated with process creation or persistence
Unusual named-pipe activity	A process creating or using pipes in suspicious cross-process or remote activity
Driver loading abuse	An unexpected driver file or driver load, particularly on a server that has no reason to install one
Rare logon or delegation abuse	Authentication from unexpected systems or use of delegated credentials outside normal patterns
DNS tunneling or covert channels	A process generating unusual DNS volume, query patterns, or destinations
C2 beaconing	A process making repeated, regular connections to an unusual host
Password guessing or spraying	Repeated failed logons, especially across accounts or from one source
RDP or SMB lateral movement	Remote logons followed by unusual process, file, or service activity
Service-based execution or persistence	A new or modified service, especially followed by an unexpected process
Scheduled task persistence	A task created or changed, then used to launch an unusual program
PowerShell or script host abuse	Script interpreters launched from unexpected parents or with unusual follow-on activity
Living-off-the-land execution	Built-in utilities used in unusual process chains or to access sensitive files
Credential access	Unusual access to LSASS or reads of credential-related files and registry areas
Privilege escalation	Unexpected changes in privileges, security settings, or privileged process activity
Discovery and staging	Bursts of host, account, share, or file discovery followed by collection or transfer
Ransomware-like file activity	Rapid changes, renames, or writes across many files, especially on shared data
Defense evasion	Attempts to stop security tools, change firewall settings, or clear logs
Web server compromise	A web service spawning command interpreters or writing executable content
Data theft	Large or unusual outbound transfers, particularly after file collection

