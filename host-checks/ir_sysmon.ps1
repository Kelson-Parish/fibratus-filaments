#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Drafts an incident report from Sysmon and the Windows event logs.

.DESCRIPTION
Read-only: it never changes the host, except for saving files under C:\ccdc\cases.
Findings are leads to check, not proof. Normal administration can match them too.

.EXAMPLE
.\ir_sysmon.ps1 web1
Reports on this host for the last 24 hours.

.EXAMPLE
.\ir_sysmon.ps1 web1-shell -From '14:05' -To '14:30' -ProcessId 4120
Reports only on process 4120 and everything it started, in that time.

.EXAMPLE
.\ir_sysmon.ps1 web1 -Export
Only saves copies of the logs, as evidence or to analyse on another computer.

.EXAMPLE
.\ir_sysmon.ps1 web1 -LogFolder D:\evidence\web1 -From '2027-01-10 09:00'
Reports on logs that were saved with -Export.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidatePattern('^[\w-]+$')][string]$Case,
    [datetime]$From = (Get-Date).AddHours(-24),
    [datetime]$To = (Get-Date),
    [int]$ProcessId = 0,
    [string]$LogFolder,
    [switch]$Export
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$MaxRows = 40    # per table in the report, the csv files always hold everything
$Folder = "C:\ccdc\cases\$Case"
$Logs = [ordered]@{
    Sysmon = 'Microsoft-Windows-Sysmon/Operational'
    Security = 'Security'
    System = 'System'
    PowerShell = 'Microsoft-Windows-PowerShell/Operational'
}
if ($From -ge $To) { throw 'From must be earlier than To.' }
[void](New-Item -ItemType Directory -Path $Folder -Force)

if ($Export) {
    foreach ($label in $Logs.Keys) {
        $file = "$Folder\$label.evtx"
        if ([IO.File]::Exists($file)) { Write-Warning "$file already exists, not overwritten"; continue }
        & "$env:SystemRoot\System32\wevtutil.exe" epl $Logs[$label] $file
        if ($LASTEXITCODE -eq 0) { Write-Host "saved $file  SHA256 $((Get-FileHash -LiteralPath $file).Hash)" }
        else { Write-Warning "could not save the $label log" }
    }
    return
}

# ------------------------------------------------------------ reading logs
$Coverage = New-Object 'System.Collections.Generic.List[object]'

function Test-NoEvents($ErrorRecord) { return $ErrorRecord.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' }

# Events as objects with their named fields in .D. Problems go into $Coverage, so the report shows them.
function Read-Log($Label, $Ids, $Level) {
    Write-Host "reading $Label..."
    $source = @{ LogName = $Logs[$Label] }
    if ($LogFolder) { $source = @{ Path = (Join-Path $LogFolder "$Label.evtx") } }
    $note = ''
    $unreadable = 0
    $found = @()
    try {
        try {
            $oldest = (Get-WinEvent -FilterHashtable $source -Oldest -MaxEvents 1).TimeCreated
            if ($oldest -gt $From) { $note = "GAP: the log only goes back to $($oldest.ToString('yyyy-MM-dd HH:mm:ss'))" }
        }
        catch { if (Test-NoEvents $_) { $note = 'GAP: the log is empty' } else { throw } }

        $filter = $source.Clone()
        $filter['Id'] = $Ids
        $filter['StartTime'] = $From
        $filter['EndTime'] = $To
        if ($Level) { $filter['Level'] = $Level }
        try { $found = @(Get-WinEvent -FilterHashtable $filter) }
        catch { if (-not (Test-NoEvents $_)) { throw } }
    }
    catch { $note = "NOT READ: $($_.Exception.Message)" }

    foreach ($e in $found) {
        try {
            $fields = @{}
            foreach ($node in ([xml]$e.ToXml()).GetElementsByTagName('Data')) {
                $fields[$node.GetAttribute('Name')] = $node.InnerText
            }
            [pscustomobject]@{ Time = $e.TimeCreated; Record = $e.RecordId; Id = $e.Id; Computer = $e.MachineName; D = $fields }
        }
        catch { $unreadable++ }
    }
    if ($unreadable) { $note = "$note $unreadable events could not be decoded".Trim() }
    $counts = ($found | Group-Object Id | Sort-Object { [int]$_.Name } | ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', '
    $Coverage.Add(@($Label, $found.Count, $counts, $note))
}

# ------------------------------------------------------------ judging what is suspicious
$CommandReasons = [ordered]@{
    '\s[-/]e(nc?|c|ncodedcommand)?\s+[a-z0-9+/=]{16,}|frombase64string' = 'encoded PowerShell'
    'downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|urlcache|bitsadmin.*(transfer|addfile)|(curl|wget|mshta|certutil|msiexec|regsvr32).*https?://' = 'downloads from the network'
    '\bnet1?(\.exe)?"?\s+(user|localgroup|group)\b.*/add' = 'adds an account or group member'
    'schtasks.*[/-](create|change)' = 'creates or changes a scheduled task'
    '\bsc(\.exe)?"?\s+(\\\\\S+\s+)?(create|config)\b|new-service' = 'creates or changes a service'
    'sekurlsa|comsvcs.*minidump|ntdsutil|ntds\.dit|lsass|reg(\.exe)?"?\s+save\s+hk(lm|ey_local_machine)\\(sam|system|security)' = 'targets stored credentials'
    'wevtutil.*\b(cl|clear-log)\b|clear-eventlog|auditpol.*(/clear|/remove|disable)' = 'clears or disables logging'
    'vssadmin.*delete|shadowcopy.*delete|recoveryenabled.*no' = 'removes recovery options'
    'set-mppreference|advfirewall.*state\s+off|enablefirewall.*false|set-netfirewallprofile.*false' = 'weakens defenses'
}
$TargetReasons = [ordered]@{
    '\\system32\\tasks\\(?!microsoft\\)' = 'scheduled task'
    '\\start menu\\programs\\startup\\' = 'runs at logon'
    '\\currentversion\\(run|runonce)\\|\\policies\\explorer\\run\\' = 'runs at logon'
    '\\services\\[^\\]+\\(imagepath|parameters\\servicedll)$' = 'service program set'
    '\\winlogon\\(shell|userinit)$|\\userinitmprlogonscript$' = 'logon program set'
    '\\image file execution options\\.*\\debugger$|\\silentprocessexit\\.*\\monitorprocess$' = 'program hijack'
    '\\control\\lsa\\(security|authentication|notification) packages$' = 'DLL loaded by LSASS'
    '\\windows defender\\.*(exclusions|disable)' = 'Defender weakened'
    '\\(inetpub|htdocs|www|httpproxy)\\.*\.(aspx?|ashx|asmx|php|jsp)$' = 'web script written'
    '\.dmp$' = 'memory dump, may contain passwords'
}
$UnusualPath = '\\users\\public\\|\\appdata\\|\\temp\\|\\perflogs\\|\\\$recycle\.bin\\|\\programdata\\(?!microsoft\\windows defender\\)'
$Shells = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'cscript.exe', 'wscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe'
$WebServers = 'w3wp.exe', 'httpd.exe', 'nginx.exe', 'php-cgi.exe', 'php.exe', 'tomcat8.exe', 'tomcat9.exe', 'tomcat10.exe'
$RemoteHosts = 'wsmprovhost.exe', 'winrshost.exe', 'wmiprvse.exe', 'psexesvc.exe', 'paexec.exe'
$ReconTools = 'whoami.exe', 'net.exe', 'nltest.exe', 'ipconfig.exe', 'systeminfo.exe', 'quser.exe', 'query.exe', 'tasklist.exe',
    'netstat.exe', 'arp.exe', 'route.exe', 'nslookup.exe', 'hostname.exe', 'dsquery.exe', 'setspn.exe', 'klist.exe', 'cmdkey.exe', 'wmic.exe'

function Get-Reasons($Text, $Patterns) {
    foreach ($p in $Patterns.Keys) { if ($Text -match $p) { $Patterns[$p] } }
}

function Get-Leaf($Path) { return ([string]$Path -split '\\')[-1] }

function Get-Stamp($Time) { return $Time.ToString('yyyy-MM-dd HH:mm:ss') }

# ------------------------------------------------------------ collecting results
$Timeline = New-Object 'System.Collections.Generic.List[object]'
$Processes = New-Object 'System.Collections.Generic.List[object]'
$Changes = New-Object 'System.Collections.Generic.List[object]'
$Hunts = New-Object 'System.Collections.Generic.List[object]'
$ByGuid = @{}
$Connections = [ordered]@{}
$Lookups = [ordered]@{}
$Logons = [ordered]@{}

function Add-Timeline($Time, $What, $Process, $Id, $Detail, $Why) {
    $Timeline.Add([pscustomobject]@{ time = $Time; what = $What; process = $Process; pid = $Id; detail = $Detail; why = (@($Why) -join '; ') })
}

# Counts repeats of the same thing, keeping when it was first and last seen.
function Add-Repeat($Table, $Key, $Time, $Values) {
    if (-not $Table.Contains($Key)) {
        $Values['times'] = New-Object 'System.Collections.Generic.List[datetime]'
        $Table[$Key] = [pscustomobject]$Values
    }
    $Table[$Key].times.Add($Time)
}

function Add-Change($Entry, $Action, $Target, $Data) {
    $d = $Entry.D
    $why = @(Get-Reasons $Target $TargetReasons)
    if ($Target -match '\\firewallpolicy\\.*\\enablefirewall$' -and $Data -match '0x0+\b') { $why += 'firewall turned off' }
    if ($Target -match '\\services\\[^\\]+\\start$' -and $Data -match '0x0*4\b') { $why += 'service disabled' }
    if ($why.Count -eq 0 -and $Action -like '*file*' -and $Target -match $UnusualPath -and $Target -match '\.(exe|dll|ps1|bat|vbs|hta)$') {
        $why += 'program or script in an unusual folder'
    }
    $name = Get-Leaf $d['Image']
    $Changes.Add([pscustomobject]@{
        time = Get-Stamp $Entry.Time; action = $Action; process = $name; pid = $d['ProcessId']; user = $d['User']
        target = $Target; data = $Data; why = ($why -join '; ') })
    $detail = $Target
    if ($Data) { $detail = "$Target = $Data" }
    Add-Timeline $Entry.Time $Action $name $d['ProcessId'] $detail $why
}

# ------------------------------------------------------------ Sysmon
$sysmon = @(Read-Log 'Sysmon' @(1, 3, 4, 5, 6, 8, 10, 11, 12, 13, 14, 16, 19, 20, 21, 22, 23, 26) | Sort-Object Time, Record)

foreach ($e in $sysmon) {
    if ($e.Id -ne 1) { continue }
    $d = $e.D
    $name = Get-Leaf $d['Image']
    $parentName = Get-Leaf $d['ParentImage']
    $why = @(Get-Reasons $d['CommandLine'] $CommandReasons)
    if ($d['Image'] -match $UnusualPath) { $why += 'runs from an unusual folder' }
    if ($Shells -contains $name) {
        if ($WebServers -contains $parentName) { $why += 'started by a web server' }
        if ($RemoteHosts -contains $parentName) { $why += 'started through remote management' }
        if ('winlogon.exe', 'utilman.exe', 'sethc.exe' -contains $parentName) { $why += 'started from the logon screen' }
    }
    $p = [pscustomobject]@{
        time = $e.Time; ended = ''; pid = $d['ProcessId']; ppid = $d['ParentProcessId']; parent = $parentName; name = $name
        user = $d['User']; command = $d['CommandLine']; hashes = $d['Hashes']; why = $why
        guid = $d['ProcessGuid']; parentGuid = $d['ParentProcessGuid']
        children = (New-Object 'System.Collections.Generic.List[object]')
    }
    $Processes.Add($p)
    $ByGuid[$p.guid] = $p
}

# -ProcessId keeps one process and everything it started. Sysmon's GUIDs are unique, unlike process ids.
if ($ProcessId) {
    $family = @{}
    foreach ($p in $Processes) {
        if ($p.pid -eq $ProcessId -or $family.ContainsKey($p.parentGuid)) { $family[$p.guid] = $true }
    }
    foreach ($e in $sysmon) {
        if ([string]$e.D['ProcessId'] -eq "$ProcessId" -and $e.D['ProcessGuid']) { $family[$e.D['ProcessGuid']] = $true }
    }
    if ($family.Count -eq 0) { throw "Sysmon has no events for process $ProcessId between $From and $To." }
    $sysmon = @($sysmon | Where-Object { $family.ContainsKey([string]$_.D['ProcessGuid']) -or $family.ContainsKey([string]$_.D['SourceProcessGUID']) })
    $kept = @($Processes | Where-Object { $family.ContainsKey($_.guid) })
    $Processes.Clear()
    $ByGuid.Clear()
    foreach ($p in $kept) { $Processes.Add($p); $ByGuid[$p.guid] = $p }
}

foreach ($p in $Processes) {
    if ($ByGuid.ContainsKey([string]$p.parentGuid)) { $ByGuid[$p.parentGuid].children.Add($p) }
    Add-Timeline $p.time 'process started' $p.name $p.pid $p.command $p.why
}

foreach ($e in $sysmon) {
    $d = $e.D
    $name = Get-Leaf $d['Image']
    switch ($e.Id) {
        3 {
            $inbound = $d['Initiated'] -eq 'false'
            $remote = if ($inbound) { $d['SourceIp'] } else { $d['DestinationIp'] }
            $direction = if ($inbound) { 'inbound' } else { 'outbound' }
            $ip = $null
            if (-not [Net.IPAddress]::TryParse($remote, [ref]$ip) -or [Net.IPAddress]::IsLoopback($ip)) { break }
            $private = $remote -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe80:)'
            $key = $direction, $name, $d['ProcessId'], $remote, $d['DestinationPort'] -join '|'
            Add-Repeat $Connections $key $e.Time ([ordered]@{
                direction = $direction; process = $name; pid = $d['ProcessId']; remote = $remote; port = $d['DestinationPort']
                scope = $(if ($private) { 'internal' } else { 'internet' }) })
        }
        4 { if ($d['State'] -eq 'Stopped') { Add-Timeline $e.Time 'Sysmon stopped' 'Sysmon' '' 'no Sysmon events were recorded until it started again' 'logging stopped' } }
        5 { if ($ByGuid.ContainsKey([string]$d['ProcessGuid'])) { $ByGuid[$d['ProcessGuid']].ended = Get-Stamp $e.Time } }
        6 { if ($d['Signed'] -ne 'true' -or $d['SignatureStatus'] -ne 'Valid') { Add-Timeline $e.Time 'driver loaded' 'System' '' $d['ImageLoaded'] 'not validly signed' } }
        8 { Add-Timeline $e.Time 'thread created in another process' (Get-Leaf $d['SourceImage']) $d['SourceProcessId'] "into $($d['TargetImage'])" 'possible code injection' }
        10 {
            # 0x10 is the right to read memory
            if ((Get-Leaf $d['TargetImage']) -eq 'lsass.exe' -and $d['GrantedAccess'] -match '^0x[0-9a-f]+$' -and
                ([Convert]::ToInt64($d['GrantedAccess'], 16) -band 0x10) -and $d['SourceImage'] -notmatch '\\windows defender\\') {
                Add-Timeline $e.Time 'LSASS memory opened' (Get-Leaf $d['SourceImage']) $d['SourceProcessId'] "$($d['SourceImage']), access $($d['GrantedAccess'])" 'may be stealing passwords'
            }
        }
        11 { Add-Change $e 'created file' $d['TargetFilename'] '' }
        12 { Add-Change $e "registry $($d['EventType'])" $d['TargetObject'] '' }
        13 { Add-Change $e 'set registry value' $d['TargetObject'] $d['Details'] }
        14 { Add-Change $e 'renamed registry key' $d['TargetObject'] $d['NewName'] }
        16 { Add-Timeline $e.Time 'Sysmon configuration changed' 'Sysmon' '' $d['Configuration'] 'logging changed' }
        { $_ -in 19, 20, 21 } {
            $detail = "$($d['Operation']) $($d['Name']) $($d['Query'])$($d['Type']) $($d['Destination'])$($d['Consumer'])"
            Add-Timeline $e.Time 'WMI subscription' 'WMI' '' "$detail, by $($d['User'])" 'WMI persistence'
        }
        22 {
            $key = $name, $d['ProcessId'], $d['QueryName'] -join '|'
            Add-Repeat $Lookups $key $e.Time ([ordered]@{ process = $name; pid = $d['ProcessId']; name = $d['QueryName'] })
        }
        { $_ -in 23, 26 } { Add-Change $e 'deleted file' $d['TargetFilename'] '' }
    }
}

# ------------------------------------------------------------ Windows logs, which have no Sysmon process to match
if ($ProcessId) { $Coverage.Add(@('Security, System, PowerShell', 0, '', 'NOT READ: skipped because -ProcessId was used')) }
else {
    foreach ($e in @(Read-Log 'Security' @(1102, 4624, 4625, 4697, 4698, 4702, 4719, 4720, 4722, 4724, 4728, 4732, 4740, 4756))) {
        $d = $e.D
        $by = "by $($d['SubjectDomainName'])\$($d['SubjectUserName'])"
        $member = "$($d['MemberName']) $($d['MemberSid'])".Trim()
        switch ($e.Id) {
            { $_ -in 4624, 4625 } {
                $address = [string]$d['IpAddress']
                if ($address -in '', '-', '::1', '127.0.0.1' -or $d['TargetUserName'] -like '*$' -or $d['LogonType'] -notin '3', '8', '10') { break }
                $result = if ($e.Id -eq 4624) { 'success' } else { 'FAILED' }
                $type = @{ '3' = 'network'; '8' = 'network, plain text password'; '10' = 'remote desktop' }[$d['LogonType']]
                $user = "$($d['TargetDomainName'])\$($d['TargetUserName'])"
                Add-Repeat $Logons ($result, $type, $user, $address -join '|') $e.Time ([ordered]@{ result = $result; type = $type; user = $user; address = $address })
            }
            1102 { Add-Timeline $e.Time 'Security log cleared' '' '' 'earlier Security events are gone' 'evidence removed' }
            4697 { Add-Timeline $e.Time 'service installed' '' '' "$($d['ServiceName']): $($d['ServiceFileName']), $by" 'new service' }
            4698 { Add-Timeline $e.Time 'scheduled task created' '' '' "$($d['TaskName']), $by" 'new scheduled task' }
            4702 { Add-Timeline $e.Time 'scheduled task changed' '' '' "$($d['TaskName']), $by" '' }
            4719 { Add-Timeline $e.Time 'audit policy changed' '' '' $by 'logging changed' }
            4720 { Add-Timeline $e.Time 'account created' '' '' "$($d['TargetUserName']), $by" 'new account' }
            4722 { Add-Timeline $e.Time 'account enabled' '' '' "$($d['TargetUserName']), $by" 'account enabled' }
            4724 { Add-Timeline $e.Time 'password reset' '' '' "$($d['TargetUserName']), $by" 'password reset by someone else' }
            4740 { Add-Timeline $e.Time 'account locked out' '' '' "$($d['TargetUserName']), from $($d['TargetDomainName'])" 'possible password guessing' }
            { $_ -in 4728, 4732, 4756 } { Add-Timeline $e.Time 'added to group' '' '' "$member added to $($d['TargetUserName']), $by" 'group membership changed' }
        }
    }
    foreach ($e in @(Read-Log 'System' @(104, 7045))) {
        $d = $e.D
        if ($e.Id -eq 7045) { Add-Timeline $e.Time 'service installed' '' '' "$($d['ServiceName']): $($d['ImagePath']), runs as $($d['AccountName'])" 'new service' }
        else { Add-Timeline $e.Time 'event log cleared' '' '' 'a Windows log was cleared, see System event 104' 'evidence removed' }
    }
    # Windows itself marks script blocks that look suspicious with level 3
    foreach ($e in @(Read-Log 'PowerShell' @(4104) 3)) {
        Add-Timeline $e.Time 'PowerShell script' 'powershell' '' $e.D['ScriptBlockText'] 'marked suspicious by Windows'
    }
}

# ------------------------------------------------------------ patterns over time
function Add-Hunt($Time, $Check, $Finding) { $Hunts.Add([pscustomobject]@{ time = Get-Stamp $Time; check = $Check; finding = $Finding }) }

foreach ($group in ($Processes | Where-Object { $ReconTools -contains $_.name } | Group-Object parentGuid)) {
    $runs = @($group.Group | Sort-Object time)
    foreach ($last in $runs) {
        $tools = @($runs | Where-Object { $_.time -le $last.time -and ($last.time - $_.time).TotalSeconds -le 60 } | ForEach-Object { $_.name } | Sort-Object -Unique)
        if ($tools.Count -ge 4) {
            Add-Hunt $last.time 'recon burst' "$($last.parent) ($($last.ppid)) ran $($tools -join ', ') within a minute"
            break
        }
    }
}
foreach ($c in $Connections.Values) {
    if ($c.direction -ne 'outbound') { continue }
    $times = @()    # connections within two seconds count as one check-in
    foreach ($t in ($c.times | Sort-Object)) {
        if ($times.Count -eq 0 -or ($t - $times[-1]).TotalSeconds -ge 2) { $times += $t }
    }
    if ($times.Count -lt 6) { continue }
    $gaps = @(for ($i = 1; $i -lt $times.Count; $i++) { ($times[$i] - $times[$i - 1]).TotalSeconds })
    $mean = ($gaps | Measure-Object -Average).Average
    $variance = ($gaps | ForEach-Object { ($_ - $mean) * ($_ - $mean) } | Measure-Object -Average).Average
    $jitter = [Math]::Sqrt($variance) / $mean
    if ($mean -ge 5 -and $jitter -le 0.35) {
        Add-Hunt $times[-1] 'beacon' ('{0} ({1}) connects to {2} port {3} every {4:N0}s, jitter {5:P0}' -f $c.process, $c.pid, $c.remote, $c.port, $mean, $jitter)
    }
}
foreach ($group in ($Connections.Values | Where-Object { $_.direction -eq 'outbound' -and $_.scope -eq 'internal' } | Group-Object process, pid, port)) {
    if ($group.Count -ge 5) {
        $first = $group.Group[0]
        Add-Hunt $first.times[0] 'internal spread' "$($first.process) ($($first.pid)) reached $($group.Count) internal hosts on port $($first.port)"
    }
}
foreach ($group in ($Logons.Values | Where-Object { $_.result -eq 'FAILED' } | Group-Object address)) {
    $total = ($group.Group | ForEach-Object { $_.times.Count } | Measure-Object -Sum).Sum
    if ($total -lt 10) { continue }
    $entered = @($Logons.Values | Where-Object { $_.result -eq 'success' -and $_.address -eq $group.Name } | ForEach-Object { $_.user } | Sort-Object -Unique)
    $outcome = 'no successful logon from there in this period'
    if ($entered.Count) { $outcome = "that address also logged on successfully as $($entered -join ', ')" }
    Add-Hunt $group.Group[0].times[0] 'password guessing' "$($group.Name) failed $total logons on $($group.Count) account and logon type pairs, $outcome"
}

# ------------------------------------------------------------ saving
# Attackers choose names and commands, so stop Excel from running them as formulas.
function Save-Csv($Name, $Columns, $Rows) {
    $safe = foreach ($row in $Rows) {
        $out = [ordered]@{}
        foreach ($column in $Columns) {
            $value = [string]$row.$column
            if ($value -match '^[=+\-@\t\r]') { $value = "'" + $value }
            $out[$column] = $value
        }
        [pscustomobject]$out
    }
    $path = "$Folder\$Name"
    if ($safe) { $safe | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 }
    else { Set-Content -LiteralPath $path -Value ($Columns -join ',') -Encoding UTF8 }
    Write-Host "saved $path"
}

$Tick = [string][char]96

# One table cell. Attacker-chosen text must not be able to break the report layout.
function Get-Cell($Value) {
    $s = ([string]$Value -replace '\s+', ' ').Trim().Replace($Tick, "'").Replace('|', '\|')
    if ($s -eq '') { return '' }
    if ($s.Length -gt 300) { $s = $s.Substring(0, 300).TrimEnd('\') + '... (cut)' }
    return $Tick + $s + $Tick
}

function Get-Table($Columns, $Rows, $Source) {
    $all = @($Rows)
    if ($all.Count -eq 0) { return 'None found.', '' }
    "| $($Columns -join ' | ') |"
    '|' + ('---|' * @($Columns).Count)
    foreach ($row in ($all | Select-Object -First $MaxRows)) {
        '| ' + (@(foreach ($column in $Columns) { Get-Cell $row.$column }) -join ' | ') + ' |'
    }
    if ($all.Count -gt $MaxRows) {
        ''
        "**$($all.Count - $MaxRows) more rows are not shown here.** See $Source."
    }
    ''
}

function Get-Chain($Process) {
    $names = @()
    $p = $Process
    while ($p) {
        $names = @("$($p.name) ($($p.pid))") + $names
        if (-not $ByGuid.ContainsKey([string]$p.parentGuid)) { return (@("$($p.parent) ($($p.ppid))") + $names) -join ' > ' }
        $p = $ByGuid[$p.parentGuid]
    }
}

$repeats = { param($table) foreach ($r in $table.Values) {
    $times = @($r.times | Sort-Object)
    $r | Select-Object *, @{ n = 'first'; e = { Get-Stamp $times[0] } }, @{ n = 'last'; e = { Get-Stamp $times[-1] } }, @{ n = 'count'; e = { $times.Count } }
} }
$connectionRows = @(& $repeats $Connections | Sort-Object first)
$lookupRows = @(& $repeats $Lookups | Sort-Object first)
$logonRows = @(& $repeats $Logons | Sort-Object first)
$processRows = @(foreach ($p in $Processes) {
    [pscustomobject]@{ started = Get-Stamp $p.time; ended = $p.ended; pid = $p.pid; ppid = $p.ppid; parent = $p.parent; process = $p.name
        user = $p.user; command = $p.command; hashes = $p.hashes; chain = $(if ($p.why) { Get-Chain $p }); why = ($p.why -join '; ') }
})
foreach ($c in $connectionRows) { Add-Timeline ([datetime]$c.first) "$($c.direction) connection" $c.process $c.pid "$($c.remote) port $($c.port) ($($c.scope)), $($c.count) in total" '' }
foreach ($l in $lookupRows) { Add-Timeline ([datetime]$l.first) 'name lookup' $l.process $l.pid "$($l.name), $($l.count) in total" '' }
foreach ($l in $logonRows) { Add-Timeline ([datetime]$l.first) "logon $($l.result)" '' '' "$($l.user) from $($l.address), $($l.type), $($l.count) in total" '' }
$timelineRows = @($Timeline | Sort-Object time | ForEach-Object {
    [pscustomobject]@{ time = Get-Stamp $_.time; what = $_.what; process = $_.process; pid = $_.pid; detail = $_.detail; why = $_.why } })

$tree = New-Object 'System.Collections.Generic.List[string]'
$todo = New-Object System.Collections.Stack
$roots = @($Processes | Where-Object { -not $ByGuid.ContainsKey([string]$_.parentGuid) })
for ($i = $roots.Count - 1; $i -ge 0; $i--) { $todo.Push(@($roots[$i], 0)) }
while ($todo.Count -gt 0) {
    $p, $depth = $todo.Pop()
    $mark = if ($p.why) { "  <-- $($p.why -join '; ')" } else { '' }
    $tree.Add("$(Get-Stamp $p.time)  $('    ' * $depth)$($p.name) ($($p.pid))  $($p.user)  $($p.command)$mark")
    for ($i = $p.children.Count - 1; $i -ge 0; $i--) { $todo.Push(@($p.children[$i], ($depth + 1))) }
}
Set-Content -LiteralPath "$Folder\process-tree.txt" -Value $tree -Encoding UTF8
Write-Host "saved $Folder\process-tree.txt"

Save-Csv 'timeline.csv' @('time', 'what', 'process', 'pid', 'detail', 'why') $timelineRows
Save-Csv 'processes.csv' @('started', 'ended', 'pid', 'ppid', 'parent', 'process', 'user', 'command', 'hashes', 'why') $processRows
Save-Csv 'connections.csv' @('first', 'last', 'count', 'direction', 'process', 'pid', 'remote', 'port', 'scope') $connectionRows
Save-Csv 'dns-lookups.csv' @('first', 'last', 'count', 'process', 'pid', 'name') $lookupRows
Save-Csv 'changes.csv' @('time', 'action', 'process', 'pid', 'user', 'target', 'data', 'why') $Changes
Save-Csv 'logons.csv' @('first', 'last', 'count', 'result', 'type', 'user', 'address') $logonRows

$computers = @($sysmon | ForEach-Object { $_.Computer } | Sort-Object -Unique) -join ', '
$focus = 'everything'
if ($ProcessId) { $focus = "process $ProcessId and everything it started" }
$coverageRows = @(foreach ($c in $Coverage) { [pscustomobject]@{ log = $c[0]; events = $c[1]; 'events by id' = $c[2]; problem = $c[3] } })
$netColumns = 'first', 'last', 'count', 'direction', 'process', 'pid', 'remote', 'port'

$report = @(
    "# Incident report: $Case", ''
    '> **Draft.** The tables were generated from Sysmon and Windows event logs. Everything marked TODO needs a person.', ''
    '| | |', '|---|---|'
    "| Host | $(Get-Cell $computers) |"
    "| Period | $(Get-Stamp $From) to $(Get-Stamp $To), UTC offset $((Get-Date $From).ToString('zzz')) |"
    "| Selection | $focus |", ''
    '## Summary', 'TODO: what happened, how the attacker got in, what they did, and the effect on the business.', ''
    '## Suspicious activity', 'These are leads to check. Normal administration can match them too.', ''
    Get-Table @('time', 'what', 'process', 'pid', 'detail', 'why') @($timelineRows | Where-Object { $_.why }) 'timeline.csv'
    '### Patterns over time'
    Get-Table @('time', 'check', 'finding') @($Hunts | Sort-Object time) 'the csv files'
    '### How suspicious processes were started'
    Get-Table @('started', 'user', 'chain', 'why') @($processRows | Where-Object { $_.why }) 'process-tree.txt'
    '## Remote logons'
    Get-Table @('first', 'last', 'count', 'result', 'type', 'user', 'address') $logonRows 'logons.csv'
    '## Network activity', '### Internet addresses'
    Get-Table $netColumns @($connectionRows | Where-Object { $_.scope -eq 'internet' }) 'connections.csv'
    '### Internal addresses'
    Get-Table $netColumns @($connectionRows | Where-Object { $_.scope -eq 'internal' }) 'connections.csv'
    '### Names looked up'
    Get-Table @('first', 'count', 'process', 'pid', 'name') $lookupRows 'dns-lookups.csv'
    '## Indicators of compromise'
    'TODO: copy the confirmed malicious addresses, names, files, hashes and accounts from the tables and csv files.', ''
    '## Response', '- Containment: TODO', '- Removal: TODO', '- Recovery, and how it was verified: TODO', '- Passwords changed: TODO', ''
    '## Recommendations', 'TODO', ''
    '## Completeness of the evidence'
    Get-Table @('log', 'events', 'events by id', 'problem') $coverageRows 'the logs'
    'An event type that is missing above was not logged. That can mean it never happened, or that the Sysmon'
    'configuration or audit policy does not record it. An attacker with administrator rights can also remove logs.'
)
# named by time, so running this again never overwrites a report someone has edited
$path = "$Folder\report-$(Get-Date -Format 'yyyyMMdd-HHmmss').md"
Set-Content -LiteralPath $path -Value $report -Encoding UTF8
Write-Host "`nReport: $path" -ForegroundColor Green
foreach ($row in $coverageRows) {
    if ($row.problem) { Write-Warning "$($row.log): $($row.problem)" }
}
