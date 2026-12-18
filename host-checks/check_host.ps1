#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Checks a Windows host for persistence that an attacker may have left behind.

.DESCRIPTION
Read-only: it reports findings and never changes the host, except for saving a report.

ALERT  = strong sign of a backdoor
REVIEW = unusual, a person needs to decide

.EXAMPLE
.\check_host.ps1
Runs every check.

.EXAMPLE
.\check_host.ps1 services,tasks
Runs only some checks: accounts, services, tasks, autoruns, wmi, web, network, logon.

.EXAMPLE
.\check_host.ps1 -Compare C:\ccdc\check-WEB1-20270110-090000.json
Also shows what is new since an earlier report.
#>
param(
    [Parameter(Position = 0)][string[]]$Only,
    [string]$Compare
)

# ------------------------------------------------------------ edit for your environment
$ExpectedAdmins = 'Administrator', 'Domain Admins', 'Enterprise Admins'
$ExpectedPorts = 53, 80, 88, 135, 139, 389, 443, 445, 464, 593, 636, 3268, 3269, 3389, 5985, 9389, 47001
$WebRoots = 'C:\inetpub', 'C:\xampp\htdocs', 'C:\wamp64\www'    # IIS sites are added automatically
$RecentDays = 3
$ReportDir = 'C:\ccdc'
# --------------------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$System32 = Join-Path $env:SystemRoot 'System32'
$Findings = New-Object System.Collections.ArrayList
$Inventory = @{}        # check -> everything seen, used by -Compare
$FileDetails = @{}      # cache, because many services share svchost.exe

function Add-Seen($Check, $Item) {
    if (-not $Inventory.ContainsKey($Check)) { $Inventory[$Check] = @{} }
    $Inventory[$Check][[string]$Item] = $true
}

function Add-Finding($Level, $Check, $Item, $Reason) {
    [void]$Findings.Add([pscustomobject]@{ level = $Level; check = $Check; item = [string]$Item; reason = $Reason })
}

# ------------------------------------------------------------ registry
function Open-Key($Hive, $Path, $View) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
    try { return $base.OpenSubKey($Path) }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Security.SecurityException] -or $cause -is [UnauthorizedAccessException]) {
            Add-Finding 'REVIEW' 'registry' "$Hive\$Path" 'access denied, this key was not checked'
            return $null
        }
        throw
    }
}

# All values of a key as a hashtable. A missing key gives an empty one.
function Get-KeyValues($Hive, $Path, $View = 'Registry64') {
    $result = @{}
    $key = Open-Key $Hive $Path $View
    if ($null -ne $key) {
        foreach ($name in $key.GetValueNames()) {
            $result[$name] = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        }
        $key.Close()
    }
    return $result
}

function Get-KeyNames($Hive, $Path, $View = 'Registry64') {
    $key = Open-Key $Hive $Path $View
    if ($null -ne $key) {
        $key.GetSubKeyNames()
        $key.Close()
    }
}

# ------------------------------------------------------------ judging commands
$Writable = '\\users\\|\\appdata\\|\\temp\\|\\tmp\\|\\perflogs\\|\\\$recycle\.bin\\' +
    '|\\programdata\\(?!microsoft\\windows defender\\)|^"?\\\\[^?.\\]' +
    '|%temp%|%appdata%|%localappdata%|%public%'
$Download = 'https?://|downloadstring|downloadfile|net\.webclient|frombase64string' +
    '|\s-e(nc?|c|ncodedcommand)?\s'
$Interpreter = '\b(powershell|pwsh|mshta|cscript|wscript|regsvr32|certutil|bitsadmin)\b' +
    '|\bcmd(\.exe)?"?\s+/|%comspec%'

function Get-StrongReason($Command) {
    if ($Command -match $Download) { return 'downloads or hides code' }
    if ($Command -match $Writable) { return 'runs from a folder users can write to, or a network share' }
}

function Get-WeakReason($Command) {
    if ($Command -match $Interpreter) { return 'runs through a script interpreter' }
}

# The program file in a command line, with Windows shorthand expanded.
function Get-ExePath($Command) {
    $s = ([string]$Command).Trim()
    if ($s -eq '') { return '' }
    if ($s.StartsWith('"')) { $s = $s.Substring(1).Split('"')[0] }
    elseif ($s -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js))(?=[\s,"]|$)') { $s = $Matches[1] }
    else { $s = $s.Split(' ')[0] }
    if ($s.StartsWith('\??\')) { $s = $s.Substring(4) }
    if ($s -like '\SystemRoot\*') { $s = $env:SystemRoot + $s.Substring(11) }
    if ($s -like 'system32\*') { $s = Join-Path $env:SystemRoot $s }
    $s = [Environment]::ExpandEnvironmentVariables($s)
    if ($s -notmatch '\\') { $s = Join-Path $System32 $s }
    return $s
}

# Signature and original name of a file, or nothing when the file does not exist.
function Get-FileDetails($Path) {
    if (-not $Path -or -not [IO.File]::Exists($Path)) { return $null }
    if (-not $FileDetails.ContainsKey($Path)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        $file = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        $FileDetails[$Path] = [pscustomobject]@{
            status = [string]$sig.Status
            signer = [string]$sig.SignerCertificate.Subject
            original = [string]$file.VersionInfo.OriginalFilename
        }
    }
    return $FileDetails[$Path]
}

function Test-Recent($When) { return ((Get-Date) - $When).TotalDays -lt $RecentDays }

# ------------------------------------------------------------ checks
function Test-Accounts {
    $c = 'accounts'
    if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
        Import-Module ActiveDirectory
        foreach ($u in @(Get-ADUser -Filter * -Properties whenCreated)) {
            Add-Seen $c "domain user $($u.SamAccountName), enabled: $($u.Enabled)"
            if (Test-Recent $u.whenCreated) {
                Add-Finding 'REVIEW' $c $u.SamAccountName "domain account created in the last $RecentDays days"
            }
        }
        $domainSid = (Get-ADDomain).DomainSID.Value
        foreach ($rid in '512', '518', '519') {
            $sid = "$domainSid-$rid"
            # Schema and Enterprise Admins exist only in the forest root domain
            $group = Get-ADGroup -Filter "SID -eq '$sid'"
            if (-not $group) { continue }
            foreach ($m in @(Get-ADGroupMember $group -Recursive)) {
                Add-Seen $c "$($m.SamAccountName) is in $($group.Name)"
                if ($ExpectedAdmins -notcontains $m.SamAccountName) {
                    Add-Finding 'REVIEW' $c $m.SamAccountName "member of $($group.Name) and not in ExpectedAdmins"
                }
            }
        }
    }
    else {
        foreach ($u in @(Get-LocalUser)) {
            Add-Seen $c "local user $($u.Name), enabled: $($u.Enabled)"
            if ($u.Name.EndsWith('$')) {
                Add-Finding 'ALERT' $c $u.Name 'local user name ends with $, which hides it from "net user"'
            }
            elseif ($u.Enabled -and $u.SID.Value.EndsWith('-501')) {
                Add-Finding 'ALERT' $c $u.Name 'the Guest account is enabled'
            }
        }
    }

    # Administrators, Remote Desktop Users, Remote Management Users
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580') {
        $account = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount])
        $groupName = $account.Value.Split('\')[-1]
        $group = [ADSI]"WinNT://./$groupName,group"
        foreach ($m in @($group.psbase.Invoke('Members'))) {
            $path = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null).Replace('WinNT://', '')
            Add-Seen $c "$path is in $groupName"
            if ($sid -ne 'S-1-5-32-544') {
                Add-Finding 'REVIEW' $c $path "has remote access through $groupName"
            }
            elseif ($ExpectedAdmins -notcontains $path.Split('/')[-1]) {
                Add-Finding 'REVIEW' $c $path 'administrator of this host and not in ExpectedAdmins'
            }
        }
    }
}

function Test-Services {
    $c = 'services'
    $entries = @(foreach ($s in @(Get-CimInstance Win32_Service)) {
        [pscustomobject]@{ name = $s.Name; command = [string]$s.PathName }
        $dll = (Get-KeyValues 'LocalMachine' "SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters")['ServiceDll']
        if ($dll) { [pscustomobject]@{ name = "$($s.Name) (ServiceDll)"; command = [string]$dll } }
    })
    foreach ($e in $entries) {
        $item = "$($e.name): $($e.command)"
        Add-Seen $c $item
        $reason = Get-StrongReason $e.command
        if (-not $reason) { $reason = Get-WeakReason $e.command }
        if ($reason) { Add-Finding 'ALERT' $c $item $reason; continue }
        if (-not $e.command) { continue }
        $file = Get-FileDetails (Get-ExePath $e.command)
        if (-not $file) { Add-Finding 'REVIEW' $c $item 'program file not found' }
        elseif ($file.status -ne 'Valid') { Add-Finding 'REVIEW' $c $item "file is not validly signed ($($file.status))" }
    }
}

function Test-Tasks {
    $c = 'tasks'
    foreach ($t in @(Get-ScheduledTask)) {
        $builtin = $t.TaskPath -like '\Microsoft\*'
        $user = if ($t.Principal.UserId) { $t.Principal.UserId } else { 'a group' }
        foreach ($a in $t.Actions) {
            $command = "$($a.Execute) $($a.Arguments)$($a.ClassId)".Trim()
            $item = "$($t.TaskPath)$($t.TaskName): $command"
            Add-Seen $c $item
            $strong = Get-StrongReason $command
            $weak = Get-WeakReason $command
            if ($strong) {
                $level = if ($builtin) { 'REVIEW' } else { 'ALERT' }
                Add-Finding $level $c $item "$strong, runs as $user"
            }
            elseif ($weak) { Add-Finding 'REVIEW' $c $item "$weak, runs as $user" }
            elseif (-not $builtin) { Add-Finding 'REVIEW' $c $item "not a built-in Windows task, runs as $user" }
        }
    }

    # a task whose SD value was removed is invisible to Task Scheduler and schtasks
    $tree = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $todo = New-Object System.Collections.Stack
    $todo.Push($tree)
    while ($todo.Count -gt 0) {
        $path = $todo.Pop()
        $values = Get-KeyValues 'LocalMachine' $path
        if ($values.ContainsKey('Id') -and -not $values.ContainsKey('SD')) {
            Add-Finding 'ALERT' $c $path.Substring($tree.Length) 'hidden scheduled task, its security descriptor was removed'
        }
        foreach ($name in @(Get-KeyNames 'LocalMachine' $path)) { $todo.Push("$path\$name") }
    }
}

function Test-Autoruns {
    $c = 'autoruns'
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    $hives = @([pscustomobject]@{ hive = 'LocalMachine'; prefix = ''; label = 'HKLM'; views = 'Registry64', 'Registry32' })
    foreach ($sid in @(Get-KeyNames 'Users' '')) {
        if ($sid -notlike '*_Classes') {
            $hives += [pscustomobject]@{ hive = 'Users'; prefix = "$sid\"; label = "HKU\$sid"; views = @('Registry64') }
        }
    }
    foreach ($h in $hives) {
        foreach ($view in $h.views) {
            foreach ($sub in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
                $values = Get-KeyValues $h.hive "$($h.prefix)$cv\$sub" $view
                foreach ($name in $values.Keys) {
                    $data = [string]$values[$name]
                    $tag = if ($view -eq 'Registry32') { ' (32-bit)' } else { '' }
                    $item = "$($h.label)\...\$sub$tag $name = $data"
                    Add-Seen $c $item
                    $level = if ($data -match $Download -or $data -match $Interpreter) { 'ALERT' } else { 'REVIEW' }
                    Add-Finding $level $c $item 'starts at logon'
                }
            }
        }
        $autorun = (Get-KeyValues $h.hive "$($h.prefix)SOFTWARE\Microsoft\Command Processor")['AutoRun']
        if ($autorun) { Add-Finding 'ALERT' $c "$($h.label) Command Processor AutoRun = $autorun" 'runs with every command prompt' }
        $logon = (Get-KeyValues $h.hive "$($h.prefix)Environment")['UserInitMprLogonScript']
        if ($logon) { Add-Finding 'ALERT' $c "$($h.label) UserInitMprLogonScript = $logon" 'runs at logon' }
        $shell = (Get-KeyValues $h.hive "$($h.prefix)$nt\Winlogon")['Shell']
        if ($shell -and ([string]$shell).Trim() -ne 'explorer.exe') {
            Add-Finding 'ALERT' $c "$($h.label) Winlogon Shell = $shell" 'logon shell was changed'
        }
    }

    $userinit = [string](Get-KeyValues 'LocalMachine' "$nt\Winlogon")['Userinit']
    $normal = 'userinit.exe', "$System32\userinit.exe", '%SystemRoot%\system32\userinit.exe'
    $extra = @($userinit.Split(',') | Where-Object { $_.Trim() -and $normal -notcontains $_.Trim() })
    if ($extra.Count -gt 0) {
        Add-Finding 'ALERT' $c "Winlogon Userinit = $userinit" 'extra or different program runs at logon'
    }
    $windows = Get-KeyValues 'LocalMachine' "$nt\Windows"
    if ($windows['AppInit_DLLs'] -and $windows['LoadAppInit_DLLs']) {
        Add-Finding 'ALERT' $c "AppInit_DLLs = $($windows['AppInit_DLLs'])" 'DLL loads into most programs'
    }

    $lsa = Get-KeyValues 'LocalMachine' 'SYSTEM\CurrentControlSet\Control\Lsa'
    $normal = '', '""', 'msv1_0', 'scecli', 'rassfm', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts'
    foreach ($name in 'Security Packages', 'Authentication Packages', 'Notification Packages') {
        foreach ($package in @($lsa[$name])) {
            $item = "LSA ${name}: $package"
            Add-Seen $c $item
            if ($normal -notcontains ([string]$package).Trim()) {
                Add-Finding 'ALERT' $c $item 'unknown DLL loaded by LSASS, can steal passwords'
            }
        }
    }

    $startup = 'Microsoft\Windows\Start Menu\Programs\Startup'
    $folders = @("$env:ProgramData\$startup")
    foreach ($user in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
        $folders += "$($user.FullName)\AppData\Roaming\$startup"
    }
    foreach ($folder in $folders) {
        if (-not [IO.Directory]::Exists($folder)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Force)) {
            if ($file.Name -ne 'desktop.ini') {
                Add-Seen $c $file.FullName
                Add-Finding 'REVIEW' $c $file.FullName 'starts at logon from a Startup folder'
            }
        }
    }
}

function Test-Wmi {
    $c = 'wmi'
    foreach ($ns in 'root\subscription', 'root\default') {
        # root\default may not have these classes, but a failure in root\subscription must be reported
        $onError = if ($ns -eq 'root\subscription') { 'Stop' } else { 'SilentlyContinue' }
        foreach ($class in '__EventFilter', '__EventConsumer') {
            foreach ($w in @(Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction $onError)) {
                $type = $w.CimClass.CimClassName
                $detail = "$($w.Query)$($w.CommandLineTemplate)$($w.ExecutablePath)$($w.ScriptText)$($w.ScriptFileName)"
                $item = "$ns $type '$($w.Name)': $detail"
                Add-Seen $c $item
                if ('CommandLineEventConsumer', 'ActiveScriptEventConsumer' -contains $type) {
                    Add-Finding 'ALERT' $c $item 'runs a command when a system event happens'
                }
                elseif ('SCM Event Log Filter', 'SCM Event Log Consumer' -notcontains $w.Name) {
                    Add-Finding 'REVIEW' $c $item 'not a default Windows subscription'
                }
            }
        }
    }
}

$WebScript = '.asp', '.aspx', '.ashx', '.asmx', '.cshtml', '.php', '.phtml', '.php5', '.phar', '.jsp', '.jspx'
$WebShell = @(
    '\b(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\([^;]{0,200}\$_(GET|POST|REQUEST|COOKIE|SERVER)'
    '\beval\s*\(?\s*request\b'
    'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec'
    '\beval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13)\s*\('
) -join '|'

function Test-Web {
    $c = 'web'
    $roots = @($WebRoots)
    $config = "$System32\inetsrv\config\applicationHost.config"
    if ([IO.File]::Exists($config)) {
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($config), 'physicalPath="([^"]+)"')) {
            $roots += [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value)
        }
    }
    $done = @{}
    foreach ($root in ($roots | Sort-Object -Unique)) {
        if (-not [IO.Directory]::Exists($root)) { continue }
        $problems = @()
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable problems)
        foreach ($p in $problems) { Add-Finding 'REVIEW' $c ([string]$p.TargetObject) 'could not be read' }
        foreach ($file in $files) {
            if ($WebScript -notcontains $file.Extension -or $done.ContainsKey($file.FullName)) { continue }
            $done[$file.FullName] = $true
            if ($file.Length -gt 5MB) {
                Add-Finding 'REVIEW' $c $file.FullName 'script file too large to scan'
                continue
            }
            try {
                $text = [IO.File]::ReadAllText($file.FullName)
                $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.Substring(0, 16)
            }
            catch {
                Add-Finding 'REVIEW' $c $file.FullName "could not be read: $($_.Exception.Message)"
                continue
            }
            Add-Seen $c "$($file.FullName) $hash"
            $runs = $text -match 'ProcessStartInfo|Process\.Start|WScript\.Shell'
            if ($text -match $WebShell -or ($runs -and $text -match '\bRequest\b')) {
                Add-Finding 'ALERT' $c $file.FullName 'looks like a web shell'
            }
            elseif ((Test-Recent $file.LastWriteTime) -or (Test-Recent $file.CreationTime)) {
                Add-Finding 'REVIEW' $c $file.FullName "created or changed in the last $RecentDays days"
            }
        }
    }
}

$ScriptHosts = 'powershell', 'pwsh', 'cmd', 'rundll32', 'regsvr32', 'mshta', 'cscript', 'wscript', 'certutil',
    'notepad', 'nc', 'ncat'
$RpcHosts = 'svchost', 'lsass', 'services', 'wininit', 'spoolsv', 'dns', 'dfsrs'

function Test-Network {
    $c = 'network'
    $processes = @{}
    foreach ($p in Get-Process) { $processes[[int]$p.Id] = $p }
    foreach ($n in @(Get-NetTCPConnection)) {
        $state = [string]$n.State
        if ('Listen', 'Established' -notcontains $state) { continue }
        $address = if ($state -eq 'Listen') { $n.LocalAddress } else { $n.RemoteAddress }
        if ([Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($address.Split('%')[0]))) { continue }
        $process = $processes[[int]$n.OwningProcess]
        $name = [string]$process.ProcessName
        $path = [string]$process.Path
        $who = "$name ($path)"
        if ($state -eq 'Listen') {
            $item = "port $($n.LocalPort), $who"
            # Windows RPC picks high ports at random, so they would always look new
            $rpc = $n.LocalPort -ge 49152 -and $RpcHosts -contains $name
            if (-not $rpc) { Add-Seen $c "listening on $item" }
            if ($ScriptHosts -contains $name -or $path -match $Writable) {
                Add-Finding 'ALERT' $c $item 'suspicious program is accepting connections'
            }
            elseif ($ExpectedPorts -notcontains $n.LocalPort -and -not $rpc) {
                Add-Finding 'REVIEW' $c $item 'listening port not in ExpectedPorts'
            }
        }
        else {
            $item = "$who to $($n.RemoteAddress):$($n.RemotePort), pid $($n.OwningProcess)"
            if ($ScriptHosts -contains $name) {
                Add-Finding 'ALERT' $c $item 'script host or system tool has an open connection'
            }
            elseif ($path -match $Writable) {
                Add-Finding 'REVIEW' $c $item 'program in a user-writable folder has an open connection'
            }
        }
    }
}

function Test-Logon {
    $c = 'logon'
    $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $places = @{ 'Image File Execution Options' = 'Debugger'; 'SilentProcessExit' = 'MonitorProcess' }
    foreach ($view in 'Registry64', 'Registry32') {
        foreach ($key in $places.Keys) {
            foreach ($program in @(Get-KeyNames 'LocalMachine' "$nt\$key" $view)) {
                $data = (Get-KeyValues 'LocalMachine' "$nt\$key\$program" $view)[$places[$key]]
                if ($data) {
                    Add-Finding 'ALERT' $c "$program $($places[$key]) = $data ($view)" 'another program runs in place of this one, or after it'
                }
            }
        }
    }
    foreach ($tool in 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe') {
        $path = "$System32\$tool"
        $file = Get-FileDetails $path
        if (-not $file) { continue }    # not present on Server Core
        Add-Seen $c "$path is $($file.original), $($file.status)"
        if ($file.original -match '^(cmd|powershell|pwsh|explorer|taskmgr)\b') {
            Add-Finding 'ALERT' $c $path "replaced with $($file.original)"
        }
        elseif ($file.status -ne 'Valid' -or $file.signer -notmatch 'Microsoft') {
            Add-Finding 'ALERT' $c $path "not validly signed by Microsoft ($($file.status))"
        }
    }
}

# ------------------------------------------------------------ run
$AllChecks = [ordered]@{
    accounts = 'Test-Accounts'; services = 'Test-Services'; tasks = 'Test-Tasks'; autoruns = 'Test-Autoruns'
    wmi = 'Test-Wmi'; web = 'Test-Web'; network = 'Test-Network'; logon = 'Test-Logon'
}

if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit PowerShell. Windows hides parts of the system from 32-bit programs.'
}
# powershell -File passes "services,tasks" as one string, so split it here
$selected = @($Only | ForEach-Object { "$_".Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($name in $selected) {
    if (@($AllChecks.Keys) -notcontains $name) { throw "Unknown check '$name'. Use any of: $(@($AllChecks.Keys) -join ', ')" }
}
if ($selected.Count -eq 0) { $selected = @($AllChecks.Keys) }
$old = $null
if ($Compare) { $old = (Get-Content -LiteralPath $Compare -Raw | ConvertFrom-Json).inventory }

$failed = [ordered]@{}
foreach ($name in $selected) {
    Write-Host "checking $name..."
    try { & $AllChecks[$name] }
    catch { $failed[$name] = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
}

foreach ($level in 'ALERT', 'REVIEW') {
    $rows = @($Findings | Where-Object { $_.level -eq $level })
    $color = if ($level -eq 'ALERT') { 'Red' } else { 'Yellow' }
    Write-Host "`n===== $level ($($rows.Count)) =====" -ForegroundColor $color
    foreach ($row in $rows) {
        Write-Host "[$($row.check)] $($row.item)"
        Write-Host "    why: $($row.reason)" -ForegroundColor DarkGray
    }
}

$snapshot = [ordered]@{}
foreach ($name in $selected) {
    if ($failed.Contains($name)) { continue }
    $items = @()
    if ($Inventory.ContainsKey($name)) { $items = @($Inventory[$name].Keys | Sort-Object) }
    $snapshot[$name] = $items
}
if ($old) {
    Write-Host "`n===== NEW SINCE $Compare =====" -ForegroundColor Cyan
    foreach ($name in $snapshot.Keys) {
        if (@($old.PSObject.Properties.Name) -notcontains $name) {
            Write-Host "[$name] not in the earlier report, cannot compare"
            continue
        }
        $before = @{}
        foreach ($item in @($old.$name)) { $before[[string]$item] = $true }
        foreach ($item in $snapshot[$name]) {
            if (-not $before.ContainsKey($item)) { Write-Host "[$name] $item" }
        }
    }
}

[void](New-Item -ItemType Directory -Path $ReportDir -Force)
$out = Join-Path $ReportDir ('check-{0}-{1}.json' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
[ordered]@{ time = (Get-Date -Format 's'); failed = $failed; findings = @($Findings); inventory = $snapshot } |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "`nFull report: $out"

if ($failed.Count -gt 0) {
    Write-Host "`n!!!!! THESE CHECKS FAILED, SO THEY SAY NOTHING ABOUT THIS HOST !!!!!" -ForegroundColor Red
    foreach ($name in $failed.Keys) { Write-Host "[$name] $($failed[$name])" }
}
