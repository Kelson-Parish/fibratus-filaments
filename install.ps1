<#
.SYNOPSIS
  Installs the CCDC Fibratus filament (and optionally the detection rules) from GitHub.

.DESCRIPTION
  Downloads https://github.com/Kelson-Parish/fibratus-filaments, then:
    - copies filaments\ccdc_hunt.py   -> <Fibratus>\Filaments\
    - copies filaments\test_ccdc_hunt.ps1 and ccdc_hunt_respond.ps1 (evidence and
      response helper the filament runs) -> C:\ProgramData\ccdc-fibratus\
    - with -WithRules: copies rules\*.yml -> <Fibratus>\Rules\CCDC\ and
      rules\macros\*.yml -> <Fibratus>\Rules\Macros\, then validates them
    - checks that Fibratus can see the filament

  Run it from an elevated (Administrator) PowerShell.

  One-liners:
    irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1 | iex

    # with options (-Test, -Run, -WithRules, ...):
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/install.ps1))) -Test

.PARAMETER Run
  After installing, stop the Fibratus service, run the filament in this window,
  and start the service again when you press Q (or Ctrl+C).

.PARAMETER Test
  Same as -Run, and also opens a second window that runs test_ccdc_hunt.ps1.

.PARAMETER Respond
  With -Run or -Test: start the filament in ENFORCE mode ("ccdc_hunt,enforce"), so it
  suspends/kills/quarantines as configured in RESPONSES in ccdc_hunt.py. Without it the
  filament only records evidence and reports what it would have done.
  -Test -Respond runs only the response test (a throwaway process that should get killed).

.PARAMETER WithRules
  Also install the CCDC detection rules and macros.

.PARAMETER Source
  Install from a local copy of the repo instead of downloading it.

.PARAMETER Branch
  Git branch to download. Defaults to main, then tries master.
#>
param(
    [switch]$Run,
    [switch]$Test,
    [switch]$Respond,
    [switch]$WithRules,
    [string]$Source,
    [string]$Branch = 'main'
)

$ErrorActionPreference = 'Stop'
$Repo = 'Kelson-Parish/fibratus-filaments'
$ToolsDir = Join-Path $env:ProgramData 'ccdc-fibratus'

function Write-Ok([string]$Msg)   { Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Info([string]$Msg) { Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Warn([string]$Msg) { Write-Host "[!] $Msg" -ForegroundColor Yellow }

# ---------- preflight ----------

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (right-click > Run as administrator).'
}

# Locate fibratus.exe: service path first, then PATH, then the default install dir.
$FibratusExe = $null
$svc = Get-CimInstance Win32_Service -Filter "Name='fibratus'" -ErrorAction SilentlyContinue
if ($svc -and $svc.PathName -match '^"?([^"]*fibratus\.exe)') { $FibratusExe = $Matches[1] }
if (-not $FibratusExe) {
    $cmd = Get-Command fibratus.exe -ErrorAction SilentlyContinue
    if ($cmd) { $FibratusExe = $cmd.Source }
}
if (-not $FibratusExe) {
    $guess = Join-Path $env:ProgramFiles 'Fibratus\Bin\fibratus.exe'
    if (Test-Path $guess) { $FibratusExe = $guess }
}
if (-not $FibratusExe -or -not (Test-Path $FibratusExe)) {
    throw 'Fibratus is not installed (fibratus.exe not found). Install the FULL Fibratus MSI first.'
}

# <install>\Bin\fibratus.exe -> <install>
$FibratusDir = Split-Path (Split-Path $FibratusExe -Parent) -Parent
if (-not (Test-Path (Join-Path $FibratusDir 'Rules')) -and (Test-Path (Join-Path $env:ProgramFiles 'Fibratus'))) {
    $FibratusDir = Join-Path $env:ProgramFiles 'Fibratus'
}
$FilamentDir = Join-Path $FibratusDir 'Filaments'
Write-Ok "Found Fibratus: $FibratusExe"

# ---------- get the repo ----------

$tempDir = $null
if ($Source) {
    $RepoDir = (Resolve-Path $Source).Path
    Write-Info "Installing from local folder $RepoDir"
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $tempDir = Join-Path $env:TEMP ("ccdc-fibratus-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    $zip = Join-Path $tempDir 'repo.zip'
    $downloaded = $false
    foreach ($b in @($Branch, 'master') | Select-Object -Unique) {
        $url = "https://github.com/$Repo/archive/refs/heads/$b.zip"
        try {
            Write-Info "Downloading $url"
            $ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster on PS 5.1
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
            $downloaded = $true
            break
        } catch {
            Write-Warn "Branch '$b' not available: $($_.Exception.Message)"
        }
    }
    if (-not $downloaded) { throw "Could not download $Repo. Is the repo public, and does this VM have internet access?" }
    Expand-Archive -Path $zip -DestinationPath $tempDir -Force
    $RepoDir = Get-ChildItem $tempDir -Directory | Select-Object -First 1 -ExpandProperty FullName
}

# Find files wherever they sit in the repo, so the layout can change a little.
function Find-RepoFile([string]$Name) {
    $f = Get-ChildItem -Path $RepoDir -Recurse -File -Filter $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f) { return $f.FullName }
    return $null
}

$filamentSrc = Find-RepoFile 'ccdc_hunt.py'
if (-not $filamentSrc) { throw "ccdc_hunt.py not found in $RepoDir" }
$testSrc = Find-RepoFile 'test_ccdc_hunt.ps1'
$helperSrc = Find-RepoFile 'ccdc_hunt_respond.ps1'

# ---------- install the filament ----------

New-Item -ItemType Directory -Path $FilamentDir -Force | Out-Null
Copy-Item $filamentSrc (Join-Path $FilamentDir 'ccdc_hunt.py') -Force
Write-Ok "Installed filament -> $FilamentDir\ccdc_hunt.py"

New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
$TestScript = $null
if ($testSrc) {
    $TestScript = Join-Path $ToolsDir 'test_ccdc_hunt.ps1'
    Copy-Item $testSrc $TestScript -Force
    Write-Ok "Installed test script -> $TestScript"
} else {
    Write-Warn 'test_ccdc_hunt.ps1 not found in the repo; skipping.'
}
if ($helperSrc) {
    Copy-Item $helperSrc (Join-Path $ToolsDir 'ccdc_hunt_respond.ps1') -Force
    Write-Ok "Installed response helper -> $ToolsDir\ccdc_hunt_respond.ps1"
} else {
    Write-Warn 'ccdc_hunt_respond.ps1 not found in the repo; the filament will alert but not collect evidence.'
}

# ---------- optional: rules ----------

if ($WithRules) {
    $rulesSrc = Get-ChildItem -Path $RepoDir -Recurse -File -Filter 'ccdc_*.yml' |
        Where-Object { $_.Name -ne 'ccdc_macros.yml' }
    $macroSrc = Find-RepoFile 'ccdc_macros.yml'
    $rulesDst = Join-Path $FibratusDir 'Rules\CCDC'
    $macroDst = Join-Path $FibratusDir 'Rules\Macros'
    New-Item -ItemType Directory -Path $rulesDst, $macroDst -Force | Out-Null
    $rulesSrc | Copy-Item -Destination $rulesDst -Force
    if ($macroSrc) { Copy-Item $macroSrc $macroDst -Force }
    Write-Ok "Installed $(@($rulesSrc).Count) rules -> $rulesDst"
    Write-Ok "Installed macros -> $macroDst\ccdc_macros.yml"

    $cfg = Join-Path $FibratusDir 'Config\fibratus.yml'
    if ((Test-Path $cfg) -and -not (Select-String -Path $cfg -Pattern 'Rules\\CCDC' -Quiet)) {
        Write-Warn "fibratus.yml does not load Rules\CCDC yet. Under filters > rules > from-paths add:"
        Write-Host  "        - $rulesDst\*.yml"
        Write-Warn "and make sure filters > macros > from-paths includes $macroDst\*.yml"
        Write-Warn "Config file: $cfg"
    }
    Write-Info 'Validating rules (fibratus rules validate)...'
    $ErrorActionPreference = 'Continue'
    & $FibratusExe rules validate
    $validateCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($validateCode -ne 0) {
        Write-Warn 'Rule validation reported problems. Fix them BEFORE restarting the service: one bad rule stops the whole engine.'
    } else {
        Write-Ok 'Rules validated. Apply them with: Restart-Service fibratus'
    }
}

# ---------- verify ----------

$ErrorActionPreference = 'Continue'   # PS 5.1 turns native stderr into errors under 'Stop'
$listing = & $FibratusExe list filaments 2>&1 | Out-String
$listCode = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($listCode -ne 0 -or $listing -notmatch 'ccdc_hunt') {
    Write-Host $listing
    Write-Warn 'Fibratus did not list ccdc_hunt. If you see an error about filaments being unsupported,'
    Write-Warn 'you have the SLIM installer: reinstall Fibratus with the FULL MSI (it bundles Python).'
} else {
    Write-Ok 'Fibratus lists the ccdc_hunt filament.'
}

if ($tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }

# ---------- optional: run / test ----------

if (-not ($Run -or $Test)) {
    Write-Host ''
    Write-Host 'Next steps:' -ForegroundColor Green
    Write-Host '  Run and self-test the filament (stops the service while it runs):'
    if ($PSCommandPath) {
        Write-Host "    & '$PSCommandPath' -Test"
    } else {
        Write-Host "    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/$Repo/main/install.ps1))) -Test"
    }
    Write-Host '  Hunt with automatic response (suspend/kill/quarantine): add -Run -Respond'
    Write-Host '  Or by hand:'
    Write-Host '    Stop-Service fibratus'
    Write-Host '    fibratus run -f ccdc_hunt            # Ctrl+C to stop; if it hangs, run in another window: Stop-Process -Name fibratus -Force'
    Write-Host '    Start-Service fibratus'
    return
}

$svcWasRunning = $false
$service = Get-Service fibratus -ErrorAction SilentlyContinue
if ($service -and $service.Status -eq 'Running') {
    Write-Warn 'Stopping the Fibratus service. Your rules are OFF until you press Q here.'
    Stop-Service fibratus -Force
    $svcWasRunning = $true
}

$filamentArg = 'ccdc_hunt'
if ($Respond) {
    $filamentArg = 'ccdc_hunt,enforce'
    Write-Warn 'ENFORCE mode: the filament will suspend, kill and quarantine processes it flags.'
} else {
    Write-Info 'Dry-run mode: evidence is recorded, nothing is suspended or killed (add -Respond to enforce).'
}
Write-Info 'Evidence folders: C:\ccdc\ccdc_hunt\cases   Action log: C:\ccdc\ccdc_hunt\actions.jsonl'

if ($Test -and $TestScript) {
    # give the filament ~20s to start before generating activity
    $testArgs = if ($Respond) { ' -Test respond' } else { '' }
    $cmd = "Start-Sleep 20; & '$TestScript'$testArgs; Write-Host ''; Read-Host 'Tests finished. Press Enter to close this window'"
    Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd) | Out-Null
    Write-Info 'Opened a second window; it starts the tests in 20 seconds.'
}

# Fibratus can hang on Ctrl+C while a filament is loaded, which leaves this window
# frozen and the service off. So Ctrl+C is turned into an ordinary key press here,
# and this script stops fibratus itself when you press Q (or Ctrl+C).
$ErrorActionPreference = 'Continue'
$ctrlCWasInput = $false
try { $ctrlCWasInput = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true } catch { }

Write-Info 'Running filament. Watch for [CCDC-HUNT ALERT] lines.'
Write-Host '[*] Press Q (or Ctrl+C) to stop the filament and turn the Fibratus service back on.' -ForegroundColor Cyan
$proc = $null
try {
    $proc = Start-Process -FilePath $FibratusExe -ArgumentList @('run', '-f', $filamentArg) -NoNewWindow -PassThru
    $interactive = -not [Console]::IsInputRedirected
    while (-not $proc.HasExited) {
        if ($interactive -and [Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            $isCtrlC = ($key.Key -eq 'C' -and ($key.Modifiers -band [ConsoleModifiers]::Control))
            if ($key.Key -eq 'Q' -or $isCtrlC) { break }
        }
        Start-Sleep -Milliseconds 250
    }
} finally {
    if ($proc -and -not $proc.HasExited) {
        [Console]::WriteLine('[*] Stopping the filament...')
        try { $proc.Kill() } catch { }
        $proc.WaitForExit(15000) | Out-Null
    }
    try { [Console]::TreatControlCAsInput = $ctrlCWasInput } catch { }
    if ($svcWasRunning) {
        [Console]::WriteLine('[*] Starting the Fibratus service...')
        try {
            Add-Type -AssemblyName System.ServiceProcess
            $sc = New-Object System.ServiceProcess.ServiceController 'fibratus'
            if ($sc.Status -ne 'Running') { $sc.Start() }
            $sc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
            Write-Host '[+] Fibratus service is running again. Rules are back on.' -ForegroundColor Green
        } catch {
            Write-Host "[!] Service did not restart ($($_.Exception.Message))." -ForegroundColor Yellow
            Write-Host '    Run: Start-Service fibratus   then check: Get-Service fibratus' -ForegroundColor Yellow
        }
    }
}
