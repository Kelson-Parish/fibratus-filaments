<#
.SYNOPSIS
    Test loader: installs BYU-CCDC's WindowsHardening module with the new Fibratus cmdlets
    from this repo applied, exactly as the planned pull request will change it.
.DESCRIPTION
    1. Downloads the current WindowsHardening.zip from BYU-CCDC/public-ccdc-resources.
    2. Gets this repo (Kelson-Parish/fibratus-filaments), or uses -Source.
    3. Applies the PR changes to the module:
         - removes the old Dev/Install-Fibratus.ps1
         - adds Public/TH-IR/Install-Fibratus.ps1, Start-FibratusHunt.ps1, Get-FibratusCase.ps1
         - adds Data/Fibratus/ (ccdc_hunt.py, ccdc_hunt_respond.ps1, test_ccdc_hunt.ps1,
           Rules/*.yml, Macros/ccdc_macros.yml)
         - exports the new cmdlets in WindowsHardening.psd1
    4. Replaces the installed WindowsHardening module with the result and imports it.
       Run the normal BYU-CCDC loader.ps1 again to go back to the official module.

    Requires an elevated Windows PowerShell 5.1 session (not needed with -OutPath).
.PARAMETER Source
    Local copy of this repo to use instead of downloading it.
.PARAMETER Branch
    Branch of this repo to download. Default main.
.PARAMETER OutPath
    Only build: write the patched WindowsHardening folder here (e.g. to copy into a
    public-ccdc-resources checkout for the PR) and do not install it.
.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Kelson-Parish/fibratus-filaments/main/load-test-module.ps1)))
.EXAMPLE
    .\load-test-module.ps1 -OutPath C:\work\public-ccdc-resources\windows
#>
[CmdletBinding()]
param(
    [string]$Source,
    [string]$Branch = 'main',
    [string]$OutPath,
    [string]$HardeningZipUri = 'https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows/WindowsHardening.zip'
)

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    if (-not $OutPath) {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run this from an elevated Windows PowerShell 5.1 session (or pass -OutPath to only build).'
        }
        try { Set-ExecutionPolicy Bypass -Scope Process -Force } catch { Write-Warning "Could not set Process execution policy: $($_.Exception.Message)" }
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $work = Join-Path ([IO.Path]::GetTempPath()) "fibratus-module-test-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        # ---- the official module ----
        Write-Host "Downloading $HardeningZipUri" -ForegroundColor Cyan
        $zip = Join-Path $work 'WindowsHardening.zip'
        Invoke-WebRequest -Uri $HardeningZipUri -OutFile $zip -UseBasicParsing
        Expand-Archive -LiteralPath $zip -DestinationPath $work -Force
        $module = Join-Path $work 'WindowsHardening'
        $manifest = Join-Path $module 'WindowsHardening.psd1'
        if (-not (Test-Path -LiteralPath $manifest)) { throw 'WindowsHardening.zip has no WindowsHardening\WindowsHardening.psd1' }

        # ---- this repo ----
        if ($Source) {
            $repo = (Resolve-Path -LiteralPath $Source).Path
        } else {
            $url = "https://github.com/Kelson-Parish/fibratus-filaments/archive/refs/heads/$Branch.zip"
            Write-Host "Downloading $url" -ForegroundColor Cyan
            $repoZip = Join-Path $work 'repo.zip'
            Invoke-WebRequest -Uri $url -OutFile $repoZip -UseBasicParsing
            Expand-Archive -LiteralPath $repoZip -DestinationPath (Join-Path $work 'repo') -Force
            $repo = (Get-ChildItem -LiteralPath (Join-Path $work 'repo') -Directory | Select-Object -First 1).FullName
        }
        function Find-RepoFile([string]$Name) {
            $f = Get-ChildItem -LiteralPath $repo -Recurse -File -Filter $Name | Where-Object { $_.FullName -notlike "$work\WindowsHardening\*" } | Select-Object -First 1
            if (-not $f) { throw "$Name not found in $repo" }
            $f.FullName
        }
        $publicSrc = Split-Path (Split-Path (Find-RepoFile 'Install-Fibratus.ps1') -Parent) -Parent   # ...\module\Public
        $macroFile = Find-RepoFile 'ccdc_macros.yml'
        $rules = @(Get-ChildItem -LiteralPath (Split-Path (Split-Path $macroFile -Parent) -Parent) -Filter 'ccdc_*.yml' -File)

        # ---- apply the PR changes ----
        Remove-Item -LiteralPath (Join-Path $module 'Dev\Install-Fibratus.ps1') -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $publicSrc '*') -Destination (Join-Path $module 'Public') -Recurse -Force

        $data = Join-Path $module 'Data\Fibratus'
        New-Item -ItemType Directory -Path (Join-Path $data 'Rules'), (Join-Path $data 'Macros') -Force | Out-Null
        foreach ($f in 'ccdc_hunt.py', 'ccdc_hunt_respond.ps1', 'test_ccdc_hunt.ps1') { Copy-Item -LiteralPath (Find-RepoFile $f) -Destination $data -Force }
        $rules | Copy-Item -Destination (Join-Path $data 'Rules') -Force
        Copy-Item -LiteralPath $macroFile -Destination (Join-Path $data 'Macros') -Force

        $text = Get-Content -LiteralPath $manifest -Raw
        $text = $text -replace "(?m)^\s*'Install-Fibratus'\s*\r?\n", ''
        if ($text -notmatch "(?m)^(\s*)'Enable-AdvancedAuditing'\s*$") { throw "Could not find 'Enable-AdvancedAuditing' in WindowsHardening.psd1 to add the Fibratus cmdlets after." }
        $indent = $Matches[1]
        $text = $text -replace "(?m)^(\s*'Enable-AdvancedAuditing')\s*$", ("`$1`r`n${indent}'Install-Fibratus'`r`n${indent}'Start-FibratusHunt'`r`n${indent}'Get-FibratusCase'")
        Set-Content -LiteralPath $manifest -Value $text.TrimEnd() -Encoding UTF8
        Test-ModuleManifest -Path $manifest | Out-Null
        Write-Host "Applied the Fibratus changes ($($rules.Count) rules)." -ForegroundColor Green

        if ($OutPath) {
            New-Item -ItemType Directory -Path $OutPath -Force | Out-Null
            $dest = Join-Path $OutPath 'WindowsHardening'
            if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
            Copy-Item -LiteralPath $module -Destination $OutPath -Recurse
            Write-Host "Wrote the patched module to $dest" -ForegroundColor Green
            return
        }

        # ---- install and import ----
        $modules = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'
        $installed = Join-Path $modules 'WindowsHardening'
        Remove-Module WindowsHardening -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $installed) { Remove-Item -LiteralPath $installed -Recurse -Force }
        New-Item -ItemType Directory -Path $modules -Force | Out-Null
        Move-Item -LiteralPath $module -Destination $installed
        Get-ChildItem -LiteralPath $installed -Recurse -File | Unblock-File
        Import-Module (Join-Path $installed 'WindowsHardening.psd1') -Force -Global
        Write-Host "Loaded WindowsHardening $((Get-Module WindowsHardening).Version) with the Fibratus test changes." -ForegroundColor Green
        Write-Host 'Try: Install-Fibratus, then Start-FibratusHunt -Respond -SelfTest, then Get-FibratusCase' -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
