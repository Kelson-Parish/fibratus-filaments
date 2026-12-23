#Requires -Version 5.1

# Install-Fibratus.ps1 - Installs the latest Fibratus with the CCDC detection rules and the
# ccdc_hunt filament, and leaves the Fibratus service (the rule engine) running.

function Install-Fibratus {
    <#
    .SYNOPSIS
        Installs or upgrades Fibratus to the latest release, with the CCDC rules and the
        ccdc_hunt filament, and starts the Fibratus service.
    .DESCRIPTION
        1. Downloads the latest full Fibratus MSI from GitHub (rabbitstack/fibratus), checks it
           against the published SHA256 checksum and its Authenticode signature, and installs it
           silently. Skipped when that version is already installed.
        2. Copies the CCDC rules into <Fibratus>\Rules and the CCDC macros into
           <Fibratus>\Rules\Macros (both loaded by the service by default), then checks them with
           `fibratus rules validate`. If validation fails, the CCDC rules are removed again so the
           service still starts with the stock rules, and the step is reported as failed.
        3. Copies the ccdc_hunt filament into <Fibratus>\Filaments, and its evidence/response
           helper and self-test into C:\ProgramData\ccdc-fibratus.
        4. Removes the 'Fibratus Event Stream' scheduled task left by the old installer, sets the
           Fibratus service to start automatically, and restarts it so the rules are live.

        Rule alerts go to the Application event log (source Fibratus). To hunt with the
        filament use Start-FibratusHunt; to read its evidence use Get-FibratusCase.
        Downloads from api.github.com and github.com (release assets).
    .PARAMETER SkipRules
        Do not install the CCDC rules. The stock Fibratus rules still load.
    .EXAMPLE
        Install-Fibratus
    .EXAMPLE
        Install-Fibratus -SkipRules
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipRules
    )

    Invoke-HardeningOperation -OperationName 'Install Fibratus' -ProgressMessage 'Installing the latest Fibratus with the CCDC rules and ccdc_hunt filament' -ScriptBlock {
        $dataDir = Join-Path $script:DataPath 'Fibratus'
        foreach ($f in 'ccdc_hunt.py', 'ccdc_hunt_respond.ps1', 'test_ccdc_hunt.ps1') {
            if (-not (Test-Path -LiteralPath (Join-Path $dataDir $f) -PathType Leaf)) {
                throw "Module data file missing: $(Join-Path $dataDir $f)"
            }
        }

        # ---------------- 1. Fibratus MSI ----------------
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/rabbitstack/fibratus/releases/latest' `
            -Headers @{ 'User-Agent' = 'WindowsHardening' } -UseBasicParsing -ErrorAction Stop
        $version = $release.tag_name.TrimStart('v')
        $msiName = "fibratus-$version-amd64.msi"      # the full MSI; the -slim one cannot run filaments
        $msiAsset = $release.assets | Where-Object { $_.name -eq $msiName } | Select-Object -First 1
        $shaAsset = $release.assets | Where-Object { $_.name -eq "$msiName.sha256" } | Select-Object -First 1
        if (-not $msiAsset -or -not $shaAsset) { throw "Release $($release.tag_name) has no $msiName with a .sha256 checksum." }

        $installed = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq 'Fibratus' } | Select-Object -First 1
        if ($installed -and $installed.DisplayVersion -eq $version) {
            Write-Status -Level Skip "Fibratus $version (latest) is already installed"
        } else {
            $work = Join-Path $env:TEMP "fibratus-$version-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            New-Item -ItemType Directory -Path $work -Force | Out-Null
            try {
                $msiPath = Join-Path $work $msiName
                $shaPath = "$msiPath.sha256"
                if (-not (Get-FileFromUrl -Url $msiAsset.browser_download_url -OutputPath $msiPath)) { throw "Could not download $msiName" }
                if (-not (Get-FileFromUrl -Url $shaAsset.browser_download_url -OutputPath $shaPath)) { throw "Could not download $msiName.sha256" }

                $expected = ((Get-Content -LiteralPath $shaPath -Raw).Trim() -split '\s+')[0]
                $actual = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash
                if ($actual -ne $expected) { throw "Checksum mismatch for $msiName (expected $expected, got $actual)" }
                $sig = Get-AuthenticodeSignature -LiteralPath $msiPath
                if ($sig.Status -ne 'Valid') { throw "$msiName signature is $($sig.Status), refusing to install" }
                Write-Status -Level Success "Verified $msiName (SHA256 and signature by $($sig.SignerCertificate.GetNameInfo('SimpleName', $false)))"

                $from = if ($installed) { " (upgrading from $($installed.DisplayVersion))" } else { '' }
                Write-Status "Installing Fibratus $version$from"
                $msiLog = Join-Path $env:TEMP "fibratus-$version-msiexec.log"
                $p = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', "`"$msiPath`"", '/qn', '/norestart', '/l*v', "`"$msiLog`"") -Wait -PassThru
                if ($p.ExitCode -notin 0, 3010) { throw "msiexec exited with code $($p.ExitCode); see $msiLog" }
                Write-Status -Level Success "Installed Fibratus $version$(if ($p.ExitCode -eq 3010) { ' (a reboot is pending)' })"
            } finally {
                Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        $svc = Get-CimInstance Win32_Service -Filter "Name='fibratus'"
        if (-not $svc -or $svc.PathName -notmatch '^"?([^"]*fibratus\.exe)') { throw 'The Fibratus service was not found after installation.' }
        $exe = $Matches[1]
        $root = Split-Path (Split-Path $exe -Parent) -Parent

        # ---------------- 2. Remove the old installer's event-stream task ----------------
        # It disabled the service and ran `fibratus run`, which cannot run beside the service.
        if (Get-ScheduledTask -TaskName 'Fibratus Event Stream' -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName 'Fibratus Event Stream' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'Fibratus Event Stream' -Confirm:$false
            Get-Process -Name fibratus -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $svc.ProcessId } | Stop-Process -Force
            Write-Status -Level Success "Removed the old 'Fibratus Event Stream' scheduled task"
        }

        # ---------------- 3. Filament, helper, self-test ----------------
        $filamentDir = Join-Path $root 'Filaments'
        $toolsDir = Join-Path $env:ProgramData 'ccdc-fibratus'   # ccdc_hunt.py expects the helper here
        New-Item -ItemType Directory -Path $filamentDir, $toolsDir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $dataDir 'ccdc_hunt.py') -Destination $filamentDir -Force
        Copy-Item -LiteralPath (Join-Path $dataDir 'ccdc_hunt_respond.ps1'), (Join-Path $dataDir 'test_ccdc_hunt.ps1') -Destination $toolsDir -Force
        Write-Status -Level Success "Installed the ccdc_hunt filament to $filamentDir and its helper to $toolsDir"

        # ---------------- 4. Rules ----------------
        $rulesDir = Join-Path $root 'Rules'
        $macrosDir = Join-Path $rulesDir 'Macros'
        $ruleError = $null
        if ($SkipRules) {
            Write-Status -Level Skip 'CCDC rules not installed (-SkipRules)'
        } else {
            New-Item -ItemType Directory -Path $macrosDir -Force | Out-Null
            # clear the previous copy so rules deleted from the module do not linger
            Remove-Item -Path (Join-Path $rulesDir 'ccdc_*.yml') -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath (Join-Path $rulesDir 'CCDC') -Recurse -Force -ErrorAction SilentlyContinue  # standalone installer's folder, never loaded
            $rules = @(Get-ChildItem -Path (Join-Path $dataDir 'Rules') -Filter '*.yml' -File)
            $rules | Copy-Item -Destination $rulesDir -Force
            Copy-Item -Path (Join-Path $dataDir 'Macros\*.yml') -Destination $macrosDir -Force

            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'   # native stderr must not become a terminating error
            $output = & $exe rules validate 2>&1 | Out-String
            $code = $LASTEXITCODE
            $ErrorActionPreference = $previous
            if ($code -eq 0) {
                Write-Status -Level Success "Installed and validated $($rules.Count) CCDC rules in $rulesDir"
            } else {
                Remove-Item -Path (Join-Path $rulesDir 'ccdc_*.yml'), (Join-Path $macrosDir 'ccdc_*.yml') -Force -ErrorAction SilentlyContinue
                Write-Status -Level Error 'CCDC rules failed validation and were removed; the service keeps the stock rules.'
                Write-Host $output
                $ruleError = 'CCDC rules failed `fibratus rules validate` (output above)'
            }
        }

        # ---------------- 5. Service ----------------
        Set-Service -Name fibratus -StartupType Automatic
        Restart-Service -Name fibratus -Force -ErrorAction Stop
        (Get-Service -Name fibratus).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        Write-Status -Level Success 'Fibratus service is running (rules on, alerts in the Application event log)'

        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $filaments = & $exe list filaments 2>&1 | Out-String
        $ErrorActionPreference = $previous
        if ($filaments -notmatch 'ccdc_hunt') {
            Write-Status -Level Warning 'Fibratus does not list the ccdc_hunt filament; Start-FibratusHunt will not work.'
        }

        if ($ruleError) { throw $ruleError }
    }
}
