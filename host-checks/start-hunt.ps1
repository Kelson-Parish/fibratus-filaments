#Requires -RunAsAdministrator
#Opens the host check in its own window and hunts in this one. Run as administrator.
Stop-Service fibratus
try {
    Start-Process powershell -ArgumentList '-NoExit', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSScriptRoot\check_host.ps1`""
    fibratus run -f hunt  #automatically turns on the hunt fillament while running another powershell script to check things
                          #that fibratus cant.
}
finally {
    Start-Service fibratus    # rules come back on, even after Ctrl+C
    Get-Service fibratus      # Prints the status of fibratus to automatically show that it is running as usual.
}
