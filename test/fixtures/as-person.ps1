# as-person.ps1 <exe> [<arguments>] : starts it as a double click of the person would – Windows raises its rights if it asks for that
# (after like-a-pc.ps1; GC_FILE, GC_ARGS)
$ErrorActionPreference = 'Stop'
$password = Get-Content -Raw (Join-Path $env:RUNNER_TEMP 'person.txt') | ConvertTo-SecureString -AsPlainText -Force
$cred = [pscredential]::new("$env:COMPUTERNAME\$env:USERNAME", $password)
Start-Process cmd.exe -ArgumentList "/c start `"`" `"$env:GC_FILE`" $env:GC_ARGS" -Credential $cred -LoadUserProfile -WorkingDirectory "$env:SystemRoot\System32" -WindowStyle Hidden
