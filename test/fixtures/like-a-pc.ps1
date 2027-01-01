<#
  Makes the desktop of a CI machine like the one of an ordinary PC: the person is an administrator whose programs run with
  the rights of a normal user until Windows raises them (UAC), here without a question. The user of the runner has the full
  rights from the start; an app with requireAdministrator does not run that way (its GPU process does not start).

  Only for a machine that is thrown away: sets a password for the current user, changes UAC and restarts the desktop.
  The same script as in the apps (test/e2e/like-a-pc.ps1).
#>
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only on a CI machine' }
$me = $env:USERNAME
Write-Host (whoami /user | Out-String)
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $policy FilterAdministratorToken 1 -Type DWord
Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0 -Type DWord
Set-ItemProperty $policy PromptOnSecureDesktop 0 -Type DWord
$bytes = [byte[]]::new(18); [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$plain = [Convert]::ToBase64String($bytes) + 'aA1!'
Write-Host "::add-mask::$plain"
Set-LocalUser -Name $me -Password (ConvertTo-SecureString $plain -AsPlainText -Force)
$cred = [pscredential]::new("$env:COMPUTERNAME\$me", (ConvertTo-SecureString $plain -AsPlainText -Force))
# The password is random, masked in the log and gone with this machine. (Not through DPAPI: its keys went with the old password.)
$file = Join-Path $env:RUNNER_TEMP 'person.txt'
Set-Content -LiteralPath $file -Value '' -NoNewline
icacls $file /inheritance:r /grant:r "${me}:F" | Out-Null
Set-Content -LiteralPath $file -Value $plain -NoNewline

function Person([string]$file, [string]$arguments) {
  $o = @{ FilePath = $file; Credential = $cred; LoadUserProfile = $true; WorkingDirectory = "$env:SystemRoot\System32"; PassThru = $true }
  if ($arguments) { $o.ArgumentList = $arguments }
  Start-Process @o
}
$info = Join-Path $env:RUNNER_TEMP 'person-groups.txt'
Person 'cmd.exe' "/c whoami /groups > `"$info`"" | Wait-Process -Timeout 30
Write-Host "the person: $((Get-Content $info | Select-String 'Mandatory Label|S-1-5-32-544') -join ' | ')"
Write-Host "the runner: $((whoami /groups | Select-String 'Mandatory Label|S-1-5-32-544') -join ' | ')"

# the desktop belongs to the person: what the installer starts at its end is started by it. Windows would bring back its own one
# (with the full rights of the runner) at once.
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoRestartShell 0 -Type DWord
Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 3
if (Get-Process explorer -ErrorAction SilentlyContinue) { throw 'the old desktop came back' }
Add-Type -Namespace Gc -Name Shell -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetShellWindow(); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr w, out uint p);'
function DesktopOf { $p = 0; [void][Gc.Shell]::GetWindowThreadProcessId([Gc.Shell]::GetShellWindow(), [ref]$p); $p }
foreach ($try in 1..3) {
  $desktop = Person "$env:SystemRoot\explorer.exe" ''
  foreach ($i in 1..20) { Start-Sleep 2; if (DesktopOf) { break } }
  $all = (Get-Process explorer -ErrorAction SilentlyContinue | ForEach-Object Id) -join ', '
  Write-Host "try ${try}: started $($desktop.Id) (ended: $($desktop.HasExited)), explorer: $all, the desktop is of $(DesktopOf)"
  if (DesktopOf) { break }
}
if ((DesktopOf) -ne $desktop.Id) { throw 'the desktop is not of the person' }
