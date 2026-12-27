# Can an ordinary account map a drive from an SMB server on this computer that
# listens on another port than 445 (`net use X: \\127.0.0.1\share /TCPPORT:n`)?
# The server is impacket's smbserver, a laboratory server and nothing filex
# ships: what it does with locks and names is its own, not SMB's.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out, C:\lab\share, C:\lab\smb | Out-Null
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"$((Get-CimInstance Win32_OperatingSystem).Caption) $($v.DisplayVersion) build $($v.CurrentBuild).$($v.UBR)"
'--- net use knows /TCPPORT:'
(net help use 2>&1 | Out-String) -split "`r?`n" | Where-Object { $_ -match 'PORT|QUIC' }
"New-SmbMapping -TcpPort: $((Get-Command New-SmbMapping).Parameters.ContainsKey('TcpPort'))"
'--- the client as installed'
Get-SmbClientConfiguration | Format-List RequireSecuritySignature, EnableSecuritySignature, EnableInsecureGuestLogons, BlockNTLM, EnableAlternativePorts, *Port*, Smb2DialectM* | Out-String

python -m pip install --quiet --disable-pip-version-check impacket 2>&1 | Out-String
python -m pip list 2>$null | Select-String impacket | Out-String
$opw = 'Ot' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!7q'
net user labother $opw /add /y | Out-Null
icacls C:\lab\smb /grant 'labother:(OI)(CI)M' | Out-Null
Copy-Item "$PSScriptRoot\smbuser.ps1" C:\lab\smb\
$other = [pscredential]::new('labother', (ConvertTo-SecureString $opw -AsPlainText -Force))
$env:LAB_SMB_PW = 'Sm' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$srv = @()
foreach ($x in @(4455, 'password'), @(4456, 'guest')) {
  $srv += Start-Process python "`"$PSScriptRoot\smbsrv.py`" $($x[0]) $($x[1]) C:\lab\share" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\smb-$($x[1]).stdout" -RedirectStandardError "$Out\smb-$($x[1]).stderr"
}
Start-Sleep 8
Get-NetTCPConnection -State Listen -LocalPort 445, 4455, 4456 -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess | Out-String

$summary = @("### SMB on another port, $((Get-CimInstance Win32_OperatingSystem).Caption) $($v.DisplayVersion)", '', '```')
function AsOther([string]$Title, [int]$Port, [string]$User, [string]$Pw, [int]$Seconds = 420) {
  $o = "C:\lab\smb\out-$([guid]::NewGuid().ToString('N')).txt"
  $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File C:\lab\smb\smbuser.ps1 -Out $o -Port $Port -User $User -Pw $Pw" -Credential $other -WorkingDirectory C:\lab\smb -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit($Seconds * 1000)) { Stop-Process -Id $p.Id -Force; "did not end in $Seconds s" }
  $t = if (Test-Path $o) { Get-Content $o -Raw } else { "no answer (exit $($p.ExitCode))" }
  "`n== $Title`n$t"
  $script:summary += "== $Title", $t
}
AsOther 'an ordinary account, a user name and a password, Windows as installed' 4455 'lab' $env:LAB_SMB_PW
AsOther 'an ordinary account, guest, Windows as installed' 4456 'nobody' '-'
Set-SmbClientConfiguration -RequireSecuritySignature $false -Force -Confirm:$false
AsOther 'the same with a password after an administrator stopped requiring signatures' 4455 'lab' $env:LAB_SMB_PW
Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force -Confirm:$false
AsOther 'guest after an administrator also allowed insecure guest logons' 4456 'nobody' '-'
'--- the client''s own errors'
foreach ($l in 'Microsoft-Windows-SmbClient/Connectivity', 'Microsoft-Windows-SmbClient/Security') {
  Get-WinEvent -LogName $l -MaxEvents 12 -ErrorAction SilentlyContinue | ForEach-Object { "[$l] $($_.Id) $(($_.Message -replace '\s+', ' '))" }
}
$srv | ForEach-Object { if (-not $_.HasExited) { Stop-Process -Id $_.Id -Force } }
net user labother /delete | Out-Null
foreach ($n in 'password', 'guest') { "--- server log, $n"; Get-Content "$Out\smb-$n.stdout", "$Out\smb-$n.stderr" -ErrorAction SilentlyContinue | Select-Object -First 60 }
$summary += '```'
if ($env:GITHUB_STEP_SUMMARY) { $summary | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
exit 0
