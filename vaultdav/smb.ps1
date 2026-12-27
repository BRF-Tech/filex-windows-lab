# Windows' SMB client on a server of this computer that listens on another port
# than 445 (`net use X: \\127.0.0.1\SHARE /TCPPORT:n`), used by an ordinary
# account: not an administrator, not in the Administrators group, no elevated
# token. This script is run by the runner's administrator; it starts the server
# and the ordinary account's script (smbuser.ps1), and does for it what needs an
# administrator (Ask), so that the two are never mixed up.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Do, [string]$Msi = '')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out, C:\lab\share, C:\lab\smb, C:\lab\ask, C:\lab\work, C:\lab\data, C:\lab\store | Out-Null
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$title = "$((Get-CimInstance Win32_OperatingSystem).Caption) $($v.DisplayVersion) build $($v.CurrentBuild).$($v.UBR)"
$title
$opw = 'Ot' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!7q'
foreach ($u in 'labother', 'labthird') { net user $u $opw /add /y | Out-Null }
'--- the Administrators group'; net localgroup Administrators
icacls C:\lab /grant 'labother:(OI)(CI)M' | Out-Null
Copy-Item "$PSScriptRoot\*.ps1", "$PSScriptRoot\*.py" C:\lab\smb\
$env:LAB_SMB_PW = 'Sm' + [guid]::NewGuid().ToString('N').Substring(0, 14)
$servers = @{}
function Serve([int]$Port, [string]$More = '') {
  $servers[$Port] = Start-Process "$Bin\smbd.exe" "-listen 127.0.0.1:$Port -dir C:\lab\share $More" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\smbd-$Port.stdout" -RedirectStandardError "$Out\smbd-$Port-$([guid]::NewGuid().ToString('N').Substring(0,4)).log"
  Start-Sleep 2
  if ($servers[$Port].HasExited) { "the server on $Port ended" }
}
function Halt([int]$Port) { if ($servers[$Port] -and -not $servers[$Port].HasExited) { Stop-Process -Id $servers[$Port].Id -Force; Start-Sleep 1 } }
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
function Admin([string]$What) {
  switch -Regex ($What) {
    '^connections$' { Get-SmbConnection | Format-List ServerName, ShareName, Dialect, Signed, Encrypted, UserName, Credential | Out-String }
    '^events$' { foreach ($l in 'Connectivity', 'Security') { Get-WinEvent -LogName "Microsoft-Windows-SmbClient/$l" -MaxEvents 6 -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 30810 -and $_.Id -ne 30811 } | ForEach-Object { "$($_.Id) $(($_.Message -replace '\s+', ' '))" } } }
    '^halt (\d+)$' { Halt ([int]$Matches[1]); 'stopped' }
    '^serve (\d+)$' { Serve ([int]$Matches[1]); 'started' }
    '^policy (\w+) (\d|off)$' {
      if ($Matches[2] -eq 'off') { Remove-ItemProperty $policy $Matches[1] -ErrorAction SilentlyContinue } else { [void](New-Item $policy -Force); Set-ItemProperty $policy $Matches[1] ([int]$Matches[2]) -Type DWord }
      "$($Matches[1]): $((Get-ItemProperty $policy -ErrorAction SilentlyContinue).($Matches[1]))"
    }
    '^workstation$' { Restart-Service LanmanWorkstation -Force -WarningAction SilentlyContinue; "LanmanWorkstation: $((Get-Service LanmanWorkstation).Status)" }
    '^scan (.+)$' {
      $dirs = 'C:\Windows\CSC', 'C:\Users\labother\AppData\Local\Temp', 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp', 'C:\Users\labother\AppData\Roaming\LibreOffice'
      # C:\Windows\CSC is closed to administrators too: scanned as SYSTEM.
      $line = "scan -label $($Matches[1] -replace ' ', '-') -needles C:\lab\work\needles.txt $($dirs -join ' ')"
      Remove-Item C:\lab\scan.json -ErrorAction SilentlyContinue
      [void](Register-ScheduledTask -TaskName labscan -Force -User SYSTEM -RunLevel Highest -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument "/c $Bin\labtool.exe $line > C:\lab\scan.json"))
      Start-ScheduledTask labscan; Start-Sleep 2
      foreach ($i in 1..120) { if ((Get-ScheduledTask labscan).State -ne 'Running') { break }; Start-Sleep 1 }
      $r = Get-Content C:\lab\scan.json -Raw | ConvertFrom-Json
      "offline files: service $((Get-Service CscService -ErrorAction SilentlyContinue).Status)"
      $r.files.PSObject.Properties | ForEach-Object { "$(if ($_.Value -lt 0) { 'no such folder' } else { "$($_.Value) files" }): $($_.Name)" }
      foreach ($h in $r.hits) { "FOUND $($h.needle)  $($h.how)  $($h.path)  $($h.size) bytes" }
      if (-not $r.hits.Count) { 'nothing found' }
      $r.unreadable | Select-Object -First 10 | ForEach-Object { "not readable: $_" }
    }
    default { "unknown: $What" }
  }
}
function AsUser([string]$Name, [string]$Script, [string]$Arguments, [int]$Minutes) {
  $cred = [pscredential]::new($Name, (ConvertTo-SecureString $opw -AsPlainText -Force))
  $o = "C:\lab\smb\out-$([guid]::NewGuid().ToString('N')).txt"
  $p = Start-Process pwsh "-NoProfile -ExecutionPolicy Bypass -File $Script -Said $o -Pw $env:LAB_SMB_PW $Arguments" -Credential $cred -WorkingDirectory C:\lab\smb -PassThru -WindowStyle Hidden
  $t = [Diagnostics.Stopwatch]::StartNew()
  while (-not $p.HasExited -and $t.Elapsed.TotalMinutes -lt $Minutes) {
    foreach ($q in Get-ChildItem C:\lab\ask\*.ask -ErrorAction SilentlyContinue) {
      $w = ([IO.File]::ReadAllText($q.FullName)).Trim(); Remove-Item $q.FullName
      $a = try { (Admin $w | Out-String).Trim() } catch { "error: $($_.Exception.Message)" }
      [IO.File]::WriteAllText("$($q.FullName).tmp", $a); Move-Item "$($q.FullName).tmp" ($q.FullName -replace '\.ask$', '.answer')
    }
    Start-Sleep -Milliseconds 200
  }
  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; "did not end in $Minutes minutes" }
  if (Test-Path $o) { Get-Content $o -Raw } else { "no answer (exit $($p.ExitCode))" }
}

Copy-Item "$Bin\labtool.exe" C:\lab\smb\
$before = if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { Get-MpComputerStatus -ErrorAction SilentlyContinue }
"Defender: antivirus $($before.AntivirusEnabled), real time $($before.RealTimeProtectionEnabled)"
if ($Do -eq 'office') {
  $sig = Get-AuthenticodeSignature $Msi
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Document Foundation') { throw 'the installer is not signed by The Document Foundation' }
  $i = Start-Process msiexec "/i `"$Msi`" /qn /norestart" -PassThru -Wait; "msiexec: $($i.ExitCode)"
}
if ($Do -ne 'old') { Serve 4455 "-capture $Out\capture"; Serve 4456 '-slow 180s' }
$text = ''
if ($Do -eq 'connect') {
  icacls C:\lab\smb /grant 'labthird:(OI)(CI)M' | Out-Null
  $text = "#### another ordinary account`n" + (AsUser 'labthird' 'C:\lab\smb\smbuser.ps1' '-Do third' 5) + "`n#### the account the drive is for`n"
}
$text += AsUser 'labother' 'C:\lab\smb\smbuser.ps1' "-Do $Do" 60
$text
if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) { "Defender's detections: $(@(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count)" }
if ($Do -eq 'behave') { "`n--- what the server was asked for the first document"; Get-ChildItem "$Out\capture\*.log" -ErrorAction SilentlyContinue | ForEach-Object { Select-String -Path $_ -Pattern 'word-x|~WR' | Select-Object -First 90 | ForEach-Object Line } }
$servers.Keys | ForEach-Object { Halt $_ }
Remove-Item "$Out\capture\*.pcap" -ErrorAction SilentlyContinue
$text | Set-Content "$Out\$Do.txt"
if ($env:GITHUB_STEP_SUMMARY) { @("### SMB on another port: $Do, $title", '', '```', $text, '```') | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
exit 0
