# LibreOffice on a mounted vault (office.py), and the plaintext it leaves.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Msi)
. "$PSScriptRoot\common.ps1"
$sig = Get-AuthenticodeSignature $Msi
"installer: $($sig.Status), $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Document Foundation') { throw 'the installer is not signed by The Document Foundation' }
$i = Start-Process msiexec "/i `"$Msi`" /qn /norestart /l*v `"$Out\msi.log`"" -PassThru -Wait
"msiexec: $($i.ExitCode)"
$prog = 'C:\Program Files\LibreOffice\program'
if (-not (Test-Path "$prog\soffice.exe")) { throw 'LibreOffice is not installed' }
(Get-Item "$prog\soffice.bin").VersionInfo.ProductVersion

$env:LAB_TAG = [guid]::NewGuid().ToString('N')
$dirs = @('C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp', [IO.Path]::GetTempPath().TrimEnd('\'), "$env:APPDATA\LibreOffice")
$needles = "$work\needles.txt"
function Look([string]$When) {
  $r = & "$Bin\labtool.exe" scan -label $When -needles $needles @dirs | ConvertFrom-Json
  "`n== $When  (at $($r.at))"
  foreach ($h in $r.hits) { "   FOUND $($h.how)  $($h.path)  $($h.size) bytes, written $($h.mtime)" }
  if (-not $r.hits.Count) { '   nothing found' }
  $r.unreadable | Select-Object -First 10 | ForEach-Object { "   not readable: $_" }
}
try {
  $env:LAB_TAG | Set-Content $needles -Encoding utf8NoBOM
  StartLab
  StartMount
  # LibreOffice knows a drive that is a WebDAV folder and speaks to the server
  # itself, past the WebClient service (its name is in the log's `agent`). W: is
  # the same folder behind `subst`, where it does not see that: there Windows'
  # client does the work.
  subst W: Y:\
  foreach ($drv in 'Y:', 'W:') {
    "`n######## $drv"
    $env:LAB_STEM = "libre$($drv[0])"  # the lock a killed LibreOffice leaves stays for 3 minutes
    [void](Invoke-WebRequest "http://127.0.0.1:18091/__mark?name=$([uri]::EscapeDataString("#### through $drv"))")
    $so = Start-Process "$prog\soffice.exe" '--norestore --nologo --nofirststartwizard --nodefault --accept="socket,host=127.0.0.1,port=2002;urp;"' -PassThru
    $ErrorActionPreference = 'Continue'
    & "$prog\python.exe" "$PSScriptRoot\office.py" $drv $addr "$Bin\labtool.exe" $needles @dirs 2>&1 | Tee-Object "$Out\office.log" -Append
    "office.py exited $LASTEXITCODE"
    $ErrorActionPreference = 'Stop'
    Get-Process soffice, soffice.bin -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 5
    Look "$drv LibreOffice ended by force with a changed document open"
  }
  "`n== who asked"
  Requests 0 | Where-Object agent | Group-Object { "$($_.agent.Split(' ')[0]) $($_.method)" } | ForEach-Object { "   $($_.Count) $($_.Name)" }
  subst W: /d
  "`n== every request"
  ShowRequests @(Requests 0)
  StopMount
  Look 'the mount ended'
  Restart-Service WebClient -Force; Start-Sleep 5
  Look 'the WebClient service restarted'
  CheckVault
} finally {
  EndLab
  $rq = @(Requests 0); $sum = @('### LibreOffice on a mounted vault', '', '```'); $sum += Get-Content "$Out\office.log" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch 'SCAN' }; $sum += '```', '', '| phase | requests |', '|---|---|'
  $phase = ''; $list = @()
  foreach ($r in $rq) {
    if ($r.method -eq 'MARK') { if ($phase) { $sum += "| $phase | $($list -join ', ') |" }; $phase = $r.path; $list = @() }
    elseif ($phase -and $r.method -notin 'OPTIONS', 'PROPFIND') { $list += "$($r.method) $($r.status) $($r.path)" }
  }
  if ($phase) { $sum += "| $phase | $($list -join ', ') |" }
  if ($env:GITHUB_STEP_SUMMARY) { $sum | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
}
exit 0
