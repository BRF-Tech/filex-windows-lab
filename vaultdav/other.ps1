# Run by a second, ordinary account of the runner: what it can learn about the
# address another account's vault is served at, and what it may change in
# Windows' WebDAV client. Windows PowerShell 5.1.
param([string]$Out, [string]$Do, [string]$Port, [string]$Secret = '', [string]$Carrier = '0')
# PowerShell 7 hands its own module path down; 5.1 finds nothing there.
$env:PSModulePath = "$PSHOME\Modules"
$say = New-Object System.Collections.ArrayList
function Say([string]$t) { [void]$say.Add($t) }
function Ask([string]$Method, [string]$Path) {
  try {
    $r = [Net.WebRequest]::Create("http://127.0.0.1:$Port$Path"); $r.Method = $Method; $r.Timeout = 15000
    $a = $r.GetResponse(); $c = [int]$a.StatusCode; $a.Close(); "$c"
  } catch [Net.WebException] { if ($_.Exception.Response) { "$([int]$_.Exception.Response.StatusCode)" } else { $_.Exception.Message } }
}
function Tried([string]$What, [scriptblock]$Body) { try { Say "${What}: $((& $Body | Out-String).Trim())" } catch { Say "${What}: $($_.Exception.GetBaseException().Message)" } }
$reg = 'HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters'
try {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  Say "account: $($id.Name.Split('\')[-1]), administrator: $((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
  switch ($Do) {
    'look' {
      Tried 'the port, from the list of open ports' { if (@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq [int]$Port }).Count) { 'visible' } else { 'not visible' } }
      Say "GET / there: $(Ask GET '/'); OPTIONS /: $(Ask OPTIONS '/'); PROPFIND /: $(Ask PROPFIND '/')"
      Tried 'net use of this account' { cmd /c 'net use 2>&1' }
      Tried 'Z: in this account' { if (Test-Path 'Z:\') { 'there' } else { 'not there' } }
      Tried 'command line of a process of the first account that carries the address' {
        $c = (Get-CimInstance Win32_Process -Filter "ProcessId=$Carrier" -ErrorAction Stop); if (-not $c) { 'the process is not visible' } elseif ($c.CommandLine) { $c.CommandLine } else { 'the process is visible, its command line is empty' }
      }
      Tried 'command lines with 127.0.0.1 in them' { $l = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.CommandLine -match '127\.0\.0\.1' -and $_.ProcessId -ne $PID }); "$($l.Count) $($l.CommandLine -join ' ; ')" }
      Tried 'net view of the server' { cmd /c "net view \\127.0.0.1@$Port 2>&1" }
      Tried 'dir \\127.0.0.1@port\DavWWWRoot' { (Get-ChildItem "\\127.0.0.1@$Port\DavWWWRoot" -ErrorAction Stop).Name }
      Tried 'the WebClient service''s cache folder' { (Get-ChildItem 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp\TfsStore\Tfs_DAV' -ErrorAction Stop).Name }
      Tried 'event logs of the WebDAV client' { @(Get-WinEvent -ListLog '*WebDAV*', '*WebClient*' -ErrorAction Stop | ForEach-Object { "$($_.LogName) enabled=$($_.IsEnabled) records=$($_.RecordCount)" }) }
    }
    'given' {
      Say "GET /<secret>/a.txt: $(Ask GET "/$Secret/a.txt")"
      Tried 'the file through Windows' { [IO.File]::ReadAllText("\\127.0.0.1@$Port\$Secret\a.txt") }
    }
    'limit' {
      Tried 'read the limit' { cmd /c "reg query $reg /v FileSizeLimitInBytes 2>&1" }
      Tried 'raise the limit' { cmd /c "reg add $reg /v FileSizeLimitInBytes /t REG_DWORD /d 4294967295 /f 2>&1" }
      Tried 'the limit now' { cmd /c "reg query $reg /v FileSizeLimitInBytes 2>&1" }
      Tried 'a value of the same name in HKCU' { cmd /c 'reg add HKCU\Software\Microsoft\WebClient\Parameters /v FileSizeLimitInBytes /t REG_DWORD /d 4294967295 /f 2>&1' }
      Tried 'stop the service' { cmd /c 'net stop WebClient 2>&1' }
    }
    'map' {
      Tried 'net use' { cmd /c "net use X: http://127.0.0.1:$Port/$Secret/ /persistent:no 2>&1" }
      Tried 'a file on it' { [IO.File]::ReadAllText('X:\a.txt') }
      Tried 'starting the service by hand' { cmd /c 'net start WebClient 2>&1' }
      cmd /c 'net use X: /delete /y >nul 2>&1'
    }
  }
} catch { Say "ended: $($_.Exception.Message)" }
$say | Set-Content -LiteralPath $Out -Encoding UTF8
