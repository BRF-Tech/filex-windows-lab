# What the three measurements share: a real `filex serve` with one vault, a real
# `filex vault mount Z: --debug` (the drive filex maps itself), and the same
# mount a second time as Y: through a proxy that logs every WebDAV request.
# Dot-sourced; $Bin and $Out are the caller's. Accounts and passwords are made
# up here and end with the runner.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$lab = 'C:\lab'                      # not under %TEMP%, which is searched for plaintext
$data = "$lab\data"; $store = "$lab\store"; $work = "$lab\work"
New-Item -ItemType Directory -Force $data, $store, $work | Out-Null
$log = Join-Path $Out 'requests.jsonl'
$mountLog = Join-Path $Out 'vault-mount.log'
$params = 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters'
$results = [System.Collections.Generic.List[object]]::new()
$expected = @{}                      # name in the vault -> sha256 of what was last saved
$procs = [System.Collections.Generic.List[object]]::new()
$http = [Net.Http.HttpClient]::new(); $http.Timeout = [TimeSpan]::FromMinutes(5)

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
// PowerShell does not tell names apart by case: a method must not be called
// what a constant is.
public static class W32 {
  public const uint READ = 0x80000000, WRITE = 0x40000000, DELETE = 0x00010000;
  public const uint CREATE_NEW = 1, CREATE_ALWAYS = 2, OPEN_EXISTING = 3;
  public const uint DELETE_ON_CLOSE = 0x04000000, NORMAL = 0x80, HIDDEN = 0x2;
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32", SetLastError = true)] static extern bool FlushFileBuffers(IntPtr h);
  [DllImport("kernel32", SetLastError = true)] static extern bool WriteFile(IntPtr h, byte[] b, int n, out int w, IntPtr o);
  [DllImport("kernel32", SetLastError = true)] static extern bool ReadFile(IntPtr h, byte[] b, int n, out int r, IntPtr o);
  [DllImport("kernel32", SetLastError = true)] static extern bool SetFilePointerEx(IntPtr h, long d, IntPtr n, uint m);
  [DllImport("kernel32", SetLastError = true)] static extern bool SetEndOfFile(IntPtr h);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool DeleteFileW(string n);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileExW(string a, string b, uint f);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool ReplaceFileW(string a, string b, string c, uint f, IntPtr x, IntPtr y);
  static void Check(bool ok, string what) {
    int e = Marshal.GetLastWin32Error();
    if (!ok) throw new Win32Exception(e, what + ": error " + e + ": " + new Win32Exception(e).Message);
  }
  public static IntPtr Open(string n, uint access, uint share, uint disp, uint flags) {
    IntPtr h = CreateFileW(n, access, share, IntPtr.Zero, disp, flags, IntPtr.Zero);
    Check(h != new IntPtr(-1), "CreateFile " + n);
    return h;
  }
  public static void Put(IntPtr h, byte[] b) { int w; Check(WriteFile(h, b, b.Length, out w, IntPtr.Zero), "WriteFile"); }
  public static byte[] Take(IntPtr h, int n) {
    byte[] b = new byte[n]; int r; Check(ReadFile(h, b, n, out r, IntPtr.Zero), "ReadFile"); Array.Resize(ref b, r); return b;
  }
  public static void Rewind(IntPtr h) { Check(SetFilePointerEx(h, 0, IntPtr.Zero, 0), "SetFilePointerEx"); }
  public static void Cut(IntPtr h) { Check(SetEndOfFile(h), "SetEndOfFile"); }
  public static void Flush(IntPtr h) { Check(FlushFileBuffers(h), "FlushFileBuffers"); }
  public static void Close(IntPtr h) { Check(CloseHandle(h), "CloseHandle"); }
  public static void Remove(string n) { Check(DeleteFileW(n), "DeleteFile " + n); }
  public static void Move(string a, string b, uint f) { Check(MoveFileExW(a, b, f), "MoveFileEx " + a + " -> " + b); }
  public static void Replace(string a, string b, string c) { Check(ReplaceFileW(a, b, c, 0, IntPtr.Zero, IntPtr.Zero), "ReplaceFile " + a); }
}
'@
$rw = [W32]::READ -bor [W32]::WRITE

function Sha([byte[]]$b) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLower() }
function Bytes([string]$s) { , [Text.Encoding]::UTF8.GetBytes($s) }
function RandomBytes([long]$n) { $b = [byte[]]::new($n); [Security.Cryptography.RandomNumberGenerator]::Fill($b); , $b }

function ServiceState {
  $s = Get-Service WebClient -ErrorAction SilentlyContinue
  if (-not $s) { return 'no WebClient service' }
  "$($s.Status), start $($s.StartType)"
}

# ---- the mount's own address, asked without Windows' WebDAV client ----------
function Url([string]$Name) { $script:addr + (($Name -split '/' | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/') }
function Dav([string]$Method, [string]$Name, [byte[]]$Body, [hashtable]$Headers = @{}) {
  $rq = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), (Url $Name))
  if ($null -ne $Body) { $rq.Content = [Net.Http.ByteArrayContent]::new($Body) }
  foreach ($k in $Headers.Keys) { [void]$rq.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) }
  $a = $http.SendAsync($rq).GetAwaiter().GetResult()
  [pscustomobject]@{ status = [int]$a.StatusCode; body = $a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult() }
}
function PutDirect([string]$Name, [byte[]]$Body) {
  $a = Dav PUT $Name $Body
  if ($a.status -notin 200, 201, 204) { throw "PUT $Name past Windows: $($a.status) $([Text.Encoding]::UTF8.GetString($a.body))" }
}
# What the mount holds, waited for at most $Seconds: Windows sends some requests
# after the call has returned.
function HoldsWithin([string]$Name, [string]$Sum, [int]$Seconds = 15) {
  $t = [Diagnostics.Stopwatch]::StartNew(); $got = ''
  do {
    $a = Dav GET $Name $null
    $got = if ($a.status -eq 200) { Sha $a.body } else { "status $($a.status)" }
    if ($got -eq $Sum) { return $t.ElapsedMilliseconds }
    Start-Sleep -Milliseconds 100
  } while ($t.Elapsed.TotalSeconds -lt $Seconds)
  throw "the mount does not hold what was saved as $Name after $Seconds s: $got ($($a.body.Length) bytes)"
}

# ---- the log ----------------------------------------------------------------
function Requests([int]$From) {
  if (-not (Test-Path $log)) { return @() }
  $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
  try { $text = [IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
  @($text -split "`n" | Where-Object { $_.StartsWith('{') } | Select-Object -Skip $From | ForEach-Object { $_ | ConvertFrom-Json })
}
function ShowRequests($rq) {
  $rq | Where-Object { $_.method -ne 'OPTIONS' } | ForEach-Object {
    $x = @("len=$($_.length)", "answered=$($_.answered)", "$($_.ms)ms")
    foreach ($k in 'depth', 'overwrite', 'destination', 'timeout', 'if', 'lock_token', 'granted') { if ($_.$k) { $x += "$k=$($_.$k)" } }
    '    {0} {1,-9} {2} {3}  {4}' -f $_.at, $_.method, $_.status, $_.path, ($x -join ' ')
  }
}
function Count($rq, [string]$m) { @($rq | Where-Object { $_.method -eq $m }).Count }
# One measurement. A refusal is a result, not a failure of the run.
function Step([string]$Name, [scriptblock]$Body, [switch]$Quiet) {
  $from = @(Requests 0).Count; $t = [Diagnostics.Stopwatch]::StartNew(); $err = ''
  try { $detail = (& $Body | Out-String).Trim() } catch { $detail = ''; $err = $_.Exception.GetBaseException().Message }
  $sec = [math]::Round($t.Elapsed.TotalSeconds, 1)
  Start-Sleep -Seconds 3
  $rq = @(Requests $from)
  $word = if ($err) { 'ERROR' } else { 'OK' }
  "`n== $word  $Name ($sec s)"
  if ($detail) { $detail -split "`n" | ForEach-Object { "   $_" } }
  if ($err) { "   $err" }
  $sum = ($rq | Group-Object method | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
  "   requests: $sum"
  if (-not $Quiet) { ShowRequests $rq }
  $results.Add([pscustomobject]@{ name = $Name; result = $word; detail = $detail; error = $err; seconds = $sec; requests = $sum })
}

# ---- the server, the vault, the mount ---------------------------------------
# The server, started (again) with the same settings; each start has its own log.
function Serve {
  $script:serves++
  $n = if ($serves -gt 1) { "$serves" } else { '' }
  foreach ($k in $serverEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $serverEnv[$k]) }
  $serve = Start-Process "$Bin\filex.exe" 'serve' -PassThru -NoNewWindow -RedirectStandardOutput "$Out\server$n.stdout" -RedirectStandardError "$Out\server$n.stderr"
  foreach ($k in $serverEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $null) }
  $procs.Add($serve); $script:serve = $serve
  $up = $false
  foreach ($i in 1..90) {
    if ($serve.HasExited) { throw 'filex serve ended; see server.stderr' }
    try { $up = (Invoke-WebRequest 'http://127.0.0.1:18080/healthz' -TimeoutSec 5 -SkipHttpErrorCheck).StatusCode -eq 200 } catch { $up = $false }
    if ($up) { break }; Start-Sleep 1
  }
  if (-not $up) { throw 'no /healthz 200 within 90 s' }
}
function StartLab {
  $script:pw = 'Wd' + [guid]::NewGuid().ToString('N') + '9z'
  $script:vaultPw = 'Va' + [guid]::NewGuid().ToString('N') + '7q'
  $e = @{
    FILEX_DATA_DIR = $data; FILEX_LISTEN = '127.0.0.1:18080'; FILEX_PUBLIC_URL = 'http://127.0.0.1:18080'
    FILEX_ADMIN_EMAIL = 'admin@example.com'; FILEX_ADMIN_PASSWORD = $pw; FILEX_E2E_VAULT = '1'
    FILEX_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    FILEX_DEFAULT_STORAGE_DRIVER = 'local'; FILEX_DEFAULT_STORAGE_NAME = 'docs'; FILEX_DEFAULT_STORAGE_PATH = $store
  }
  $script:serverEnv = $e; $script:serves = 0
  Serve
  $script:s = $null
  $login = Invoke-RestMethod 'http://127.0.0.1:18080/api/auth/login' -Method Post -ContentType 'application/json' -SessionVariable ws -Body (@{ email = 'admin@example.com'; password = $pw } | ConvertTo-Json)
  $env:FILEX_URL = 'http://127.0.0.1:18080'; $env:FILEX_TOKEN = $login.token
  $env:LAB_SECRET = $vaultPw
  & "$Bin\mkvault.exe" 'docs://Vault' | Set-Content "$work\vault.json" -Encoding utf8NoBOM
  if ($LASTEXITCODE) { throw 'mkvault failed' }
  $made = Invoke-RestMethod 'http://127.0.0.1:18080/api/files/e2e/vault/create' -Method Post -ContentType 'application/json' -InFile "$work\vault.json" -Headers @{ Authorization = "Bearer $($login.token)" }
  "vault made: generation $($made.generation)"
  $env:LAB_SECRET = $null
}
function StartMount {
  Remove-Item "$work\stop-mount" -ErrorAction SilentlyContinue
  $before = ServiceState
  $env:LAB_SECRET = $vaultPw
  $skip = if (Test-Path $mountLog) { @(Get-Content $mountLog).Count } else { 0 }
  $m = Start-Process "$Bin\labtool.exe" "run -log `"$mountLog`" -stop $work\stop-mount $Bin\filex.exe vault mount docs://Vault Z: --debug --password-stdin" -PassThru -NoNewWindow
  $env:LAB_SECRET = $null
  $procs.Add($m); $script:mount = $m
  $text = ''
  foreach ($i in 1..120) {
    $text = if (Test-Path $mountLog) { (Get-Content $mountLog | Select-Object -Skip $skip) -join "`n" } else { '' }
    if ($text -match 'Mounted at|did not mount it|\[ended') { break }
    Start-Sleep -Milliseconds 500
  }
  $text
  if ($text -notmatch 'http://127\.0\.0\.1:(\d+)/([0-9a-f]+)/') { throw 'the mount gave no address' }
  $script:addr = $Matches[0]; $script:port = $Matches[1]; $script:secret = $Matches[2]
  "WebClient before the mount: $before; after: $(ServiceState)"
  if ($text -notmatch 'Mounted at') { throw 'Windows did not map Z:' }
  $p = Start-Process "$Bin\labtool.exe" "proxy -listen 127.0.0.1:18091 -target http://127.0.0.1:$port -out `"$log`"" -PassThru -NoNewWindow -RedirectStandardError "$Out\proxy.stderr"
  $procs.Add($p); $script:proxy = $p
  Start-Sleep 2
  net use Y: "http://127.0.0.1:18091/$secret/" /persistent:no
  if ($LASTEXITCODE) { throw "net use Y: exited $LASTEXITCODE" }
}
function StopMount {
  net use Y: /delete /y 2>&1 | Out-String
  New-Item -ItemType File -Force "$work\stop-mount" | Out-Null
  if (-not $mount.WaitForExit(120000)) { 'the mount did not end in 120 s' }
  if (-not $proxy.HasExited) { Stop-Process -Id $proxy.Id -Force }
  (Get-Content $mountLog -Tail 6) -join "`n"
}
# The vault as another computer reads it: `filex decrypt`, straight from the server.
function CheckVault {
  $env:LAB_SECRET = $vaultPw
  & "$Bin\labtool.exe" run -log "$Out\decrypt.log" -stop "$work\never" "$Bin\filex.exe" decrypt docs://Vault -o "$work\decrypted" --password-stdin
  $env:LAB_SECRET = $null
  foreach ($n in ($expected.Keys | Sort-Object)) {
    $f = Join-Path "$work\decrypted" ($n -replace '/', '\')
    $got = if (Test-Path -LiteralPath $f) { Sha ([IO.File]::ReadAllBytes($f)) } else { 'missing' }
    "$(if ($got -eq $expected[$n]) { 'same' } else { "DIFFERENT ($got)" })  $n"
  }
  if (-not $expected.Count) { Get-ChildItem "$work\decrypted" -Recurse -File | ForEach-Object { "$((Sha ([IO.File]::ReadAllBytes($_.FullName))).Substring(0, 12))  $($_.Name)" } }
  $extra = @(Get-ChildItem "$work\decrypted" -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object Name -Match '^~|\.tmp$|^[0-9A-F]{8}$' | ForEach-Object Name)
  "temporary files left in the vault: $($extra.Count) $($extra -join ', ')"
}
function EndLab {
  foreach ($d in 'Y:', 'Z:') { net use $d /delete /y 2>&1 | Out-Null }
  foreach ($p in $procs) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
  Get-Process filex, labtool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
function Report([string]$Title) {
  $results | ConvertTo-Json -Depth 5 | Set-Content "$Out\results.json"
  $sum = @("### $Title", '', "$([Runtime.InteropServices.RuntimeInformation]::OSDescription) $([Runtime.InteropServices.RuntimeInformation]::OSArchitecture), filex $env:FILEX_RELEASE", '', '| | step | s | what was measured | requests |', '|---|---|---|---|---|')
  foreach ($r in $results) { $sum += "| $($r.result) | $($r.name) | $($r.seconds) | $((("$($r.detail)`n$($r.error)").Trim() -replace '\|', '/' -replace "`r?`n", '<br>')) | $($r.requests) |" }
  if ($env:GITHUB_STEP_SUMMARY) { $sum | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
}

# ---- documents ----------------------------------------------------------------
# A small, whole .docx: the sentence in word/document.xml, and random bytes so
# that it is as large as a document with a picture.
Add-Type -AssemblyName System.IO.Compression
function Docx([string]$Sentence, [int]$KB = 300) {
  $ms = [IO.MemoryStream]::new()
  $z = [IO.Compression.ZipArchive]::new($ms, 'Create', $true)
  $parts = [ordered]@{
    '[Content_Types].xml' = Bytes '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    '_rels/.rels'         = Bytes '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    'word/document.xml'   = Bytes "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?><w:document xmlns:w=`"http://schemas.openxmlformats.org/wordprocessingml/2006/main`"><w:body><w:p><w:r><w:t>$Sentence</w:t></w:r></w:p></w:body></w:document>"
    'word/media/a.png'    = RandomBytes ($KB * 1024)
  }
  foreach ($n in $parts.Keys) { $s1 = $z.CreateEntry($n).Open(); $s1.Write($parts[$n], 0, $parts[$n].Length); $s1.Dispose() }
  $z.Dispose()
  , $ms.ToArray()
}

# One document, opened and saved $Times times. Between saves the document stays
# open for writing, as Word, Excel and PowerPoint keep it.
function OfficeSaves([string]$Drive, [string]$Name, [string]$How, [int]$Times = 5, [int]$KB = 300) {
  $d = "$Drive\$Name"; $lk = "$Drive\~`$$($Name.Substring(2))"
  PutDirect $Name (Docx "$Name, as it was" $KB)
  [void](Get-Item -LiteralPath $d)
  $own = [W32]::Open($lk, ($rw -bor [W32]::DELETE), 1, [W32]::CREATE_NEW, ([W32]::HIDDEN -bor [W32]::DELETE_ON_CLOSE))
  [W32]::Put($own, [byte[]]::new(162)); [W32]::Flush($own)
  $h = [W32]::Open($d, $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
  $first = [W32]::Take($h, 4); if ($first[0] -ne 0x50) { throw 'the document does not start with PK' }
  $ok = 0; $said = @()
  try {
    foreach ($k in 1..$Times) {
      $b = Docx "$Name, save $k" $KB
      $t = [Diagnostics.Stopwatch]::StartNew()
      try {
        if ($How -eq 'in place') {
          [W32]::Rewind($h); [W32]::Cut($h)
          [W32]::Put($h, $b); [W32]::Flush($h)
        } else {
          $n = if ($How -eq 'renames') { "$Drive\~WRD{0:d4}.tmp" -f $k } else { "$Drive\{0:X8}" -f (0xA1B20000L + $k) }
          $o = if ($How -eq 'renames') { "$Drive\~WRL{0:d4}.tmp" -f $k } else { "$Drive\{0:X8}.tmp" -f (0xC3D40000L + $k) }
          $w = [W32]::Open($n, $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL)
          [W32]::Put($w, $b); [W32]::Flush($w); [W32]::Close($w)
          [W32]::Close($h); $h = [IntPtr]::Zero
          if ($How -eq 'renames') { [W32]::Move($d, $o, 0); [W32]::Move($n, $d, 0); [W32]::Remove($o) }
          else { [W32]::Replace($d, $n, $o); [W32]::Remove($o) }
          $h = [W32]::Open($d, $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
        }
        $call = $t.ElapsedMilliseconds
        $late = HoldsWithin $Name (Sha $b)
        $expected[$Name] = Sha $b
        $ok++; $said += "save ${k}: whole, calls $call ms, in the mount $late ms later"
      } catch {
        $said += "save ${k}: $($_.Exception.GetBaseException().Message)"
        if ($h -eq [IntPtr]::Zero) { $h = [W32]::Open($d, $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL) }
      }
      Start-Sleep -Milliseconds 700
    }
  } finally { if ($h -ne [IntPtr]::Zero) { [W32]::Close($h) }; [W32]::Close($own) }
  Start-Sleep 2
  $again = Sha ([IO.File]::ReadAllBytes($d))
  $said + "$ok of $Times saves whole; opened again through the drive: $(if ($again -eq $expected[$Name]) { 'the last save' } else { 'NOT the last save' })"
  "owner file after closing: $((Dav HEAD (Split-Path $lk -Leaf) $null).status)"
}

# Reads $Path every half second until it is $Sum.
function SeenAfter([string]$Path, [string]$Sum, [int]$Seconds = 150) {
  $t = [Diagnostics.Stopwatch]::StartNew(); $n = 0
  do {
    $n++
    $got = try { Sha ([IO.File]::ReadAllBytes($Path)) } catch { $_.Exception.GetBaseException().Message }
    if ($got -eq $Sum) { return "$([math]::Round($t.Elapsed.TotalSeconds, 1)) s (reading no. $n)" }
    Start-Sleep -Milliseconds 500
  } while ($t.Elapsed.TotalSeconds -lt $Seconds)
  "NOT within $Seconds s; the last answer: $got"
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Zones {
  [ComImport, Guid("79EAC9EE-BAF9-11CE-8C82-00AA004BA90B"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface ISecurityManager {
    [PreserveSig] int SetSecuritySite(IntPtr s);
    [PreserveSig] int GetSecuritySite(out IntPtr s);
    [PreserveSig] int MapUrlToZone([MarshalAs(UnmanagedType.LPWStr)] string url, out uint zone, uint flags);
  }
  [DllImport("urlmon")] static extern int CoInternetCreateSecurityManager(IntPtr sp, [MarshalAs(UnmanagedType.IUnknown)] out object m, uint r);
  public static string Of(string url) {
    object o; int hr = CoInternetCreateSecurityManager(IntPtr.Zero, out o, 0);
    if (hr != 0) return "no security manager: 0x" + hr.ToString("x");
    uint z; hr = ((ISecurityManager)o).MapUrlToZone(url, out z, 0);
    string[] n = { "0 this computer", "1 local intranet", "2 trusted sites", "3 internet", "4 restricted" };
    return hr != 0 ? "0x" + hr.ToString("x") : z < 5 ? n[z] : z.ToString();
  }
}
'@
