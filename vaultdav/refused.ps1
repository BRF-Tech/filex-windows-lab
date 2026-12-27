# Refused saves: what a program is told, and what is in the document afterwards,
# when a published filex does not take a save. No proxy is in between: the drive
# is the server's own /dav (W:) or `filex vault mount` (Z:), and the requests are
# read from the server's access log.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Part)
. "$PSScriptRoot\common.ps1"
Add-Type -Namespace Lab -Name Proc -MemberDefinition @'
[DllImport("ntdll")] public static extern int NtSuspendProcess(IntPtr h);
[DllImport("ntdll")] public static extern int NtResumeProcess(IntPtr h);
'@
$base = 'http://127.0.0.1:18080'
function J($o) { ConvertTo-Json $o -Depth 8 -Compress }

# ---- two accounts: the administrator, and alice, whose drive it is -----------
function Api([string]$Method, [string]$Path, $Body, [string]$Token = $adminToken) {
  $a = @{ Uri = "$base$Path"; Method = $Method; Headers = @{ Authorization = "Bearer $Token" }; SkipHttpErrorCheck = $true; StatusCodeVariable = 'code'; TimeoutSec = 60 }
  if ($null -ne $Body) { $a.Body = if ($Body -is [string]) { $Body } else { J $Body }; $a.ContentType = 'application/json' }
  $r = Invoke-RestMethod @a
  if ($code -ge 300) { throw "$Method $Path -> $code $(J $r)" }
  $r
}
function As([string]$Who, [string]$Method, [string]$Path, [byte[]]$Body, [hashtable]$Headers = @{}) {
  $rq = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), "$base/dav/$((($Path -split '/') | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/')")
  $cred = if ($Who -eq 'admin') { "admin@example.com:$pw" } else { "alice@example.com:$alicePw" }
  [void]$rq.Headers.TryAddWithoutValidation('Authorization', 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($cred)))
  if ($null -ne $Body) { $rq.Content = [Net.Http.ByteArrayContent]::new($Body) }
  foreach ($k in $Headers.Keys) { [void]$rq.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) }
  $a = $http.SendAsync($rq).GetAwaiter().GetResult()
  $lt = $a.Headers.NonValidated['Lock-Token']
  [pscustomobject]@{ status = [int]$a.StatusCode; body = $a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult(); token = "$lt"; etag = "$($a.Headers.NonValidated['ETag'])"; modified = "$($a.Content.Headers.NonValidated['Last-Modified'])" }
}
function Must($a) { if ($a.status -notin 200, 201, 204, 207) { throw "$($a.status) $([Text.Encoding]::UTF8.GetString($a.body))" } }
$lockBody = Bytes '<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>somebody</D:href></D:owner></D:lockinfo>'

function StartTwo {
  $env:FILEX_LOG_FORMAT = 'json'
  StartLab
  $script:adminToken = $env:FILEX_TOKEN
  $script:alicePw = 'Al' + [guid]::NewGuid().ToString('N') + '3x'
  $u = Api POST '/api/admin/users' @{ email = 'alice@example.com'; password = $alicePw; display_name = 'Alice'; role = 'user' }
  $script:alice = if ($u.id) { $u.id } else { $u.user.id }
  $script:docs = @(Api GET '/api/admin/storages/')[0]
  if ($docs.storage) { $script:docs = $docs.storage }
  $script:docsId = [int64]$docs.id
  [void](Api PATCH "/api/admin/storages/$docsId" @{ rbac_enabled = $true })
  [void](Api POST '/api/files/permissions' @{ path = 'docs://'; user_id = $alice; level = 'editor' })
  $script:aliceToken = (Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body (J @{ email = 'alice@example.com'; password = $alicePw })).token
  "alice is account $alice, the storage is $docsId"
}

# ---- what may refuse a save ---------------------------------------------------
function Quota([int64]$Free) { # -1: none
  $q = 0
  if ($Free -ge 0) { [void](Api POST "/api/admin/users/$alice/quota/recompute" @{}); $q = (Api GET "/api/admin/users/$alice/quota").used_bytes + $Free }
  [void](Api POST "/api/admin/users/$alice/quota" @{ quota_bytes = [int64]$q })
}
function Except([hashtable]$o) { [void](Api PUT "/api/admin/users/$alice/exceptions" @{ overrides = $o }) }
function Level([string]$l) { [void](Api POST '/api/files/permissions' @{ path = 'docs://'; user_id = $alice; level = $l }) }
function Rule([hashtable]$Settings) {
  if (-not $script:userPerms) { $b = Api GET '/api/admin/roles/builtin?role=user'; $script:userPerms = @($b.permissions | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.key } }) }
  $r = Api POST '/api/admin/roles' @{ name = "r$([guid]::NewGuid().ToString('N').Substring(0, 6))"; enabled = $true; permissions = $userPerms; settings = $Settings }
  [void](Api PUT "/api/admin/users/$alice/roles" @{ role_id = $r.id })
}
function NoRule { [void](Api PUT "/api/admin/users/$alice/roles" @{ role = 'user' }) }
function ReadOnly([bool]$on) { [void](Api PATCH "/api/admin/storages/$docsId" @{ read_only = $on }) }
$cases = [ordered]@{
  'quota full'                     = @{ on = { Quota 10000 }; off = { Quota -1 } }
  'read-only storage'              = @{ on = { ReadOnly $true }; off = { ReadOnly $false } }
  'viewer only'                    = @{ on = { Level 'viewer' }; off = { Level 'editor' } }
  'may not change files'           = @{ on = { Except @{ 'files.modify' = 'deny' } }; off = { Except @{} } }
  'may not add files'              = @{ on = { Except @{ 'files.create' = 'deny' } }; off = { Except @{} } }
  'may not delete'                 = @{ on = { Except @{ 'files.delete' = 'deny' } }; off = { Except @{} } }
  'may not rename'                 = @{ on = { Except @{ 'files.rename' = 'deny' } }; off = { Except @{} } }
  'locked by somebody else'        = @{ on = { $a = As admin LOCK $script:docPath $lockBody @{ Timeout = 'Second-3600'; Depth = '0' }; Must $a; $script:lockToken = $a.token }; off = { [void](As admin UNLOCK $script:docPath $null @{ 'Lock-Token' = $script:lockToken }) } }
  'largest file 50000 bytes'       = @{ on = { Rule @{ max_upload_bytes = 50000 } }; off = { NoRule } }
  'extension docx blocked'         = @{ on = { Rule @{ blocked_extensions = @('docx') } }; off = { NoRule } }
  'extension tmp blocked'          = @{ on = { Rule @{ blocked_extensions = @('tmp') } }; off = { NoRule } }
}

# ---- the requests, from the server's own log ---------------------------------
function ServerLines {
  Get-ChildItem $Out -Filter 'server*.std*' | Sort-Object CreationTimeUtc, Name | ForEach-Object {
    $fs = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite')
    try { $t = [IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
    $t -split "`n" | Where-Object { $_ -match '"msg":"http"' -and $_ -match '/dav/' }
  }
}
function Seen([int]$From, [string]$Only) {
  $l = @(ServerLines | Select-Object -Skip $From | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.user_id -eq $alice -and $_.method -notin 'OPTIONS', 'PROPFIND' -and $_.path -like "*$Only*" })
  ($l | ForEach-Object { "$($_.method) $(Split-Path $_.path -Leaf) $($_.status)" }) -join ' | '
}

# ---- a save, as a program makes it ---------------------------------------------
# Every call is made and its answer kept; the first error ends the save, and a
# rename that failed is taken back, as Word does.
function Try1([string]$What, [scriptblock]$b) {
  if ($script:stop) { return }
  try { & $b; $script:calls += $What } catch { $script:stop = $true; $script:calls += "$What -> $($_.Exception.GetBaseException().Message -replace 'CreateFile \S+|MoveFileEx .*?: |DeleteFile \S+?: |ReplaceFile \S+?: ', '')" }
}
function Save([string]$How, [string]$Dir, [string]$Doc, [byte[]]$New, [scriptblock]$While, [scriptblock]$BeforeClose, [scriptblock]$AfterClose) {
  $script:stop = $false; $script:calls = @(); $script:h = [IntPtr]::Zero
  $d = "$Dir\$Doc"; $n = "$Dir\~WRD0001.tmp"; $o = "$Dir\~WRL0001.tmp"
  if ($How -eq 'copy') {
    [IO.File]::WriteAllBytes("$work\src.bin", $New)
    if ($BeforeClose) { & $BeforeClose }
    $r = cmd /c "copy /y $work\src.bin $d 2>&1"; $c = $LASTEXITCODE
    if ($AfterClose) { & $AfterClose }
    $script:stop = $c -ne 0; $script:calls += "cmd copy exit $c $(($r | Out-String).Trim() -replace '\s+', ' ')"; return
  }
  Try1 'open for writing' { $script:h = [W32]::Open($d, $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL) }
  if ($h -eq [IntPtr]::Zero -and $How -ne 'in place') {
    $script:stop = $false; $script:calls += '(a program that goes on all the same)'
  }
  if ($While) { & $While }
  if ($How -eq 'in place') {
    Try1 'set length 0' { [W32]::Rewind($h); [W32]::Cut($h) }
    Try1 'write' { [W32]::Put($h, $New) }
    Try1 'flush' { [W32]::Flush($h) }
    if ($BeforeClose) { & $BeforeClose }
    if ($h -ne [IntPtr]::Zero) { try { [W32]::Close($h); $script:calls += 'close' } catch { $script:calls += "close -> $($_.Exception.GetBaseException().Message)"; $script:stop = $true } }
    if ($AfterClose) { & $AfterClose }
    return
  }
  $w = [IntPtr]::Zero
  Try1 'create the new file' { $script:w = [W32]::Open($n, $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL) }
  $w = $script:w
  Try1 'write' { [W32]::Put($script:w, $New) }
  Try1 'flush' { [W32]::Flush($script:w) }
  if ($BeforeClose) { & $BeforeClose }
  if (-not $stop) { Try1 'close' { [W32]::Close($script:w) } }
  if ($h -ne [IntPtr]::Zero) { try { [W32]::Close($h) } catch { $script:calls += "close the document -> $($_.Exception.GetBaseException().Message)" } }
  if ($AfterClose) { & $AfterClose }
  if ($How -eq 'renames') {
    Try1 'document to old name' { [W32]::Move($d, $o, 0) }
    $moved = -not $stop
    Try1 'new file to document' { [W32]::Move($n, $d, 0) }
    if ($moved -and $stop) { try { [W32]::Move($o, $d, 0); $script:calls += '(old name taken back)' } catch { $script:calls += "(old name NOT taken back: $($_.Exception.GetBaseException().Message))" } }
  } else { Try1 'ReplaceFile' { [W32]::Replace($d, $n, $o) } }
  Try1 'delete the old one' { [W32]::Remove($o) }
}
function What([byte[]]$b, [byte[]]$Old, [byte[]]$New) {
  if (-not $b -or $b.Length -eq 0) { '0 BYTES' } elseif ((Sha $b) -eq (Sha $Old)) { 'the old content' } elseif ((Sha $b) -eq (Sha $New)) { 'the new content' } else { "something else, $($b.Length) bytes" }
}
# Can the old content be had back, by alice, in the web app's way.
function Back([string]$Dir, [string]$Doc, [byte[]]$Old) {
  $said = @()
  $rows = @((Api GET "/api/files/manager?action=index&path=$([uri]::EscapeDataString("docs://$Dir"))" $null $aliceToken).files)
  $row = $rows | Where-Object basename -EQ $Doc
  if ($row) {
    $vs = @((Api GET "/api/files/versions/?node_id=$($row.id)" $null $aliceToken).versions)
    $said += "versions $($vs.Count) ($(($vs.size) -join ', '))"
    foreach ($v in $vs | Where-Object size -EQ $Old.Length) {
      try {
        [void](Api POST '/api/files/versions/restore' @{ node_id = $row.id; version_id = $v.id } $aliceToken)
        if ((Sha (As admin GET "docs/$Dir/$Doc" $null).body) -eq (Sha $Old)) { $said += 'OLD CONTENT BACK from the version history'; return $said -join '; ' }
      } catch { $said += "restore: $($_.Exception.Message)" }
    }
  } else { $said += 'the document is not in the listing' }
  $t = @((Api GET '/api/files/manager/trash?storage=docs&limit=200' $null $aliceToken).entries | Where-Object path -Like "*$Dir*")
  $said += "trash $(($t | ForEach-Object { "$($_.name) $($_.size)" }) -join ', ')"
  foreach ($e in $t | Where-Object size -EQ $Old.Length) {
    try {
      if ($row -and $e.name -eq $Doc) { Must (As admin DELETE "docs/$Dir/$Doc" $null) }
      [void](Api POST '/api/files/manager/restore' @{ node_id = $e.id } $aliceToken)
      if ((Sha (As admin GET "docs/$Dir/$($e.name)" $null).body) -eq (Sha $Old)) { $said += "OLD CONTENT BACK from the trash, as $($e.name)"; return $said -join '; ' }
    } catch { $said += "restore: $($_.Exception.Message)" }
  }
  $said += 'old content NOT found in versions or trash'
  $said -join '; '
}
$script:no = 0
function One([string]$Case, [string]$When, [string]$How, [hashtable]$Hooks = @{}, [string]$Doc = 'report.docx') {
  $script:no++; $dir = "c$no"
  Step "$Case, $When, $How" {
    $old = Docx 'as it was' 40; $new = Docx 'as it was saved' 60
    Must (As alice MKCOL "docs/$dir" $null); Must (As alice PUT "docs/$dir/$Doc" $old); $script:docPath = "docs/$dir/$Doc"
    [void](Get-Item "W:\docs\$dir\$Doc")
    $c = $cases[$Case]; $from = @(ServerLines).Count
    if ($When -eq 'from the start') { & $c.on }
    $w = if ($When -eq 'while it is open') { $c.on } else { $null }
    try { Save $How "W:\docs\$dir" $Doc $new $w $Hooks.close $Hooks.after } finally { Start-Sleep 2; if ($c) { & $c.off }; if ($Hooks.end) { & $Hooks.end } }
    "calls: $($calls -join ' / ')"
    "program: $(if ($stop) { 'TOLD' } else { 'NOT TOLD' })"
    "server: $(Seen $from "/$dir/")"
    $a = As admin GET "docs/$dir/$Doc" $null
    $now = if ($a.status -ne 200) { "status $($a.status)" } else { What $a.body $old $new }
    "document: $now"
    "folder: $(((Api GET "/api/files/manager?action=index&path=$([uri]::EscapeDataString("docs://$dir"))").files | ForEach-Object { "$($_.basename) $($_.size)" }) -join ', ')"
    if ($now -ne 'the old content') { "old content: $(Back $dir $Doc $old)" }
  } -Quiet
}
# The same requests Windows sends, sent one by one: which of them is refused.
function Straight([string]$Case) {
  Step "$Case, the requests one by one" {
    $script:no++; $dir = "c$no"; $c = $cases[$Case]; $new = Docx 'n' 60
    Must (As alice MKCOL "docs/$dir" $null); Must (As alice PUT "docs/$dir/there.docx" (Docx 'o' 40)); $script:docPath = "docs/$dir/there.docx"
    & $c.on
    try {
      foreach ($f in 'there.docx', 'fresh.docx', 'fresh.tmp') {
        $p = "docs/$dir/$f"; $said = @()
        if ($f -like 'fresh*') { $said += "PUT 0 bytes $((As alice PUT $p ([byte[]]::new(0))).status)" }
        $l = As alice LOCK $p $lockBody @{ Timeout = 'Second-60'; Depth = '0' }; $said += "LOCK $($l.status)"
        $if = if ($l.token) { @{ If = "($($l.token))" } } else { @{} }
        if ($f -like 'there*') { $said += "PUT 0 bytes $((As alice PUT $p ([byte[]]::new(0)) $if).status)" }
        $a = As alice PUT $p $new $if; $said += "PUT content $($a.status) '$([Text.Encoding]::UTF8.GetString($a.body).Trim())'"
        if ($l.token) { [void](As alice UNLOCK $p $null @{ 'Lock-Token' = $l.token }) }
        "${f}: $($said -join ', ')"
      }
    } finally { & $c.off }
  } -Quiet
}
function MapServer {
  # Windows sends a password over http only with BasicAuthLevel 2: a setting of
  # this bench, whose server has no certificate.
  Set-ItemProperty $params BasicAuthLevel 2 -Type DWord
  Restart-Service WebClient -Force -ErrorAction SilentlyContinue; Start-Service WebClient
  net use W: "$base/dav/" $alicePw /user:alice@example.com /persistent:no
  if ($LASTEXITCODE) { throw "net use W: exited $LASTEXITCODE" }
}
$hows = 'renames', 'ReplaceFile', 'in place', 'copy'
function Direct([string[]]$Names) {
  foreach ($n in $Names) {
    Straight $n
    foreach ($how in $hows) { One $n 'from the start' $how }
    if ($n -ne 'locked by somebody else') { foreach ($how in $hows[0..2]) { One $n 'while it is open' $how } }
  }
}
function StopServer { Stop-Process -Id $serve.Id -Force; [void]$serve.WaitForExit(10000) }

# ---- the vault, mounted by alice, no proxy --------------------------------------
function MountVault {
  Remove-Item "$work\stop-mount" -ErrorAction SilentlyContinue
  $script:mountN++; $script:mountLog = "$Out\vault-mount-$mountN.log"
  $env:FILEX_TOKEN = $aliceToken; $env:LAB_SECRET = $vaultPw
  $script:mount = Start-Process "$Bin\labtool.exe" "run -log `"$mountLog`" -stop $work\stop-mount $Bin\filex.exe vault mount docs://Vault Z: --debug --password-stdin" -PassThru -NoNewWindow
  $env:LAB_SECRET = $null; $procs.Add($mount); $text = ''
  foreach ($i in 1..120) {
    $text = if (Test-Path $mountLog) { (Get-Content $mountLog) -join "`n" } else { '' }
    if ($text -match 'Mounted at|did not mount it|\[ended') { break }; Start-Sleep -Milliseconds 500
  }
  if ($text -notmatch 'http://127\.0\.0\.1:(\d+)/([0-9a-f]+)/') { throw "the mount gave no address: $text" }
  $script:addr = $Matches[0]; $script:secret = $Matches[2]
  if ($text -notmatch 'Mounted at') { throw "Windows did not map Z: $text" }
}
function EndMount { New-Item -ItemType File -Force "$work\stop-mount" | Out-Null; if (-not $mount.WaitForExit(120000)) { 'the mount did not end in 120 s' } }
# What everybody else gets: the vault read from the server with `filex decrypt`.
function InVault([string]$Name) {
  $script:decN++; $dir = "$work\dec$decN"; $env:LAB_SECRET = $vaultPw; $env:FILEX_TOKEN = $adminToken
  & "$Bin\labtool.exe" run -log "$Out\decrypt-$decN.log" -stop "$work\never" "$Bin\filex.exe" decrypt docs://Vault -o $dir --password-stdin | Out-Null
  $env:LAB_SECRET = $null
  $f = Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object Name -EQ $Name | Select-Object -First 1
  if ($f) { , [IO.File]::ReadAllBytes($f.FullName) } else { $null }
}
function VaultOne([string]$Case, [string]$How, [scriptblock]$On, [scriptblock]$OffBeforeEnd, [scriptblock]$OffAfterEnd, [int]$Wait = 15, [switch]$Fresh) {
  Step "vault mount: $Case, the write lock $(if ($Fresh) { 'not held yet' } else { 'held' }), $How" {
    $script:no++; $doc = "report$no.docx"; $old = Docx 'as it was' 40; $new = Docx 'as it was saved' 60
    MountVault
    # the lock of a mount that ended without the server runs out by itself
    foreach ($i in 1..30) { try { PutDirect $doc $old; break } catch { if ($i -eq 30) { throw }; Start-Sleep 5 } }
    Start-Sleep 8
    [void](Get-Item "Z:\$doc"); [void](New-Item -ItemType Directory "Z:\d$no"); Start-Sleep 6
    if ($Fresh) { EndMount; MountVault; [void](Get-Item "Z:\$doc") }
    & $On
    Save $How 'Z:' $doc $new
    "calls: $($calls -join ' / ')"; "program: $(if ($stop) { 'TOLD' } else { 'NOT TOLD' })"
    Start-Sleep $Wait
    "document in the mount: $(try { $a = Dav GET $doc $null; if ($a.status -ne 200) { "status $($a.status)" } else { What $a.body $old $new } } catch { $_.Exception.GetBaseException().Message })"
    if ($OffBeforeEnd) { & $OffBeforeEnd; Start-Sleep 20 }
    EndMount
    if ($OffAfterEnd) { & $OffAfterEnd }
    $b = InVault $doc; "document in the vault afterwards: $(if ($null -eq $b) { 'NOT THERE' } else { What $b $old $new })"
    'what the mount said:'
    Get-Content $mountLog | ForEach-Object { $_ -replace '^\S+ ', '' -replace 'id=[0-9a-f]+', 'id=..' } | Where-Object { $_ -match 'cannot|warning: comm|warning: HTTP|ot saved|lost|read-only|broken|took over|Saved|committed' } | Group-Object | ForEach-Object { "$($_.Count) x $($_.Name)" }
  } -Quiet
  if ($serve.HasExited) { Serve }
  if (-not $mount.HasExited) { EndMount }
  Quota -1; ReadOnly $false; Level 'editor'; NoRule; Except @{}
}

# ---- two versions within one second ----------------------------------------------
function SecondStart { while ([DateTime]::UtcNow.Millisecond -gt 120) { Start-Sleep -Milliseconds 5 } }
function Two([string]$What, [scriptblock]$Do) { # $Do method path body headers
  foreach ($len in 'same', 'other') {
    foreach ($gap in 0, 1500) {
      $n = "two-$len-$gap-$([guid]::NewGuid().ToString('N').Substring(0, 4)).txt"
      SecondStart
      [void](& $Do PUT $n (Bytes 'the old text') @{}); $a = & $Do GET $n $null @{}
      Start-Sleep -Milliseconds (200 + $gap)
      [void](& $Do PUT $n (Bytes $(if ($len -eq 'same') { 'the new text' } else { 'the new text, longer' })) @{}); $b = & $Do GET $n $null @{}
      $t = (& $Do GET $n $null @{ 'If-None-Match' = $a.etag }).status; $m = (& $Do GET $n $null @{ 'If-Modified-Since' = $a.modified }).status
      $x = (& $Do GET $n $null @{ 'If-None-Match' = $a.etag; 'If-Modified-Since' = $a.modified }).status
      "$What, $len length, $(200 + $gap) ms apart: ETag $($a.etag) -> $($b.etag); Last-Modified $($a.modified) -> $($b.modified); asked with the old ETag $t, with the old date $m, with both $x"
    }
  }
}
function VDav($m, $n, $b, $h) {
  $rq = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($m), (Url $n)); if ($null -ne $b) { $rq.Content = [Net.Http.ByteArrayContent]::new($b) }
  foreach ($k in $h.Keys) { [void]$rq.Headers.TryAddWithoutValidation($k, [string]$h[$k]) }
  $a = $http.SendAsync($rq).GetAwaiter().GetResult()
  [pscustomobject]@{ status = [int]$a.StatusCode; etag = "$($a.Headers.NonValidated['ETag'])"; modified = "$($a.Content.Headers.NonValidated['Last-Modified'])" }
}
function ThroughWindows([string]$Name, [string]$Drive, [scriptblock]$Put, [int]$Gap, [int]$Seconds = 200) {
  Step "$Name, read through the drive while it is replaced, $Gap ms apart" {
    $n = "win$([guid]::NewGuid().ToString('N').Substring(0, 5)).txt"
    SecondStart; & $Put $n (Bytes 'the old text')
    $h = [W32]::Open("$Drive\$n", [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL); [void][W32]::Take($h, 3)
    if ($Gap) { Start-Sleep -Milliseconds $Gap }
    & $Put $n (Bytes 'the new text, longer'); [W32]::Close($h)
    $t = [Diagnostics.Stopwatch]::StartNew(); $got = ''
    while ($t.Elapsed.TotalSeconds -lt $Seconds -and $got -notlike 'the new*') { Start-Sleep 2; $got = [IO.File]::ReadAllText("$Drive\$n") }
    "'$got' after $([math]::Round($t.Elapsed.TotalSeconds)) s"
    foreach ($r in Requests 0 | Where-Object { $_.path -like "*$n" -and $_.method -in 'GET', 'HEAD', 'PUT' }) { "$($r.at) $($r.method) $($r.status) asked: If-None-Match=$($r.none_match) If-Modified-Since=$($r.since) answered: ETag=$($r.etag) Last-Modified=$($r.modified)" }
  } -Quiet
}

try {
  StartTwo
  if ($Part -notlike 'vault*') { MapServer }
  switch ($Part) {
    'limits' { Direct 'quota full', 'largest file 50000 bytes', 'locked by somebody else' }
    'rights' { Direct 'read-only storage', 'viewer only', 'may not change files', 'may not add files' }
    'names' {
      Direct 'may not delete', 'may not rename', 'extension docx blocked', 'extension tmp blocked'
      Step 'a plain save into an encrypted folder' {
        Must (As alice MKCOL 'docs/Enc' $null); Must (As alice PUT 'docs/Enc/report.docx' (Docx 'before' 40))
        $env:LAB_SECRET = $vaultPw; $env:LAB_FOLDER = '1'; $m = (& "$Bin\mkvault.exe" x) -join "`n"; $env:LAB_SECRET = $env:LAB_FOLDER = $null
        "its key file: $((As alice PUT 'docs/Enc/.filex-e2e.json' (Bytes $m)).status)"
        foreach ($how in 'renames', 'in place', 'copy') {
          $from = @(ServerLines).Count; $b = Docx "plain $how" 60
          Save $how 'W:\docs\Enc' 'report.docx' $b; Start-Sleep 2
          "${how}: $($calls -join ' / ')"; "server: $(Seen $from '/Enc/')"; "stored as it was sent, not encrypted: $((Sha (As admin GET 'docs/Enc/report.docx' $null).body) -eq (Sha $b))"
        }
      } -Quiet
      Step 'a plain save into a vault, over the server''s own /dav' {
        "listing: $((Get-ChildItem W:\docs\Vault -Force -ErrorAction SilentlyContinue | ForEach-Object Name) -join ', ')"
        "one by one: PUT 0 bytes $((As alice PUT 'docs/Vault/x.docx' ([byte[]]::new(0))).status), LOCK $((As alice LOCK 'docs/Vault/x.docx' $lockBody @{ Depth = '0' }).status)"
        [IO.File]::WriteAllBytes("$work\src.bin", (Docx 'x' 60)); $r = cmd /c "copy /y $work\src.bin W:\docs\Vault\x.docx 2>&1"; "cmd copy exit $LASTEXITCODE $r"
        try { [IO.File]::WriteAllBytes('W:\docs\Vault\y.docx', (Docx 'x' 60)); 'WriteAllBytes: no error' } catch { "WriteAllBytes: $($_.Exception.GetBaseException().Message)" }
      } -Quiet
    }
    'gone' {
      foreach ($how in $hows) {
        One 'the server stops before the file is closed, back at once' 'n/a' $how @{ close = { StopServer }; after = { Serve } }
        One 'the server stops before the file is closed, back later' 'n/a' $how @{ close = { StopServer }; end = { Serve } }
      }
      foreach ($how in $hows) {
        One 'the server does not answer for 90 s' 'n/a' $how @{
          close = { [void][Lab.Proc]::NtSuspendProcess($serve.Handle); $script:wake = Start-ThreadJob { param($p) Start-Sleep 90; $x = Get-Process -Id $p; Add-Type -Namespace L2 -Name P -MemberDefinition '[DllImport("ntdll")] public static extern int NtResumeProcess(IntPtr h);'; [L2.P]::NtResumeProcess($x.Handle) } -ArgumentList $serve.Id }
          end = { [void](Wait-Job $wake -Timeout 120); [void][Lab.Proc]::NtResumeProcess($serve.Handle); Start-Sleep 3 }
        }
      }
    }
    'vault-held' {
      foreach ($how in 'renames', 'in place') {
        VaultOne 'quota full until the mount ends' $how { Quota 10000 } $null { Quota -1 }
        VaultOne 'quota full, then room again' $how { Quota 10000 } { Quota -1 } $null
        VaultOne 'largest file 50000 bytes' $how { Rule @{ max_upload_bytes = 50000 } } $null { NoRule }
        VaultOne 'read-only storage' $how { ReadOnly $true } $null { ReadOnly $false }
        VaultOne 'viewer only' $how { Level 'viewer' } $null { Level 'editor' }
        VaultOne 'the write lock broken by the owner' $how { [void](Api POST '/api/files/e2e/vault/lock/break' @{ path = 'docs://Vault' }) } $null $null 20
      }
    }
    'vault-gone' {
      foreach ($how in 'renames', 'in place') {
        VaultOne 'the server gone for 20 s' $how { StopServer } { Serve } $null 20
        VaultOne 'the server gone for 80 s' $how { StopServer } { Serve } $null 80
        VaultOne 'the server gone when the mount ends' $how { StopServer } $null { Serve } 10
      }
    }
    'vault-fresh' {
      foreach ($how in 'renames', 'in place', 'copy') {
        VaultOne 'quota full until the mount ends' $how { Quota 10000 } $null { Quota -1 } -Fresh
        VaultOne 'read-only storage' $how { ReadOnly $true } $null { ReadOnly $false } -Fresh
        VaultOne 'viewer only' $how { Level 'viewer' } $null { Level 'editor' } -Fresh
        VaultOne 'somebody else writes in the vault' $how { $script:theirs = Api POST '/api/files/e2e/vault/lock' @{ path = 'docs://Vault'; client = 'web'; label = 'another computer' }; "their lock: $(($theirs | Get-Member -MemberType NoteProperty).Name -join ', ')" } $null { [void](Api POST '/api/files/e2e/vault/lock/break' @{ path = 'docs://Vault' }) } -Fresh
      }
    }
    # What is left of the old content when the save is repeated, and whether it
    # can be had back while the quota is still full.
    'again' {
      foreach ($keep in 'as published', 'FILEX_VERSIONS_ON_OVERWRITE=0') {
        if ($keep -ne 'as published') { $script:serverEnv['FILEX_VERSIONS_ON_OVERWRITE'] = '0'; StopServer; Serve }
        foreach ($how in $hows) {
          Step "quota full, three saves in a row, versions $keep, $how" {
            $script:no++; $dir = "a$no"; $doc = 'report.docx'; $old = Docx 'as it was' 40
            Must (As alice MKCOL "docs/$dir" $null); Must (As alice PUT "docs/$dir/$doc" $old); [void](Get-Item "W:\docs\$dir\$doc")
            Quota 10000
            foreach ($k in 1..3) { $new = Docx "save $k" 60; Save $how "W:\docs\$dir" $doc $new; "save ${k}: $(if ($stop) { "TOLD: $($calls[-1])" } else { 'NOT TOLD' })"; Start-Sleep 2 }
            $a = As admin GET "docs/$dir/$doc" $null; "document: $(if ($a.status -ne 200) { "status $($a.status)" } else { What $a.body $old $new })"
            "folder: $(((Api GET "/api/files/manager?action=index&path=$([uri]::EscapeDataString("docs://$dir"))").files | ForEach-Object { "$($_.basename) $($_.size)" }) -join ', ')"
            "with the quota still full: $(Back $dir $doc $old)"
            Quota -1
            "with room again: $(Back $dir $doc $old)"
          } -Quiet
          Quota -1
        }
      }
    }
    'twice' {
      Step 'the server''s /dav, asked directly' { Two '/dav' { param($m, $n, $b, $h) As alice $m "docs/$n" $b $h } } -Quiet
      MountVault
      Step 'the vault mount, asked directly, before the change is stored' { Two 'vault mount' { param($m, $n, $b, $h) VDav $m $n $b $h } } -Quiet
      Step 'the vault mount, the first version stored' {
        SecondStart; [void](VDav PUT 'st.txt' (Bytes 'the old text') @{}); Start-Sleep 9; $a = VDav GET 'st.txt' $null @{}
        [void](VDav PUT 'st.txt' (Bytes 'the new text') @{}); $b = VDav GET 'st.txt' $null @{}; Start-Sleep 9; $c = VDav GET 'st.txt' $null @{}
        "stored: $($a.etag) $($a.modified); written again: $($b.etag) $($b.modified); stored: $($c.etag) $($c.modified)"
      } -Quiet
      # Only here a proxy, to see the headers Windows sends.
      foreach ($gap in 0, 2500) { ThroughWindows 'server drive, no proxy' 'W:\docs' { param($n, $b) Must (As alice PUT "docs/$n" $b) } $gap }
      foreach ($gap in 0, 2500) { ThroughWindows 'vault mount, no proxy' 'Z:' { param($n, $b) PutDirect $n $b } $gap }
      $p = Start-Process "$Bin\labtool.exe" "proxy -listen 127.0.0.1:18091 -target $base -out `"$log`"" -PassThru -NoNewWindow -RedirectStandardError "$Out\proxy.stderr"; $procs.Add($p)
      $p = Start-Process "$Bin\labtool.exe" "proxy -listen 127.0.0.1:18092 -target $($addr -replace '^(http://[^/]+).*', '$1') -out `"$log`"" -PassThru -NoNewWindow -RedirectStandardError "$Out\proxy2.stderr"; $procs.Add($p); Start-Sleep 2
      net use X: http://127.0.0.1:18091/dav/ $alicePw /user:alice@example.com /persistent:no
      net use V: "http://127.0.0.1:18092/$secret/" /persistent:no
      ThroughWindows 'server drive, headers logged' 'X:\docs' { param($n, $b) Must (As alice PUT "docs/$n" $b) } 0
      ThroughWindows 'vault mount, headers logged' 'V:' { param($n, $b) PutDirect $n $b } 0
      EndMount
    }
  }
} finally {
  foreach ($d in 'W:', 'X:', 'V:') { net use $d /delete /y 2>&1 | Out-Null }
  EndLab
  Report "Refused saves: $Part"
}
exit 0
