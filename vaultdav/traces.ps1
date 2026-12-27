# What Windows leaves of a vault's plaintext on the disk, and for how long.
#
# Known sentences are read and written through the drive. They are then looked
# for in the few folders named below, and nowhere else: while a file is open,
# just after it is closed, 1, 5 and 30 minutes later, after the drive is gone
# and after the WebClient service is restarted.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out, [int]$Minutes = 30)
. "$PSScriptRoot\common.ps1"

$svcTemp = 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp'
$dirs = @(
  $svcTemp                                                                      # TfsStore\Tfs_DAV is in it
  'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Windows\INetCache'
  [IO.Path]::GetTempPath().TrimEnd('\')                                         # filex-vault-spool-* is in it
  "$env:LOCALAPPDATA\Microsoft\Office\UnsavedFiles"
  "$env:APPDATA\Microsoft\Word"
  $store                                                                        # the server's own files
)
$needles = "$work\needles.txt"
$tag = [guid]::NewGuid().ToString('N')
function Sentence([string]$What) { "the quick brown $What fox of $tag" }
$sums = [System.Collections.Generic.List[string]]::new()
$table = [System.Collections.Generic.List[object]]::new()
$clock = [Diagnostics.Stopwatch]::new()

function Look([string]$When) {
  @(foreach ($w in 'opened', 'saved', 'renamed', 'heldopen', 'deleted', 'large', 'document', 'unopened') { Sentence $w }) + $sums | Set-Content $needles -Encoding utf8NoBOM
  $r = & "$Bin\labtool.exe" scan -label $When -needles $needles @dirs | ConvertFrom-Json
  "`n== $When  (at $($r.at))"
  $r.files.PSObject.Properties | ForEach-Object { "   $($_.Value) files in $($_.Name)" }
  foreach ($h in $r.hits) { "   FOUND $($h.needle)  $($h.how)  $($h.path)  $($h.size) bytes, written $($h.mtime)" }
  if (-not $r.hits.Count) { '   nothing found' }
  $r.unreadable | Select-Object -First 15 | ForEach-Object { "   not readable: $_" }
  $cache = @(Get-ChildItem "$svcTemp\TfsStore" -Recurse -File -Force -ErrorAction SilentlyContinue)
  "   TfsStore: $($cache.Count) files, $(($cache | Measure-Object Length -Sum).Sum) bytes"
  $short = @($r.hits | ForEach-Object { "$($_.needle -replace 'the quick brown | fox of .*', '') ($($_.how))" } | Group-Object | ForEach-Object { $_.Name })
  $table.Add([pscustomobject]@{ when = $When; at = $r.at; hits = $r.hits; unreadable = $r.unreadable; short = $short; cache = $cache.Count })
}
# Keeps the mount from ending itself after 15 idle minutes. Asked past Windows'
# WebDAV client, so that its cache is left alone.
function Rest([double]$UntilMinute) {
  while ($clock.Elapsed.TotalMinutes -lt $UntilMinute) { [void](Dav OPTIONS '' $null); Start-Sleep ([math]::Max(1, [math]::Min(60, 60 * ($UntilMinute - $clock.Elapsed.TotalMinutes)))) }
}

try {
  StartLab
  StartMount
  Look 'before anything is opened'

  PutDirect 'opened.txt' (Bytes (Sentence 'opened'))
  PutDirect 'large.txt' (Bytes (((Sentence 'large') + "`r`n") * 60000))
  $doc = Docx (Sentence 'document') 300
  PutDirect 'read.docx' $doc; $sums.Add("sha256:$(Sha $doc) read.docx")
  PutDirect 'unopened.txt' (Bytes (Sentence 'unopened'))
  Look 'written past Windows, nothing opened through the drive'

  $r1 = [W32]::Open('Z:\opened.txt', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL); [void][W32]::Take($r1, 200)
  $r2 = [W32]::Open('Z:\read.docx', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL); [void][W32]::Take($r2, 200)
  $r3 = [W32]::Open('Z:\large.txt', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL); [void][W32]::Take($r3, 200)
  $w1 = [W32]::Open('Z:\saved.txt', $rw, 1, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($w1, (Bytes (Sentence 'saved'))); [W32]::Flush($w1)
  # Stays open for the whole measurement: does Windows renew its lock?
  $w2 = [W32]::Open('Y:\heldopen.txt', $rw, 1, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($w2, (Bytes (Sentence 'heldopen'))); [W32]::Flush($w2)
  [IO.File]::WriteAllText('Z:\deleted.txt', (Sentence 'deleted')); [IO.File]::Delete('Z:\deleted.txt')
  # Word's order.
  $new = Docx (Sentence 'renamed') 300; $sums.Add("sha256:$(Sha $new) renamed.docx")
  PutDirect 'renamed.docx' $doc
  $t = [W32]::Open('Z:\~WRD0001.tmp', $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($t, $new); [W32]::Close($t)
  [W32]::Move('Z:\renamed.docx', 'Z:\~WRL0001.tmp', 0); [W32]::Move('Z:\~WRD0001.tmp', 'Z:\renamed.docx', 0); [W32]::Remove('Z:\~WRL0001.tmp')
  [IO.File]::WriteAllText('Z:\renamed.txt', (Sentence 'renamed'))
  Start-Sleep 2
  Look 'files open'

  foreach ($h in $r1, $r2, $r3, $w1) { [W32]::Close($h) }
  $clock.Start(); Start-Sleep 5
  Look 'closed 5 seconds ago (heldopen still open)'
  Rest 1; Look 'closed 1 minute ago'
  Rest 5; Look 'closed 5 minutes ago'
  Rest $Minutes; Look "closed $Minutes minutes ago"
  [W32]::Put($w2, (Bytes ', and more')); [W32]::Flush($w2)
  [W32]::Close($w2)
  "`nthe file held open $Minutes minutes is saved: $(HoldsWithin 'heldopen.txt' (Sha (Bytes ((Sentence 'heldopen') + ', and more')))) ms"
  '== the locks of the file that was held open'
  ShowRequests @(Requests 0 | Where-Object { $_.path -match 'heldopen' })

  # Something opened just before the drive goes away.
  [void][IO.File]::ReadAllText('Z:\opened.txt')
  StopMount
  Start-Sleep 3
  Look 'the mount ended, the drives are gone'
  Start-Sleep 60
  Look 'the drives are gone for a minute'
  Restart-Service WebClient -Force; Start-Sleep 5
  Look 'the WebClient service restarted'
  Stop-Service WebClient -Force; Start-Sleep 5
  Look 'the WebClient service stopped'
  "`nwho may read the cache folder:"
  foreach ($d in $svcTemp, "$svcTemp\TfsStore", "$svcTemp\TfsStore\Tfs_DAV") { if (Test-Path $d) { (Get-Acl $d).Access | ForEach-Object { "   $d  $($_.IdentityReference)  $($_.FileSystemRights)  $($_.AccessControlType)" } } }
} finally {
  EndLab
  $table | ConvertTo-Json -Depth 6 | Set-Content "$Out\traces.json"
  $sum = @('### Plaintext on the disk', '', "$([Runtime.InteropServices.RuntimeInformation]::OSDescription), filex $env:FILEX_RELEASE", '', '| when | at | found | files in TfsStore | not readable |', '|---|---|---|---|---|')
  foreach ($x in $table) { $sum += "| $($x.when) | $($x.at) | $($x.short -join '<br>') | $($x.cache) | $(@($x.unreadable).Count) |" }
  if ($env:GITHUB_STEP_SUMMARY) { $sum | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
}
exit 0
