# What the first measurement (client.ps1) left open: the raised limit with the
# drives mapped again after the service's restart, what a refused save does to a
# document and which call tells, the zone of a drive mapped as `localhost`, how
# long an old text is shown, and the lock a killed program leaves behind.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out)
. "$PSScriptRoot\common.ps1"
Add-Type -Namespace Lab -Name Time -MemberDefinition @'
[DllImport("kernel32", SetLastError = true)] public static extern bool SetFileTime(IntPtr h, IntPtr c, IntPtr a, ref long w);
[DllImport("kernel32", SetLastError = true)] public static extern bool GetFileSizeEx(IntPtr h, out long n);
'@
function Said([string]$What, [scriptblock]$Body) { try { $r = & $Body; "${What}: no error $r" } catch { "${What}: $($_.Exception.GetBaseException().Message)" } }
try {
  StartLab
  StartMount
  foreach ($code in 403, 507) {
    Step "Word's order when the upload of the new file is refused with $code" {
      $d = "Y:\victim$code.docx"; $n = "Y:\new-refuse$code.tmp"; $o = "Y:\old$code.tmp"
      $old = Docx 'as it was' 100; $new = Docx 'as it was saved' 120
      PutDirect "victim$code.docx" $old
      $h = [W32]::Open($d, $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
      $w = [W32]::Open($n, $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL)
      Said 'WriteFile' { [W32]::Put($w, $new) }; Said 'FlushFileBuffers' { [W32]::Flush($w) }; Said 'CloseHandle' { [W32]::Close($w) }
      [W32]::Close($h)
      Said 'document -> old' { [W32]::Move($d, $o, 0) }; Said 'new -> document' { [W32]::Move($n, $d, 0) }; Said 'delete old' { [W32]::Remove($o) }
      Said 'opened again through the drive' { "$([IO.File]::ReadAllBytes($d).Length) bytes" }
      Start-Sleep 2; $a = Dav GET "victim$code.docx" $null; "the document in the mount: status $($a.status), $($a.body.Length) bytes, $(if ((Sha $a.body) -eq (Sha $old)) { 'the old one' } elseif ((Sha $a.body) -eq (Sha $new)) { 'the new one' } else { 'NEITHER the old nor the new one' })"
    }
    Step "which call tells of a refused upload, $code" {
      $h = [W32]::Open("Y:\t1-refuse$code.txt", $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($h, (Bytes 'lost'))
      $t = [DateTime]::UtcNow.ToFileTimeUtc()
      Said 'SetFileTime before CloseHandle' { if (-not [Lab.Time]::SetFileTime($h, 0, 0, [ref]$t)) { throw "error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" } }
      Said 'CloseHandle after it' { [W32]::Close($h) }
      $h = [W32]::Open("Y:\t2-refuse$code.txt", $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($h, (Bytes 'lost'))
      Said 'FlushFileBuffers, twice' { [W32]::Flush($h); [W32]::Flush($h) }
      Said 'CloseHandle' { [W32]::Close($h) }
      Said 'its length afterwards' { ([IO.FileInfo]"Y:\t2-refuse$code.txt").Length }
      Said 'its content afterwards' { "'$([IO.File]::ReadAllText("Y:\t2-refuse$code.txt"))'" }
      Said '.NET File.WriteAllText' { [IO.File]::WriteAllText("Y:\t3-refuse$code.txt", 'lost') }
      Said 'cmd echo' { $r = cmd /c "echo lost> Y:\t4-refuse$code.txt 2>&1"; "exit $LASTEXITCODE $r" }
      Said 'cmd copy' { [IO.File]::WriteAllText("$work\c.txt", 'lost'); $r = cmd /c "copy /y $work\c.txt Y:\t5-refuse$code.txt 2>&1"; "exit $LASTEXITCODE $r" }
    } -Quiet
  }
  Step 'WriteFile and FlushFileBuffers, the handle stays open: does the mount get it' {
    PutDirect 'held.docx' (Docx 'held' 50); $b = Docx 'held, saved' 60
    $h = [W32]::Open('Y:\held.docx', $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
    [W32]::Put($h, $b); [W32]::Flush($h); $t = [Diagnostics.Stopwatch]::StartNew()
    foreach ($at in 5, 60, 120) { while ($t.Elapsed.TotalSeconds -lt $at) { Start-Sleep 1 }; "after $at s: $((Sha (Dav GET 'held.docx' $null).body) -eq (Sha $b))" }
    [W32]::Close($h); "after CloseHandle: in the mount $(HoldsWithin 'held.docx' (Sha $b)) ms later"
  }
  Step 'mapped as localhost' {
    cmd /c "net use V: http://localhost:18091/$secret/ /persistent:no 2>&1"
    foreach ($u in 'V:\a.docx', "\\localhost@18091\$secret\a.docx", "\\localhost@18091\DavWWWRoot\$secret\a.docx") { "zone $([Zones]::Of($u))   $($u.Replace($secret, '<secret>'))" }
    PutDirect 'viaV.txt' (Bytes 'v'); [IO.File]::ReadAllText('V:\viaV.txt')
    cmd /c 'net use V: /delete /y 2>&1'
  } -Quiet
  foreach ($gap in 1, 20) {
    Step "opened while another version was put there, then opened every $gap s" {
      $n = "again$gap.txt"; PutDirect $n (Bytes 'the old text')
      $h = [W32]::Open("Y:\$n", [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL)
      [void][W32]::Take($h, 3); PutDirect $n (Bytes 'the new text, longer'); Start-Sleep 5; [W32]::Close($h)
      $t = [Diagnostics.Stopwatch]::StartNew(); $got = ''
      while ($t.Elapsed.TotalSeconds -lt 400 -and $got -notlike 'the new*') { Start-Sleep $gap; $got = [IO.File]::ReadAllText("Y:\$n") }
      "'$got' after $([math]::Round($t.Elapsed.TotalSeconds)) s"
    }
  }
  Step 'a program is killed with a document open for writing: the lock it leaves' {
    PutDirect 'killed.docx' (Docx 'k' 20)
    $p = Start-Process pwsh '-NoProfile -Command "$f = [IO.File]::Open(''Y:\killed.docx'', ''Open'', ''ReadWrite'', ''Read''); [IO.File]::WriteAllText(''C:\lab\held'', ''1''); Start-Sleep 60"' -PassThru -WindowStyle Hidden
    foreach ($i in 1..60) { if (Test-Path C:\lab\held) { break }; Start-Sleep -Milliseconds 500 }
    "while it is open: written by somebody else: $((Dav PUT 'killed.docx' (Bytes 'x')).status)"
    Stop-Process -Id $p.Id -Force; Start-Sleep 2; "2 s after it was killed: $((Dav PUT 'killed.docx' (Bytes 'x')).status)"
  } -Quiet

  # ---- the raised limit --------------------------------------------------------
  Set-ItemProperty $params FileSizeLimitInBytes 4294967295 -Type DWord
  Step 'the service restarted by an administrator, the drives mapped' {
    Restart-Service WebClient -Force; (net use | Out-String)
    cmd /c "net use Y: http://127.0.0.1:18091/$secret/ /persistent:no 2>&1"
    "Y: $(SeenAfter 'Y:\viaV.txt' (Sha (Bytes 'v')) 120)"
  } -Quiet
  foreach ($mb in 51, 300) {
    $n = "raised-$mb.bin"; $b = RandomBytes ($mb * 1000000); PutDirect $n $b
    [IO.File]::WriteAllBytes("$work\src.bin", $b)
    Step "raised limit: open $mb MB" { if ((Sha ([IO.File]::ReadAllBytes("Y:\$n"))) -ne (Sha $b)) { throw 'other bytes' }; 'whole' } -Quiet
    Step "raised limit: copy $mb MB onto the drive" { [IO.File]::Copy("$work\src.bin", "Y:\copy-$n"); "in the mount $(HoldsWithin "copy-$n" (Sha $b) 120) ms later" } -Quiet
  }
  Step "raised limit: Word's order with a 51 MB document" { OfficeSaves 'Y:' 'word-51r.docx' 'renames' 5 50000 } -Quiet
  Step 'the mount ended' { StopMount } -Quiet
} finally {
  EndLab
  Report 'Windows'' WebDAV client, what was left open'
}
exit 0
