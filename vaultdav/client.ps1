# Windows' WebDAV client on a mounted vault: saving the way Office saves, locks,
# saves the server refuses, changes made elsewhere, large files, large folders,
# the WebClient service, the zone of the drive, a second user.
#
# Microsoft Office is not on GitHub's runners. The saves here are its file
# operations as Microsoft documents them, made with the same Win32 calls. They
# are not a measurement of Office.
param([Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out)
. "$PSScriptRoot\common.ps1"

"WebClient on this image, untouched: $(ServiceState)"
sc.exe qc WebClient; sc.exe qtriggerinfo WebClient
Get-ItemProperty $params | Format-List BasicAuthLevel, FileSizeLimitInBytes, FileAttributesLimitInBytes, SupportLocking, InternetServerTimeoutInSec, LocalServerTimeoutInSec, SendReceiveTimeoutInSec | Out-String
Stop-Service WebClient -Force -ErrorAction SilentlyContinue

function BigFiles([string]$When, [int[]]$Sizes) {
  foreach ($mb in $Sizes) {
    $n = "big-$When-$mb.bin"; $b = RandomBytes ($mb * 1000000)
    PutDirect $n $b; $expected[$n] = Sha $b
    Step "$When limit: open $mb MB through the drive" {
      $got = [IO.File]::ReadAllBytes("Y:\$n")
      if ((Sha $got) -ne (Sha $b)) { throw "other bytes: $($got.Length)" }; 'whole'
    } -Quiet
    Step "$When limit: copy $mb MB onto the drive" {
      [IO.File]::WriteAllBytes("$work\src.bin", $b)
      Copy-Item "$work\src.bin" "Y:\copy-$n"; 'the copy returned without an error'
      "in the mount $(HoldsWithin "copy-$n" (Sha $b) 90) ms later"; $expected["copy-$n"] = Sha $b
    } -Quiet
    Step "$When limit: open $mb MB for writing and change its first bytes" {
      $h = [W32]::Open("Y:\copy-$n", $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
      try { [W32]::Put($h, (Bytes 'changed')) } finally { [W32]::Close($h) }
      $c = [byte[]]$b.Clone(); (Bytes 'changed').CopyTo($c, 0)
      "in the mount $(HoldsWithin "copy-$n" (Sha $c) 90) ms later"; $expected["copy-$n"] = Sha $c
    } -Quiet
    Remove-Item "$work\src.bin" -ErrorAction SilentlyContinue
  }
}
function BigFolders([string]$When, [int[]]$Sizes) {
  foreach ($c in $Sizes) {
    Step "$When limit: list a folder of $c files" {
      $t = [Diagnostics.Stopwatch]::StartNew()
      $got = @([IO.Directory]::GetFiles("Y:\many-$c")).Count
      "$got of $c names in $([math]::Round($t.Elapsed.TotalSeconds, 1)) s"
      $t.Restart(); "again: $(@([IO.Directory]::GetFiles("Y:\many-$c")).Count) in $([math]::Round($t.Elapsed.TotalSeconds, 1)) s"
    }
    Step "$When limit: open and save one file in the folder of $c" {
      $f = "Y:\many-$c\Quarterly report 0007.txt"
      "opened: '$([IO.File]::ReadAllText($f))'"
      [IO.File]::WriteAllText($f, "saved $When")
      "in the mount $(HoldsWithin "many-$c/Quarterly report 0007.txt" (Sha (Bytes "saved $When"))) ms later"
    } -Quiet
  }
}

function ShowZones {
  foreach ($u in 'C:\plan.docx', 'Z:\plan.docx', 'Y:\plan.docx', "file://127.0.0.1@$port/$secret/plan.docx", "\\127.0.0.1@$port\$secret\plan.docx", "http://127.0.0.1:$port/$secret/plan.docx", "http://localhost:$port/$secret/plan.docx") {
    "$([Zones]::Of($u))   $($u -replace $secret, '<secret>')"
  }
}

# A script run by a second, ordinary account of this computer.
function AsOther([string]$Arguments, [int]$Seconds = 120) {
  $o = "C:\lab\other\out-$([guid]::NewGuid().ToString('N')).txt"
  $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File C:\lab\other\other.ps1 -Out $o $Arguments" -Credential $other -WorkingDirectory 'C:\lab\other' -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit($Seconds * 1000)) { Stop-Process -Id $p.Id -Force; 'did not end in time' }
  if (Test-Path $o) { (Get-Content $o -Raw).Replace($secret, '<secret>') } else { "no answer from the second account (exit $($p.ExitCode))" }
}

try {
  StartLab
  StartMount
  net use

  Step 'control: a file copied onto the drive' {
    [IO.File]::WriteAllText("$work\a.txt", 'copied'); Copy-Item "$work\a.txt" 'Y:\a.txt'
    "in the mount $(HoldsWithin 'a.txt' (Sha (Bytes 'copied'))) ms later"
  }
  Step 'Word''s order (new file, two renames, delete), 5 saves, Y: with every request' { OfficeSaves 'Y:' 'word-y.docx' 'renames' }
  Step 'Excel''s and PowerPoint''s order (new file, ReplaceFile with a backup), 5 saves, Y:' { OfficeSaves 'Y:' 'excel-y.xlsx' 'ReplaceFile' }
  Step 'the open document rewritten in place, 5 saves, Y:' { OfficeSaves 'Y:' 'place-y.pptx' 'in place' }
  Step 'Word''s order, 5 saves, on filex''s own drive Z:' { OfficeSaves 'Z:' 'word-z.docx' 'renames' }
  Step 'Excel''s order, 5 saves, on Z:' { OfficeSaves 'Z:' 'excel-z.xlsx' 'ReplaceFile' }
  Step 'in place, 5 saves, on Z:' { OfficeSaves 'Z:' 'place-z.pptx' 'in place' }
  Step 'Word''s order with 12 MB, 5 saves, Y:' { OfficeSaves 'Y:' 'word-large.docx' 'renames' 5 12000 } -Quiet

  Step 'what the lock does: a document open for writing on Y:, and others' {
    PutDirect 'lock.docx' (Docx 'lock' 20)
    $h = [W32]::Open('Y:\lock.docx', $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
    try {
      Start-Sleep 1
      "written by somebody without the lock: $((Dav PUT 'lock.docx' (Bytes 'x')).status)"
      "deleted by somebody without the lock: $((Dav DELETE 'lock.docx' $null).status)"
      "renamed by somebody without the lock: $((Dav MOVE 'lock.docx' $null @{ Destination = (Url 'lock2.docx') }).status)"
      "read by somebody else: $((Dav GET 'lock.docx' $null).status)"
      "opened for writing through the other drive: $(try { [W32]::Close([W32]::Open('Z:\lock.docx', $rw, 3, [W32]::OPEN_EXISTING, [W32]::NORMAL)); 'allowed' } catch { $_.Exception.GetBaseException().Message })"
      "opened for reading through the other drive: $(try { [W32]::Close([W32]::Open('Z:\lock.docx', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL)); 'allowed' } catch { $_.Exception.GetBaseException().Message })"
    } finally { [W32]::Close($h) }
    Start-Sleep 2
    "written by somebody else once it is closed: $((Dav PUT 'lock.docx' (Bytes 'x')).status)"
  }
  Step 'a document open for reading only: is there a lock?' {
    PutDirect 'readonly.docx' (Docx 'ro' 20)
    $h = [W32]::Open('Y:\readonly.docx', [W32]::READ, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
    try { Start-Sleep 1; "written by somebody else meanwhile: $((Dav PUT 'readonly.docx' (Bytes 'x')).status)" } finally { [W32]::Close($h) }
  }
  Step 'the document is locked by another client: opening it' {
    PutDirect 'taken.docx' (Docx 'taken' 20)
    $a = Dav LOCK 'taken.docx' (Bytes '<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>other</D:owner></D:lockinfo>') @{ Timeout = 'Second-600' }
    "the other client's LOCK: $($a.status)"
    "open for writing: $(try { [W32]::Close([W32]::Open('Y:\taken.docx', $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)); 'allowed' } catch { $_.Exception.GetBaseException().Message })"
    "open for reading: $(try { [W32]::Close([W32]::Open('Y:\taken.docx', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL)); 'allowed' } catch { $_.Exception.GetBaseException().Message })"
  }

  foreach ($code in 403, 409, 423, 507) {
    Step "a save the mount refuses with $code after the lock: which call tells the program" {
      $n = "refuse$code.txt"; $said = @()
      $h = [W32]::Open("Y:\$n", $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL)
      $said += try { [W32]::Put($h, (Bytes 'lost')); 'WriteFile: no error' } catch { $_.Exception.GetBaseException().Message }
      $said += try { [W32]::Flush($h); 'FlushFileBuffers: no error' } catch { $_.Exception.GetBaseException().Message }
      $said += try { [W32]::Close($h); 'CloseHandle: no error' } catch { $_.Exception.GetBaseException().Message }
      $h = [W32]::Open("Y:\second-$n", $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL)
      $said += try { [W32]::Put($h, (Bytes 'lost')); [W32]::Close($h); 'without a flush, CloseHandle: no error' } catch { "without a flush: $($_.Exception.GetBaseException().Message)" }
      $said += try { [IO.File]::WriteAllText("$work\src.txt", 'lost'); Copy-Item "$work\src.txt" "Y:\copied-$n"; 'Copy-Item: no error' } catch { "Copy-Item: $($_.Exception.GetBaseException().Message)" }
      $said
      Start-Sleep 3
      $a = Dav GET $n $null; "left in the mount: status $($a.status), $($a.body.Length) bytes"
    }
  }

  foreach ($d in 'Y:', 'Z:') {
    Step "changed elsewhere after it was read through ${d}: when is the new content opened" {
      foreach ($case in 'another length', 'the same length') {
        $n = "fresh-$($d[0])-$($case.Length).docx"
        $a = Docx 'old' 40
        if ($case -eq 'another length') { $b = Docx 'new' 60 } else { $b = [byte[]]$a.Clone(); $b[900] = $b[900] -bxor 1 }
        PutDirect $n $a
        if ((Sha ([IO.File]::ReadAllBytes("$d\$n"))) -ne (Sha $a)) { throw 'the first reading is not what is there' }
        Start-Sleep 2; PutDirect $n $b; $expected[$n] = Sha $b
        "${case}: $(SeenAfter "$d\$n" (Sha $b))"
      }
      $n = "fresh-saved-$($d[0]).txt"
      [IO.File]::WriteAllText("$d\$n", 'saved here'); Start-Sleep 2
      PutDirect $n (Bytes 'saved elsewhere'); $expected[$n] = Sha (Bytes 'saved elsewhere')
      "a file last saved through the drive: $(SeenAfter "$d\$n" (Sha (Bytes 'saved elsewhere')))"
    } -Quiet
  }
  Step 'changed elsewhere while it is open for reading: the open handle and a new one' {
    PutDirect 'openread.txt' (Bytes 'the old text')
    $h = [W32]::Open('Y:\openread.txt', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL)
    try {
      [void][W32]::Take($h, 3); PutDirect 'openread.txt' (Bytes 'the new text, longer')
      Start-Sleep 5; [W32]::Rewind($h)
      "the open handle, 5 s later: '$([Text.Encoding]::UTF8.GetString([W32]::Take($h, 100)))'"
      "opened again meanwhile: '$([IO.File]::ReadAllText('Y:\openread.txt'))'"
    } finally { [W32]::Close($h) }
    "after it was closed: $(SeenAfter 'Y:\openread.txt' (Sha (Bytes 'the new text, longer')))"
  } -Quiet
  Step 'listings: a file added and one deleted elsewhere, a name that was missing before' {
    [void](Dav MKCOL 'listed' $null); PutDirect 'listed/one.txt' (Bytes '1')
    [void][IO.Directory]::GetFiles('Y:\listed'); [void][IO.File]::Exists('Y:\listed\two.txt')
    PutDirect 'listed/two.txt' (Bytes '2'); $t = [Diagnostics.Stopwatch]::StartNew()
    $inList = $null; $opens = $null
    while ($t.Elapsed.TotalSeconds -lt 120 -and ($null -eq $inList -or $null -eq $opens)) {
      if ($null -eq $inList -and (@([IO.Directory]::GetFiles('Y:\listed')) -contains 'Y:\listed\two.txt')) { $inList = $t.Elapsed.TotalSeconds }
      if ($null -eq $opens) { try { [void][IO.File]::ReadAllText('Y:\listed\two.txt'); $opens = $t.Elapsed.TotalSeconds } catch {} }
      Start-Sleep -Milliseconds 500
    }
    "the new file is listed after $inList s and opens after $opens s"
    [void](Dav DELETE 'listed/one.txt' $null); $t.Restart(); $gone = $null
    while ($t.Elapsed.TotalSeconds -lt 120 -and $null -eq $gone) { if (@([IO.Directory]::GetFiles('Y:\listed')) -notcontains 'Y:\listed\one.txt') { $gone = $t.Elapsed.TotalSeconds }; Start-Sleep -Milliseconds 500 }
    "the deleted file leaves the listing after $gone s"
  } -Quiet

  Step 'the zone Windows puts the drive in (3 is what Protected View goes by)' { ShowZones }
  Step 'the same with 127.0.0.1 in the local intranet zone of this user (no administrator)' {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Ranges\FilexLab'
    [void](New-Item $k -Force); Set-ItemProperty $k ':Range' '127.0.0.1'; New-ItemProperty $k '*' -Value 1 -PropertyType DWord -Force | Out-Null
    try { ShowZones } finally { Remove-Item $k -Force }
  }

  # ---- a second account ------------------------------------------------------
  [void](New-Item -ItemType Directory -Force 'C:\lab\other')
  $opw = 'Ot' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!7q'
  net user labother $opw /add /y | Out-Null
  icacls 'C:\lab\other' /grant 'labother:(OI)(CI)M' | Out-Null
  Copy-Item "$PSScriptRoot\other.ps1" 'C:\lab\other\other.ps1'
  $other = [pscredential]::new('labother', (ConvertTo-SecureString $opw -AsPlainText -Force))
  $carrier = Start-Process pwsh "-NoProfile -Command `"Start-Sleep 90 # http://127.0.0.1:$port/$secret/`"" -PassThru -WindowStyle Hidden
  Step 'a second, ordinary account looks for the secret address' { AsOther "-Do look -Port $port -Carrier $($carrier.Id)" } -Quiet
  Step 'the second account, given the address' { AsOther "-Do given -Port $port -Secret $secret" } -Quiet
  if (-not $carrier.HasExited) { Stop-Process -Id $carrier.Id -Force }
  Step 'an ordinary account tries to raise the 50 MB limit' { AsOther "-Do limit -Port $port" } -Quiet

  # ---- limits ------------------------------------------------------------------
  foreach ($c in 500, 900, 1000, 1500, 3000) {
    [void](Dav MKCOL "many-$c" $null)
    foreach ($i in 1..$c) { PutDirect ("many-$c/Quarterly report {0:d4}.txt" -f $i) (Bytes "report $i") }
  }
  "the folders are made: $(Get-Date -Format HH:mm:ss)"
  BigFolders 'default' 500, 900, 1000, 1500, 3000
  BigFiles 'default' 49, 51
  Step 'default limit: Word''s order with a 51 MB document' { OfficeSaves 'Y:' 'word-51.docx' 'renames' 2 50000 } -Quiet

  # ---- the service ---------------------------------------------------------------
  Set-ItemProperty $params FileSizeLimitInBytes 4294967295 -Type DWord
  Set-ItemProperty $params FileAttributesLimitInBytes 20000000 -Type DWord
  BigFiles 'raised, service not restarted' 51
  Step 'the service restarted (as an administrator) with the drives mapped' {
    Restart-Service WebClient -Force; "service: $(ServiceState)"
    (net use | Out-String)
    "Y: $(SeenAfter 'Y:\a.txt' (Sha (Bytes 'copied')) 60)"; "Z: $(SeenAfter 'Z:\a.txt' (Sha (Bytes 'copied')) 60)"
  } -Quiet
  BigFolders 'raised' 1500, 3000
  BigFiles 'raised' 51, 300
  Step 'raised limit: Word''s order with a 51 MB document' { OfficeSaves 'Y:' 'word-51r.docx' 'renames' 2 50000 } -Quiet
  Step 'the service stopped with the drives mapped, then the drive used' {
    Stop-Service WebClient -Force; "service: $(ServiceState)"
    "Z: $(SeenAfter 'Z:\a.txt' (Sha (Bytes 'copied')) 60)"; "service afterwards: $(ServiceState)"
  } -Quiet
  Step 'the service stopped, and an ordinary account maps a drive' {
    Stop-Service WebClient -Force; "service before: $(ServiceState)"
    AsOther "-Do map -Port $port -Secret $secret"; "service after: $(ServiceState)"
  } -Quiet
  Step 'the service disabled, and an ordinary account maps a drive' {
    Stop-Service WebClient -Force; Set-Service WebClient -StartupType Disabled; "service before: $(ServiceState)"
    AsOther "-Do map -Port $port -Secret $secret"; "service after: $(ServiceState)"
    Set-Service WebClient -StartupType Manual
  } -Quiet
  Step 'the mount ended with Ctrl-C, then the vault read as another computer reads it' {
    StopMount; CheckVault
    "Z: afterwards: $(if (Test-Path 'Z:\') { 'still there' } else { 'gone' })"
  } -Quiet
} finally {
  EndLab
  net user labother /delete 2>&1 | Out-Null
  Report 'Windows'' WebDAV client on a mounted vault'
}
exit 0
