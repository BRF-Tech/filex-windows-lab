# Run by an ordinary account. smb.ps1 is the other half.
param([string]$Said, [string]$Pw, [string]$Do)
# Start-Process hands the administrator's environment down.
$home1 = "C:\Users\$([Environment]::UserName)"
$env:USERPROFILE = $home1; $env:APPDATA = "$home1\AppData\Roaming"; $env:LOCALAPPDATA = "$home1\AppData\Local"; $env:TEMP = "$home1\AppData\Local\Temp"; $env:TMP = $env:TEMP
$Bin = 'C:\lab\smb'; $Out = 'C:\lab\smb\out'
$env:PSModulePath = "$PSHOME\Modules;C:\Program Files\PowerShell\Modules;$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
function Say($t) { ($t | Out-String).TrimEnd() | Out-File -LiteralPath $Said -Append -Encoding utf8 }
function Run([string]$What) { # a command line, its words and its exit code
  $r = cmd /c "$What 2>&1"; $c = $LASTEXITCODE
  "exit ${c}: $((($r | Out-String).Trim() -replace '\s+', ' '))"
}
function Ask([string]$What) {
  $f = "C:\lab\ask\$([guid]::NewGuid().ToString('N'))"
  [IO.File]::WriteAllText("$f.tmp", $What); [IO.File]::Move("$f.tmp", "$f.ask")
  foreach ($i in 1..900) { if (Test-Path "$f.answer") { return [IO.File]::ReadAllText("$f.answer") }; Start-Sleep -Milliseconds 200 }
  'the administrator''s half did not answer'
}
function Map([string]$Drive, [string]$Server, [int]$Port, [string]$Word = $Pw, [string]$More = '/persistent:no') {
  $t = [Diagnostics.Stopwatch]::StartNew()
  "$(Run "net use $Drive \\$Server\SHARE $Word /user:lab /TCPPORT:$Port $More") ($($t.ElapsedMilliseconds) ms)"
}
function Off([string]$Drive) { [void](Run "net use $Drive /delete /y") }
function ReadsWithin([string]$Path, [int]$Seconds) {
  $t = [Diagnostics.Stopwatch]::StartNew(); $e = ''
  do { try { [void][IO.File]::ReadAllText($Path); return "after $([math]::Round($t.Elapsed.TotalSeconds, 1)) s" } catch { $e = $_.Exception.GetBaseException().Message }; Start-Sleep -Milliseconds 500 } while ($t.Elapsed.TotalSeconds -lt $Seconds)
  "NOT within $Seconds s: $e"
}
function Try1([string]$What, [scriptblock]$Body) {
  $t = [Diagnostics.Stopwatch]::StartNew()
  try { Say "${What}: $((& $Body | Out-String).Trim())  ($([math]::Round($t.Elapsed.TotalSeconds, 1)) s)" } catch { Say "${What}: ERROR $($_.Exception.GetBaseException().Message)  ($([math]::Round($t.Elapsed.TotalSeconds, 1)) s)" }
}

try {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  Say "account: $($id.Name.Split('\')[-1]); in the Administrators role: $((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
  $g = whoami /groups
  Say "Administrators group in the token: $([bool]($g -match 'S-1-5-32-544')); integrity: $((($g -match 'Mandatory Label') -replace '\s{2,}', ' ').Trim())"
  Say "privileges: $((whoami /priv | Where-Object { $_ -match '^Se' } | ForEach-Object { ($_ -split '\s+')[0] }) -join ', ')"

  switch ($Do) {
    'third' {
      Say "with the password, to see that the server is there: $(Map 'X:' 'localhost' 4455)"; Off 'X:'
      foreach ($w in '""', 'wrongpassword1') { Say "net use with the password ${w}: $(Map 'X:' '127.0.0.1' 4455 $w)"; Off 'X:' }
      Say "without a user name: $(Run 'net use X: \\127.0.0.1\SHARE /TCPPORT:4455 /persistent:no < nul')"
      Say "guest: $(Run 'net use X: \\127.0.0.1\SHARE "" /user:guest /TCPPORT:4455 /persistent:no')"
      Say "the first account's drive here: $(Test-Path 'S:\')"
      $c = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'smbd.exe', 'pwsh.exe' -and $_.ProcessId -ne $PID })
      Say "command lines of the other accounts it can read: $(@($c | Where-Object CommandLine).Count) of $($c.Count)"
    }
    'old' { # a Windows from before 24H2
      Say "net use /TCPPORT: $(Map 'X:' '127.0.0.1' 4455)"
      Say "New-SmbMapping -TcpPort: $(try { New-SmbMapping -LocalPath X: -RemotePath \\127.0.0.1\SHARE -TcpPort 4455 -ErrorAction Stop | Out-String } catch { "$($_.FullyQualifiedErrorId): $($_.Exception.Message)" })"
    }
    'connect' {
      foreach ($s in 'localhost', '127.0.0.1') {
        Say "net use X: \\$s\SHARE /TCPPORT:4455 /user:lab -> $(Map 'X:' $s 4455)"
        Try1 "  a file through \\$s" { [IO.File]::WriteAllText("X:\$s.txt", $s); [IO.File]::ReadAllText("X:\$s.txt") }
        if ($s -eq '127.0.0.1') { Say (Ask 'connections'); Say (Ask 'events') }
        Off 'X:'
        Try1 "New-SmbMapping -TcpPort, $s" { New-SmbMapping -LocalPath 'W:' -RemotePath "\\$s\SHARE" -TcpPort 4455 -UserName 'lab' -Password $Pw -Persistent $false -ErrorAction Stop | Format-List Status, LocalPath | Out-String; [IO.File]::ReadAllText("W:\$s.txt") }
        Off 'W:'
      }
      Say '== two drives, two ports, at once'
      Say "S: 127.0.0.1:4455 $(Map 'S:' '127.0.0.1' 4455)"
      Say "T: 127.0.0.1:4456 $(Map 'T:' '127.0.0.1' 4456)"
      Say "U: localhost:4456 $(Map 'U:' 'localhost' 4456)"
      Try1 '  both used' { [IO.File]::WriteAllText('S:\two.txt', 'S'); "$([IO.File]::ReadAllText('S:\two.txt'))$(foreach ($d in 'T:', 'U:') { if (Test-Path "$d\") { ", ${d} $([IO.File]::ReadAllText("$d\two.txt"))" } else { ", ${d} not there" } })" }
      Off 'T:'; Off 'U:'
      Say '== the server ends and comes back'
      Say "stopped: $(Ask 'halt 4455')"
      Say "while it is gone: $(ReadsWithin 'S:\two.txt' 5)"
      Say "started on the same port: $(Ask 'serve 4455')"
      Say "the same drive reads: $(ReadsWithin 'S:\two.txt' 90)"
      Off 'S:'
    }
    'reconnect' { # the server is gone and is started again on another port
      function Until([scriptblock]$Body, [int]$Seconds) { # tried until it says exit 0
        $t = [Diagnostics.Stopwatch]::StartNew(); $seen = @()
        do { $r = & $Body; $k = ($r -replace ' \(\d+ ms\)', '').Substring(0, [math]::Min(90, ($r -replace ' \(\d+ ms\)', '').Length)); if ($seen -notcontains $k) { $seen += $k }; if ($r -like 'exit 0*') { return "worked after $([math]::Round($t.Elapsed.TotalSeconds, 1)) s; answers on the way: $($seen -join ' | ')" }; Start-Sleep 2 } while ($t.Elapsed.TotalSeconds -lt $Seconds)
        "NOT within $Seconds s: $($seen -join ' | ')"
      }
      [IO.File]::WriteAllText('C:\lab\share\two.txt', 'two')
      Say "S: to 4455: $(Map 'S:' '127.0.0.1' 4455)"; Say "reads: $(ReadsWithin 'S:\two.txt' 5)"
      Say '== unmapped first, then the server ends and starts on another port'
      Off 'S:'; [void](Ask 'halt 4455'); [void](Ask 'serve 4457')
      Say "S: to 4457: $(Until { Map 'S:' '127.0.0.1' 4457 } 180)"; Say "reads: $(ReadsWithin 'S:\two.txt' 60)"
      Say '== the server dies under a mapped drive, starts on another port'
      [void](Ask 'halt 4457'); [void](Ask 'serve 4458')
      Say "S: before anything is done: $(ReadsWithin 'S:\two.txt' 5)"
      Off 'S:'; Say "after net use /delete, the other name (localhost): $(Until { Map 'L:' 'localhost' 4458 } 180)"; Off 'L:'
      Say "after net use /delete, the same name: $(Until { Map 'S:' '127.0.0.1' 4458 } 300)"; Say "reads: $(ReadsWithin 'S:\two.txt' 60)"
      Off 'S:'
      Say '== a persistent mapping, the workstation service restarted (not a restart of Windows)'
      Say "P: $(Map 'P:' '127.0.0.1' 4458 $Pw '/persistent:yes')"; [void](Ask 'workstation')
      Say "P: reads: $(ReadsWithin 'P:\two.txt' 60)"; Say "net use: $(Run 'net use')"
      Off 'P:'; Say "P: again: $(Until { Map 'P:' '127.0.0.1' 4458 } 120)"; Off 'P:'
    }
    { $_ -in 'EnableAlternativePorts', 'BlockNTLM' } { # one policy, before the client was ever used
      Say (Ask "policy $Do $(if ($Do -eq 'BlockNTLM') { 1 } else { 0 })"); [void](Ask 'workstation'); Start-Sleep 5
      foreach ($i in 1, 2) { foreach ($h in '127.0.0.1', 'localhost') { Say "  ${h}: net use $(Map 'X:' $h 4455)"; Off 'X:' } }
      Say "  New-SmbMapping: $(try { New-SmbMapping -LocalPath 'W:' -RemotePath '\\127.0.0.1\SHARE' -TcpPort 4455 -UserName 'lab' -Password $Pw -Persistent $false -ErrorAction Stop | Out-Null; 'OK' } catch { "$($_.Exception.HResult) $($_.Exception.Message)" })"; Off 'W:'
      Say (Ask 'events')
      [void](Ask "policy $Do off"); [void](Ask 'workstation'); Start-Sleep 5
      Say "  taken back: $(Map 'X:' '127.0.0.1' 4455)"; Off 'X:'
    }
    default {
      . 'C:\lab\smb\common.ps1'
      $ErrorActionPreference = 'Stop'
      # The other side here is the folder the server serves.
      function HoldsWithin([string]$Name, [string]$Sum, [int]$Seconds = 15) {
        $t = [Diagnostics.Stopwatch]::StartNew(); $got = ''
        do { $got = & "$Bin\labtool.exe" sum "C:\lab\share\$Name"; if ($got -eq $Sum) { return $t.ElapsedMilliseconds }; Start-Sleep -Milliseconds 100 } while ($t.Elapsed.TotalSeconds -lt $Seconds)
        throw "the server does not hold what was saved as $Name after $Seconds s: $got"
      }
      function PutDirect([string]$Name, [byte[]]$Body) { [IO.File]::WriteAllBytes("C:\lab\share\$Name", $Body) }
      function Dav([string]$Method, [string]$Name) { [pscustomobject]@{ status = $(if (Test-Path -LiteralPath "C:\lab\share\$Name") { 'still there' } else { 'gone' }); body = [byte[]]::new(0) } }
      if ($Do -ne 'slow') { Say "net use X: $(Map 'X:' '127.0.0.1' 4455)" }
      switch ($Do) {
        'files' {
          foreach ($mb in 49, 51, 1000, 5000) {
            $sum = & "$Bin\labtool.exe" gen -mb $mb -seed "a$mb" C:\lab\work\src.bin
            Try1 "copy $mb MB onto the drive" { [IO.File]::Copy('C:\lab\work\src.bin', "X:\f$mb.bin"); "whole on the server: $((& "$Bin\labtool.exe" sum "C:\lab\share\f$mb.bin") -eq $sum)" }
            Try1 "read $mb MB through the drive" { "whole: $((& "$Bin\labtool.exe" sum "X:\f$mb.bin") -eq $sum)" }
            if ($mb -le 1000) {
              $sum = & "$Bin\labtool.exe" gen -mb $mb -seed "b$mb" C:\lab\work\src.bin
              Try1 "copy $mb MB over it" { [IO.File]::Copy('C:\lab\work\src.bin', "X:\f$mb.bin", $true); "whole on the server: $((& "$Bin\labtool.exe" sum "C:\lab\share\f$mb.bin") -eq $sum); read back: $((& "$Bin\labtool.exe" sum "X:\f$mb.bin") -eq $sum)" }
            }
            [IO.File]::Delete('C:\lab\work\src.bin'); Try1 "delete $mb MB" { [IO.File]::Delete("X:\f$mb.bin"); 'done' }
          }
          [void](New-Item -ItemType Directory C:\lab\share\many)
          foreach ($i in 1..5000) { [IO.File]::WriteAllText(("C:\lab\share\many\Quarterly report {0:d4}.txt" -f $i), "report $i") }
          foreach ($n in 1, 2) { Try1 "list 5000 files, time $n" { "$(@([IO.Directory]::GetFiles('X:\many')).Count) names" } }
          Try1 'open and save one of them' { $f = 'X:\many\Quarterly report 0007.txt'; $a = [IO.File]::ReadAllText($f); [IO.File]::WriteAllText($f, 'saved'); "$a -> $([IO.File]::ReadAllText('C:\lab\share\many\Quarterly report 0007.txt'))" }
        }
        'behave' {
          Try1 'Word''s order (new file, two renames, delete), 5 saves' { OfficeSaves 'X:' 'word-x.docx' 'renames' }
          Try1 'Excel''s and PowerPoint''s order (ReplaceFile with a backup), 5 saves' { OfficeSaves 'X:' 'excel-x.xlsx' 'ReplaceFile' }
          Try1 'the open document rewritten in place, 5 saves' { OfficeSaves 'X:' 'place-x.pptx' 'in place' }
          Try1 'Word''s order with 65 MB, 5 saves' { OfficeSaves 'X:' 'large-x.docx' 'renames' 5 65000 }
          Try1 'a document open for writing: a second open for writing, and for reading' {
            PutDirect 'share.docx' (Bytes 'abc')
            $h = [W32]::Open('X:\share.docx', $rw, 1, [W32]::OPEN_EXISTING, [W32]::NORMAL)
            try {
              foreach ($a in $rw, [W32]::READ) { try { [W32]::Close([W32]::Open('X:\share.docx', $a, 3, [W32]::OPEN_EXISTING, [W32]::NORMAL)); 'allowed' } catch { $_.Exception.GetBaseException().Message } }
            } finally { [W32]::Close($h) }
          }
          Try1 'byte range lock: a second handle writes into it' {
            $a = [IO.File]::Open('X:\share.docx', 'Open', 'ReadWrite', 'ReadWrite'); $c = [IO.File]::Open('X:\share.docx', 'Open', 'ReadWrite', 'ReadWrite')
            try { $a.Lock(0, 3); try { $c.Write([byte[]](1, 2, 3), 0, 3); $c.Flush($true); 'allowed' } catch { "refused: $($_.Exception.GetBaseException().Message)" } } finally { $a.Dispose(); $c.Dispose() }
          }
          Try1 'the zone Windows puts it in (3 is what Protected View goes by)' {
            foreach ($u in 'X:\a.docx', '\\127.0.0.1\SHARE\a.docx', 'file://127.0.0.1/SHARE/a.docx') { "$([Zones]::Of($u))   $u" }
            [void](Map 'L:' 'localhost' 4455)
            foreach ($u in 'L:\a.docx', '\\localhost\SHARE\a.docx') { "$([Zones]::Of($u))   $u" }
            Off 'L:'
          }
          foreach ($case in 'another length', 'the same length') {
            Try1 "changed on the server after it was read, ${case}: the new content is opened" {
              $n = "fresh-$($case.Length).docx"; $a = Docx 'old' 40
              if ($case -eq 'another length') { $b = Docx 'new' 60 } else { $b = [byte[]]$a.Clone(); $b[900] = $b[900] -bxor 1 }
              PutDirect $n $a; if ((Sha ([IO.File]::ReadAllBytes("X:\$n"))) -ne (Sha $a)) { throw 'the first reading is not what is there' }
              Start-Sleep 2; PutDirect $n $b; SeenAfter "X:\$n" (Sha $b)
            }
          }
          Try1 'a new file on the server, opened by its name: never asked for, and asked for just before' {
            [void][IO.Directory]::GetFiles('X:\')
            [IO.File]::WriteAllText('C:\lab\share\new1.txt', 'n'); "never asked for: $(ReadsWithin 'X:\new1.txt' 90)"
            [void][IO.File]::Exists('X:\new2.txt'); [IO.File]::WriteAllText('C:\lab\share\new2.txt', 'n'); "asked for just before: $(ReadsWithin 'X:\new2.txt' 90)"
          }
          Try1 'the notice Explorer lives on: a file made, changed, deleted on the server' {
            [void](New-Item -ItemType Directory C:\lab\share\watched)
            $w = [IO.FileSystemWatcher]::new('X:\watched'); $w.NotifyFilter = 'FileName, LastWrite, Size'
            foreach ($e in 'Created', 'Changed', 'Deleted') { Register-ObjectEvent $w $e -SourceIdentifier $e }
            $w.EnableRaisingEvents = $true; Start-Sleep 1
            $steps = @(@('Created', { [IO.File]::WriteAllText('C:\lab\share\watched\n.txt', 'a') }), @('Changed', { [IO.File]::WriteAllText('C:\lab\share\watched\n.txt', 'longer') }), @('Deleted', { [IO.File]::Delete('C:\lab\share\watched\n.txt') }), @('Created', { [IO.File]::WriteAllText('C:\lab\share\watched\second.txt', 'a') }))
            foreach ($s in $steps) { Get-Event | Remove-Event; $t = [Diagnostics.Stopwatch]::StartNew(); & $s[1]; $got = Wait-Event -SourceIdentifier $s[0] -Timeout 30; if ($got) { "$($s[0]) after $([math]::Round($t.Elapsed.TotalSeconds, 1)) s" } else { "$($s[0]): no notice in 30 s" }; Start-Sleep 5 }
            $w.Dispose()
          }
        }
        'slow' {
          Say "the server that answers CLOSE after 3 minutes: $(Map 'V:' '127.0.0.1' 4456)"
          $beat = Start-ThreadJob { $max = 0; $n = 0; $bad = @(); $end = [DateTime]::UtcNow.AddMinutes(11); while ([DateTime]::UtcNow -lt $end -and -not (Test-Path C:\lab\work\beat-stop)) { $t = [Diagnostics.Stopwatch]::StartNew(); try { [IO.File]::WriteAllText('V:\beat.txt', "$n"); [void][IO.Directory]::GetFiles('V:\') } catch { $bad += $_.Exception.GetBaseException().Message }; $max = [math]::Max($max, $t.ElapsedMilliseconds); $n++; Start-Sleep 2 }; "$n writes and listings meanwhile, the slowest $max ms, $($bad.Count) errors $($bad | Select-Object -First 2)" }
          Try1 'WriteFile, FlushFileBuffers, CloseHandle, one document' {
            $b = Docx 'slow' 300
            $h = [W32]::Open('V:\slowclose1.docx', $rw, 0, [W32]::CREATE_NEW, [W32]::NORMAL)
            [W32]::Put($h, $b); $t = [Diagnostics.Stopwatch]::StartNew(); [W32]::Flush($h); "Flush $($t.ElapsedMilliseconds) ms"
            $t.Restart(); try { [W32]::Close($h); "CloseHandle: no error, $([math]::Round($t.Elapsed.TotalSeconds, 1)) s" } catch { "$($_.Exception.GetBaseException().Message), $([math]::Round($t.Elapsed.TotalSeconds, 1)) s" }
            $t.Restart(); "opened again: $(try { (Sha ([IO.File]::ReadAllBytes('V:\slowclose1.docx'))) -eq (Sha $b) } catch { $_.Exception.GetBaseException().Message }) after $([math]::Round($t.Elapsed.TotalSeconds, 1)) s"
          }
          Try1 'a file copied, then renamed over (Word''s order)' {
            [IO.File]::WriteAllText('V:\doc.docx', 'old'); [IO.File]::WriteAllBytes('C:\lab\work\s.bin', (Docx 'slow2' 300))
            [IO.File]::Copy('C:\lab\work\s.bin', 'V:\slowclose2.tmp'); 'copied'; [IO.File]::Move('V:\doc.docx', 'V:\old.tmp'); [IO.File]::Move('V:\slowclose2.tmp', 'V:\doc.docx'); [IO.File]::Delete('V:\old.tmp')
            "the document: $((& "$Bin\labtool.exe" sum 'V:\doc.docx') -eq (& "$Bin\labtool.exe" sum 'C:\lab\work\s.bin'))"
          }
          [IO.File]::WriteAllText('C:\lab\work\beat-stop', ''); Say ($beat | Wait-Job -Timeout 200 | Receive-Job)
          Say (Ask 'events'); Off 'V:'
        }
        'office' {
          $env:LAB_TAG = [guid]::NewGuid().ToString('N'); $env:LAB_TAG | Set-Content C:\lab\work\needles.txt -Encoding utf8NoBOM
          $prog = 'C:\Program Files\LibreOffice\program'
          $so = Start-Process "$prog\soffice.exe" '--headless --norestore --nologo --nofirststartwizard --nodefault --accept="socket,host=127.0.0.1,port=2002;urp;"' -PassThru
          $ErrorActionPreference = 'Continue'
          $r = & "$prog\python.exe" 'C:\lab\smb\office.py' 'X:' 'C:\lab\share' "$Bin\labtool.exe" 'C:\lab\work\needles.txt' ([IO.Path]::GetTempPath().TrimEnd('\')) "$env:APPDATA\LibreOffice" 2>&1
          Say $r; Say "office.py exited $LASTEXITCODE"; Say "soffice: ended $($so.HasExited) $(if ($so.HasExited) { $so.ExitCode })"
          Get-Process soffice, soffice.bin -ErrorAction SilentlyContinue | Stop-Process -Force
          Start-Sleep 3; Say '== the disk after LibreOffice was ended by force'; Say (Ask 'scan ended')
        }
        'traces' {
          $tag = [guid]::NewGuid().ToString('N'); $line = { param($w) "the quick brown $w fox of $tag" }
          @('opened', 'saved', 'document' | ForEach-Object { & $line $_ }) | Set-Content C:\lab\work\needles.txt -Encoding utf8NoBOM
          PutDirect 'opened.txt' (Bytes ((& $line 'opened') * 2000)); $d = Docx (& $line 'document') 300; PutDirect 'read.docx' $d
          "sha256:$(Sha $d) read.docx" | Add-Content C:\lab\work\needles.txt
          $r1 = [W32]::Open('X:\opened.txt', [W32]::READ, 7, [W32]::OPEN_EXISTING, [W32]::NORMAL); [void][W32]::Take($r1, 100000)
          [void][IO.File]::ReadAllBytes('X:\read.docx')
          $w1 = [W32]::Open('X:\saved.txt', $rw, 1, [W32]::CREATE_NEW, [W32]::NORMAL); [W32]::Put($w1, (Bytes (& $line 'saved'))); [W32]::Flush($w1)
          Say '== files open'; Say (Ask 'scan open')
          [W32]::Close($r1); [W32]::Close($w1)
          Start-Sleep 60; Say '== closed 1 minute ago'; Say (Ask 'scan closed 1')
          Start-Sleep 1740; Say '== closed 30 minutes ago'; Say (Ask 'scan closed 30')
          Off 'X:'; Say '== the drive is gone'; Say (Ask 'scan gone')
        }
      }
      Off 'X:'
    }
  }
} catch { Say "ended: $($_.Exception.GetBaseException().Message) $($_.ScriptStackTrace)" }
