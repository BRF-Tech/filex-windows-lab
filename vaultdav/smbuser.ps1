# Run by an ordinary account: maps X: from \\127.0.0.1\SHARE on another port and
# uses it. Windows PowerShell 5.1.
param([string]$Out, [string]$Port, [string]$User, [string]$Pw)
$say = New-Object System.Collections.ArrayList
function Say([string]$t) { [void]$say.Add($t) }
function Tried([string]$What, [scriptblock]$Body) {
  $t = [Diagnostics.Stopwatch]::StartNew()
  try { Say "${What}: $((& $Body | Out-String).Trim()) ($([math]::Round($t.Elapsed.TotalSeconds, 1)) s)" } catch { Say "${What}: ERROR $($_.Exception.GetBaseException().Message)" }
}
function Sha([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
Say "account: $($id.Name.Split('\')[-1]), administrator: $((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
if ($Pw -eq '-') { $r = cmd /c "net use X: \\127.0.0.1\SHARE `"`" /user:$User /TCPPORT:$Port /persistent:no 2>&1" }
else { $r = cmd /c "net use X: \\127.0.0.1\SHARE $Pw /user:$User /TCPPORT:$Port /persistent:no 2>&1" }
Say "net use /TCPPORT:$Port -> exit ${LASTEXITCODE}: $(($r | Out-String).Trim() -replace '\s+', ' ')"
if (Test-Path 'X:\') {
  Tried 'connection' { Get-SmbConnection -ErrorAction Stop | Format-List ServerName, ShareName, Dialect, Signed, Encrypted, UserName | Out-String }
  foreach ($mb in 1, 51, 300) {
    $b = New-Object byte[] ($mb * 1000000); (New-Object Random 7).NextBytes($b)
    [IO.File]::WriteAllBytes("C:\lab\smb\src.bin", $b); $want = Sha 'C:\lab\smb\src.bin'
    Tried "write $mb MB" { Copy-Item 'C:\lab\smb\src.bin' "X:\big-$mb.bin" -Force -ErrorAction Stop; 'copied' }
    Tried "read $mb MB" { Copy-Item "X:\big-$mb.bin" 'C:\lab\smb\back.bin' -Force -ErrorAction Stop; if ((Sha 'C:\lab\smb\back.bin') -eq $want) { 'whole' } else { 'OTHER BYTES' } }
    Remove-Item 'C:\lab\smb\src.bin', 'C:\lab\smb\back.bin' -ErrorAction SilentlyContinue
  }
  Tried 'rename over (new file, two renames, delete)' {
    [IO.File]::WriteAllText('X:\doc.docx', 'one'); [IO.File]::WriteAllText('X:\new.tmp', 'two')
    [IO.File]::Move('X:\doc.docx', 'X:\old.tmp'); [IO.File]::Move('X:\new.tmp', 'X:\doc.docx'); [IO.File]::Delete('X:\old.tmp'); [IO.File]::ReadAllText('X:\doc.docx')
  }
  Tried 'ReplaceFile' { [IO.File]::WriteAllText('X:\new2.tmp', 'three'); [IO.File]::Replace('X:\new2.tmp', 'X:\doc.docx', 'X:\bak.tmp'); [IO.File]::ReadAllText('X:\doc.docx') }
  Tried 'sharing: open for writing, denying writers; a second open for writing' {
    $a = [IO.File]::Open('X:\doc.docx', 'Open', 'ReadWrite', 'Read')
    try { try { $c = [IO.File]::Open('X:\doc.docx', 'Open', 'ReadWrite', 'ReadWrite'); $c.Close(); 'allowed' } catch { "refused: $($_.Exception.GetBaseException().Message)" } } finally { $a.Close() }
  }
  Tried 'byte range lock: a second handle writes into it' {
    $a = [IO.File]::Open('X:\doc.docx', 'Open', 'ReadWrite', 'ReadWrite'); $c = [IO.File]::Open('X:\doc.docx', 'Open', 'ReadWrite', 'ReadWrite')
    try { $a.Lock(0, 3); try { $c.Write([byte[]](1, 2, 3), 0, 3); $c.Flush(); 'allowed' } catch { "refused: $($_.Exception.GetBaseException().Message)" } } finally { $a.Close(); $c.Close() }
  }
  cmd /c 'net use X: /delete /y >nul 2>&1'
}
$say | Set-Content -LiteralPath $Out -Encoding UTF8
