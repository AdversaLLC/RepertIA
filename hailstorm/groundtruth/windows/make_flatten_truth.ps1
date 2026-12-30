<#
Hailstorm ground-truth generator: flattened-folder and version-history scenarios on real NTFS.

Run INSIDE a throw-away Windows 10/11 VM, as Administrator, on a SEPARATE data disk.
Never run it on a machine or disk that holds anything you care about: it creates, edits,
moves and deletes files under the data volume.

Safety guards (the script refuses to run unless all hold):
  - the data volume is not the system drive
  - the data volume's label is exactly HSGT   (format it: Format-Volume -DriveLetter E -FileSystem NTFS -NewFileSystemLabel HSGT)
  - for -Scenario robocopy, the second volume's label is exactly HSGT2

Scenarios (one per run, on a freshly formatted data disk):
  shell     Explorer's own move engine (Shell.Application MoveHere), then empty folders deleted
  moveitem  PowerShell Move-Item, then empty folders deleted
  robocopy  robocopy /MOV from each folder to a SECOND volume (copy + delete, no rename records)

Output goes to -Out (default C:\hs-gt\<scenario>-<timestamp>), on the SYSTEM disk, so the
data disk image contains only the evidence. Copy that folder out with the image.

After the script finishes: shut the VM down, then on the host convert the DATA disk only:
  qemu-img convert -O raw data.vhdx case.img
  sha256sum case.img > case.img.sha256
  zstd -19 -T0 case.img
Upload case.img.zst, case.img.sha256 and the whole -Out folder.

Status: written 2026-12-17; NOT run (no Windows or PowerShell in the build sandbox).
Licence: AGPL-3.0-or-later (Hailstorm).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]$')] [string] $Data,
  [ValidateSet('shell','moveitem','robocopy')] [string] $Scenario = 'moveitem',
  [ValidatePattern('^[A-Za-z]$')] [string] $Other = '',
  [int] $Files = 2000,
  [int] $Depth = 6,
  [int] $Seed = 20261217,
  [int] $SafeSaveEdits = 60,
  [int] $InPlaceEdits = 60,
  [int] $ChurnRounds = 20,
  [switch] $SmallJournal,
  [switch] $NoSnapshot,
  [switch] $KeepEmptyDirs,
  [string] $Out = ''
)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

$DataRoot = "$($Data.ToUpper()):\"
if (-not $Out) { $Out = "C:\hs-gt\$Scenario-$(Get-Date -Format 'yyyyMMddTHHmmss')" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Log = Join-Path $Out 'ops.log'

function Now { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ') }
function Log([string]$m) { "$(Now)`t$m" | Add-Content -Encoding utf8 $Log; Write-Host $m }
function NextUsn([string]$vol) {
  $o = fsutil usn queryjournal "$($vol):" 2>&1 | Out-String
  if ($o -match 'Next Usn\s*:\s*(0x[0-9a-fA-F]+)') { return [Convert]::ToUInt64($Matches[1].Substring(2),16) }
  return $null
}
function FileId([string]$p) {
  $o = fsutil file queryfileid "$p" 2>&1 | Out-String
  if ($o -match '(0x[0-9a-fA-F]+)') { return $Matches[1] }
  return ''
}
function Sha256([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

# ---------- guards ----------
$sysLetter = $env:SystemDrive.Substring(0,1).ToUpper()
if ($Data.ToUpper() -eq $sysLetter) { throw "Refusing: $DataRoot is the system drive." }
$vol = Get-Volume -DriveLetter $Data
if ($vol.FileSystemLabel -ne 'HSGT') { throw "Refusing: volume $DataRoot label is '$($vol.FileSystemLabel)', expected HSGT." }
if ($vol.FileSystem -ne 'NTFS') { throw "Refusing: $DataRoot is $($vol.FileSystem), expected NTFS." }
if ($Scenario -eq 'robocopy') {
  if (-not $Other) { throw "robocopy scenario needs -Other <drive letter> (label HSGT2)." }
  $ov = Get-Volume -DriveLetter $Other
  if ($ov.FileSystemLabel -ne 'HSGT2') { throw "Refusing: volume $($Other):\ label is '$($ov.FileSystemLabel)', expected HSGT2." }
}
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }

$rng = [System.Random]::new($Seed)
$GT = Join-Path $DataRoot 'GT'
$Tree = Join-Path $GT 'Projects'
$Flat = Join-Path $GT 'Flat'

# ---------- environment record ----------
$runInfo = [ordered]@{
  script_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLower()
  scenario = $Scenario; seed = $Seed; files = $Files; depth = $Depth
  os = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber)
  data_volume = $DataRoot; other_volume = $Other
  started_utc = (Now)
}
(fsutil fsinfo ntfsinfo "$($Data):" | Out-String) | Set-Content -Encoding utf8 (Join-Path $Out 'ntfsinfo.txt')
Log "start scenario=$Scenario seed=$Seed"

# ---------- journal ----------
if ($SmallJournal) {
  fsutil usn deletejournal /d "$($Data):" | Out-Null
  fsutil usn createjournal m=1048576 a=262144 "$($Data):" | Out-Null
  Log 'usn journal recreated small: max=1 MiB alloc delta=256 KiB'
} else {
  fsutil usn createjournal m=33554432 a=8388608 "$($Data):" 2>&1 | Out-Null
}
(fsutil usn queryjournal "$($Data):" | Out-String) | Set-Content -Encoding utf8 (Join-Path $Out 'journal_start.txt')

# ---------- build tagged tree ----------
$words = 'alpha','bravo','charlie','delta','echo','fox','golf','hotel','india','juliet','kilo','lima','mike','nov','oscar','papa','q','romeo','sierra','tango','umbrella','victor','whisky','xray','yankee','zulu','Reports','Invoices','Photos','Drafts','Code','Notes','Archive','2024','2025','Client A','Client B','Final','old'
$dirs = [System.Collections.Generic.List[string]]::new()
$dirs.Add($Tree)
New-Item -ItemType Directory -Force -Path $Tree | Out-Null
for ($i = 0; $i -lt [Math]::Max(40, [int]($Files / 25)); $i++) {
  $parent = $dirs[$rng.Next($dirs.Count)]
  $levels = ($parent.Substring($Tree.Length) -split '\\' | Where-Object { $_ }).Count
  if ($levels -ge $Depth) { continue }
  $name = "$($words[$rng.Next($words.Count)])_$i"
  $d = Join-Path $parent $name
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  $dirs.Add($d)
}
Log "dirs=$($dirs.Count)"

$exts = '.txt','.md','.csv','.log','.dat','.bin'
$enc = [System.Text.Encoding]::ASCII
function Write-Tagged([string]$path, [int]$fid, [int]$ver, [int]$blocks, [string]$rel) {
  # Each 512-byte block names its file, version, block number and original relative path,
  # so any recovered byte range can be traced to ground truth (NIST mk-file idea).
  $buf = New-Object byte[] ($blocks * 512)
  for ($b = 0; $b -lt $blocks; $b++) {
    $tag = "HSGT|fid=$fid|ver=$ver|blk=$b|of=$blocks|path=$rel|"
    $t = $enc.GetBytes($tag.PadRight(510, '.') + "`r`n")
    [Array]::Copy($t, 0, $buf, $b * 512, [Math]::Min(512, $t.Length))
  }
  [System.IO.File]::WriteAllBytes($path, $buf)
}

$truth = [System.Collections.Generic.List[object]]::new()
$names = @{}
for ($f = 0; $f -lt $Files; $f++) {
  $d = $dirs[$rng.Next($dirs.Count)]
  # deliberate name collisions across folders (about 1 in 10) to exercise collision handling
  if ($f -gt 20 -and $rng.Next(10) -eq 0) { $base = "common_$($rng.Next(5))" } else { $base = "file_$f" }
  $name = $base + $exts[$rng.Next($exts.Count)]
  $p = Join-Path $d $name
  if (Test-Path -LiteralPath $p) { $name = "${base}_$f" + [IO.Path]::GetExtension($name); $p = Join-Path $d $name }
  # size mix: about 1 in 8 files fit in the MFT record (one block, under 700 bytes of content is not
  # guaranteed with 512-byte blocks, so a 1-block file may or may not be resident: recorded, not assumed)
  $blocks = if ($rng.Next(8) -eq 0) { 1 } else { 2 + $rng.Next(80) }
  $rel = $p.Substring($Tree.Length).TrimStart('\')
  Write-Tagged $p $f 1 $blocks $rel
  $truth.Add([pscustomobject]@{ fid = $f; rel_path = $rel; name = $name; blocks = $blocks; ver = 1 })
}
Log "files=$($truth.Count)"

# ---------- record truth BEFORE ----------
$usnBefore = NextUsn $Data
$rows = foreach ($t in $truth) {
  $p = Join-Path $Tree $t.rel_path
  $it = Get-Item -LiteralPath $p
  [pscustomobject]@{
    fid = $t.fid; rel_path = $t.rel_path; ntfs_file_id = (FileId $p); size = $it.Length; sha256 = (Sha256 $p)
    created_utc = $it.CreationTimeUtc.ToString('o'); modified_utc = $it.LastWriteTimeUtc.ToString('o'); ver = 1
  }
}
$rows | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $Out 'truth_files_before.csv')
$dirs | ForEach-Object {
  [pscustomobject]@{ rel_path = $_.Substring($Tree.Length).TrimStart('\'); ntfs_file_id = (FileId $_) }
} | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $Out 'truth_dirs_before.csv')
Log "truth before written; next_usn=$usnBefore"

# ---------- snapshot ----------
$shadow = $null
if (-not $NoSnapshot) {
  try {
    $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $DataRoot; Context = 'ClientAccessible' }
    if ($r.ReturnValue -eq 0) {
      $shadow = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
      Log "vss created id=$($r.ShadowID) install_date=$($shadow.InstallDate)"
    } else { Log "vss create failed return=$($r.ReturnValue) (VSS: not checked for this run)" }
  } catch { Log "vss create error: $($_.Exception.Message) (VSS: not checked for this run)" }
}

# ---------- versions: safe-save and in-place edits ----------
$edits = [System.Collections.Generic.List[object]]::new()
$pick = $truth | Sort-Object { $rng.Next() } | Select-Object -First ($SafeSaveEdits + $InPlaceEdits)
$i = 0
foreach ($t in $pick) {
  $p = Join-Path $Tree $t.rel_path
  $t.ver = 2
  $nb = [Math]::Max(1, $t.blocks + $rng.Next(-1, 6))
  if ($i -lt $SafeSaveEdits) {
    # Word-style safe save: write temp, delete original, rename temp over the name
    $tmp = Join-Path (Split-Path $p) ("~wrd{0:x4}.tmp" -f $i)
    Write-Tagged $tmp $t.fid 2 $nb $t.rel_path
    Remove-Item -LiteralPath $p
    Rename-Item -LiteralPath $tmp -NewName (Split-Path $p -Leaf)
    $kind = 'safe-save'
  } else {
    Write-Tagged $p $t.fid 2 $nb $t.rel_path
    $kind = 'in-place'
  }
  $t.blocks = $nb
  $edits.Add([pscustomobject]@{ utc = (Now); fid = $t.fid; rel_path = $t.rel_path; kind = $kind; new_ver = 2; new_blocks = $nb; sha256 = (Sha256 $p); ntfs_file_id = (FileId $p) })
  $i++
}
$edits | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $Out 'truth_versions.csv')
Log "edits: safe-save=$SafeSaveEdits in-place=$InPlaceEdits"

# ---------- flatten ----------
$usnFlatStart = NextUsn $Data
$moves = [System.Collections.Generic.List[object]]::new()
$dest = if ($Scenario -eq 'robocopy') { "$($Other.ToUpper()):\Flat" } else { $Flat }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Log "flatten start method=$Scenario dest=$dest next_usn=$usnFlatStart"

switch ($Scenario) {
  'shell' {
    $sh = New-Object -ComObject Shell.Application
    $ns = $sh.NameSpace($dest)
    foreach ($t in $truth) {
      $src = Join-Path $Tree $t.rel_path
      # 4 = no progress UI, 8 = rename on collision, 16 = yes to all, 1024 = no error UI
      $ns.MoveHere($src, 4 + 8 + 16 + 1024)
      $moves.Add([pscustomobject]@{ utc = (Now); fid = $t.fid; from = $t.rel_path; method = 'shell.MoveHere' })
    }
    Start-Sleep -Seconds 5  # MoveHere can return before the copy engine finishes
  }
  'moveitem' {
    foreach ($t in $truth) {
      $src = Join-Path $Tree $t.rel_path
      $target = Join-Path $dest (Split-Path $src -Leaf)
      $n = 1
      while (Test-Path -LiteralPath $target) {
        $target = Join-Path $dest ("{0} ({1}){2}" -f [IO.Path]::GetFileNameWithoutExtension($src), $n, [IO.Path]::GetExtension($src)); $n++
      }
      Move-Item -LiteralPath $src -Destination $target
      $moves.Add([pscustomobject]@{ utc = (Now); fid = $t.fid; from = $t.rel_path; method = 'Move-Item'; to = $target })
    }
  }
  'robocopy' {
    # files only per folder (no /S), so the tree is flattened; collisions are skipped and stay behind
    foreach ($d in $dirs) {
      $o = robocopy "$d" "$dest" /MOV /XC /XN /XO /R:0 /W:0 /NP /NJH /NJS 2>&1 | Out-String
      $moves.Add([pscustomobject]@{ utc = (Now); fid = ''; from = $d.Substring($Tree.Length).TrimStart('\'); method = 'robocopy /MOV'; to = $dest })
      Add-Content -Encoding utf8 (Join-Path $Out 'robocopy.log') $o
    }
  }
}
if (-not $KeepEmptyDirs) {
  # deleting the emptied folders is what destroys the visible tree
  Get-ChildItem -LiteralPath $Tree -Recurse -Directory | Sort-Object { $_.FullName.Length } -Descending |
    Where-Object { -not (Get-ChildItem -LiteralPath $_.FullName -Force) } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName; Add-Content -Encoding utf8 (Join-Path $Out 'deleted_dirs.txt') $_.FullName }
}
$moves | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $Out 'truth_moves.csv')
$usnFlatEnd = NextUsn $Data
Log "flatten end next_usn=$usnFlatEnd"

# ---------- truth AFTER: where every tagged file is now ----------
# Identify each file by its first block's tag, not by name, so collisions and renames cannot confuse it.
$after = foreach ($root in (@($Tree, $Flat, $dest) | Select-Object -Unique)) {
  if (-not (Test-Path -LiteralPath $root)) { continue }
  Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object {
    $fs = [System.IO.File]::OpenRead($_.FullName)
    try { $head = New-Object byte[] 200; [void]$fs.Read($head, 0, 200) } finally { $fs.Dispose() }
    $tag = $enc.GetString($head)
    $fid = if ($tag -match 'fid=(\d+)\|ver=(\d+)') { $Matches[1] } else { '' }
    [pscustomobject]@{ fid = $fid; now_path = $_.FullName; ntfs_file_id = (FileId $_.FullName); size = $_.Length; sha256 = (Sha256 $_.FullName) }
  }
}
$after | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $Out 'truth_files_after.csv')
Log "truth after written: $(@($after).Count) files located"

# ---------- churn: later activity that pushes the journal and reuses MFT records ----------
$Churn = Join-Path $DataRoot 'Churn'
New-Item -ItemType Directory -Force -Path $Churn | Out-Null
for ($r = 0; $r -lt $ChurnRounds; $r++) {
  for ($k = 0; $k -lt 50; $k++) {
    $p = Join-Path $Churn "c_${r}_$k.tmp"
    Write-Tagged $p (900000 + $r * 100 + $k) 1 (1 + $rng.Next(40)) "churn"
  }
  Get-ChildItem -LiteralPath $Churn -File | Sort-Object { $rng.Next() } | Select-Object -First 35 | Remove-Item
}
Log "churn rounds=$ChurnRounds (operation count, not elapsed days)"

# ---------- close out ----------
(fsutil usn queryjournal "$($Data):" | Out-String) | Set-Content -Encoding utf8 (Join-Path $Out 'journal_end.txt')
$runInfo.finished_utc = (Now)
$runInfo.usn = [ordered]@{ before = $usnBefore; flatten_start = $usnFlatStart; flatten_end = $usnFlatEnd; end = (NextUsn $Data) }
$runInfo.vss = if ($shadow) { [ordered]@{ id = $shadow.ID; install_date = "$($shadow.InstallDate)" } } else { 'none' }
$runInfo | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 (Join-Path $Out 'run.json')
Get-ChildItem -LiteralPath $Out -File | Where-Object Name -ne 'MANIFEST.sha256' | ForEach-Object {
  "$(Sha256 $_.FullName)  $($_.Name)"
} | Set-Content -Encoding ascii (Join-Path $Out 'MANIFEST.sha256')
Log "done. Shut the VM down and image the DATA disk only (see header)."
