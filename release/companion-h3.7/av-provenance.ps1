# H3.7 #60: compare authenticated Gyan archives, never execute media tools.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Runner only' }
$root=Join-Path $env:RUNNER_TEMP ("h37-av-"+$env:GITHUB_RUN_ID+"-"+$env:GITHUB_RUN_ATTEMPT)
if (Test-Path -LiteralPath $root) { throw 'Scratch already exists' }
$u=[Security.Principal.WindowsIdentity]::GetCurrent().User
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($u); $acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @($u,$system)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
[void][IO.Directory]::CreateDirectory($root)
Set-Acl -LiteralPath $root -AclObject $acl
$a=Get-Acl -LiteralPath $root
if ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $u.Value -or !$a.AreAccessRulesProtected) { throw 'Scratch ACL' }
foreach ($ace in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($ace.IdentityReference.Value -notin @($u.Value,$system.Value) -or $ace.AccessControlType -ne 'Allow') { throw 'Unexpected ACL' }
}
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse scratch' }
function Need-Exit($stage) { if ($LASTEXITCODE -ne 0) { throw "$stage failed rc=$LASTEXITCODE" } }
function Hash($p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
$seven=Join-Path $env:ProgramFiles '7-Zip\7z.exe'
foreach ($p in @($curl,$seven)) {
    if (!(Test-Path -LiteralPath $p -PathType Leaf)) { throw 'Required existing runner tool unavailable' }
    if ((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse tool' }
}
Write-Output ("EXTRACTOR_SHA256="+(Hash $seven))
Write-Output ("EXTRACTOR_VERSION="+(Get-Item -LiteralPath $seven).VersionInfo.FileVersion)
Write-Output 'EXTRACTOR_SOURCE=preinstalled GitHub hosted runner ProgramFiles/7-Zip; no installation'
$base='https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build'
$spec=@(
    @{ext='7z';size=36671021;sha='835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c'},
    @{ext='zip';size=119467219;sha='b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd'}
)
Write-Output 'PROVENANCE_SCOPE=ARCHIVES_AND_MEMBERS_ONLY; AV_EXECUTIONS=0; AV_RENDERS=0; PACKAGE_BUILDS=0'
foreach ($s in $spec) {
    $file=Join-Path $root ('gyan.'+$s.ext)
    & $curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 --max-filesize $s.size --output $file ($base+'.'+$s.ext)
    Need-Exit 'DOWNLOAD'
    if ((Get-Item -LiteralPath $file).Length -ne $s.size -or (Hash $file) -ne $s.sha) { throw 'Archive digest/size mismatch' }
    Write-Output ("ARCHIVE_"+$s.ext.ToUpperInvariant()+"_PASS bytes="+$s.size+" sha256="+$s.sha)
}
$zipPath=Join-Path $root 'gyan.zip'
$sevenPath=Join-Path $root 'gyan.7z'
$zDir=Join-Path $root 'from-zip'
$sDir=Join-Path $root 'from-7z'
[void][IO.Directory]::CreateDirectory($zDir)
[void][IO.Directory]::CreateDirectory($sDir)
# Only members named by the authenticated release, no general extraction.
$prefix='ffmpeg-9.1-essentials_build/'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z=[IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    if ($z.Entries.Count -gt 30000) { throw 'ZIP member count' }
    $all=@($z.Entries | ForEach-Object {$_.FullName})
    if (@($all | Sort-Object -Unique).Count -ne $all.Count) { throw 'Duplicate ZIP path' }
    $members=@(($prefix+'bin/ffmpeg.exe'),($prefix+'bin/ffprobe.exe'))
    $licenses=@($all | Where-Object { $_ -cmatch '^ffmpeg-9\.1-essentials_build/(LICENSE|LICENSE\.txt|COPYING|COPYING\.txt)$' })
    if ($licenses.Count -lt 1 -or $licenses.Count -gt 4) { throw 'Release license member absent/ambiguous' }
    $members+= $licenses
    foreach ($n in $members) {
        $es=@($z.Entries | Where-Object {$_.FullName -ceq $n})
        if ($es.Count -ne 1 -or $es[0].Length -le 0 -or $es[0].Length -gt 536870912) { throw 'ZIP exact member absent/invalid' }
        $e=$es[0]
        if ((($e.ExternalAttributes -shr 16) -band 0xF000) -notin @(0,0x8000)) { throw 'Nonregular ZIP member' }
        $dest=Join-Path $zDir ([IO.Path]::GetFileName($n))
        $input=$e.Open()
        try {
            $output=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try {$input.CopyTo($output)} finally {$output.Dispose()}
        } finally {$input.Dispose()}
    }
} finally {$z.Dispose()}
# Enumerate exact 7z names; compare normalized separators, never use wildcards.
$listing=@(& $seven l -slt -ba -- $sevenPath)
Need-Exit '7Z_LIST'
$raw=@($listing | Where-Object {$_ -cmatch '^Path = '} | ForEach-Object {$_.Substring(7)})
if ($raw.Count -lt 1 -or $raw.Count -gt 30000) { throw '7z list bounds' }
$norm=@($raw | ForEach-Object {$_.Replace('\','/')})
if (@($norm | Sort-Object -Unique).Count -ne $norm.Count) { throw 'Duplicate 7z path' }
$records=@()
foreach ($n in $members) {
    $idx=@(for ($i=0;$i -lt $norm.Count;$i++) {if ($norm[$i] -ceq $n) {$i}})
    if ($idx.Count -ne 1) { throw '7z exact member absent/ambiguous' }
    $name=[IO.Path]::GetFileName($n)
    $dest=Join-Path $sDir $name
    if (Test-Path -LiteralPath $dest) { throw 'Existing extraction destination' }
    & $seven e -bd -y -spd ("-o"+$sDir) -- $sevenPath $raw[$idx[0]] | Out-Null
    Need-Exit '7Z_EXACT_EXTRACT'
    $f=Get-Item -LiteralPath $dest
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Nonregular 7z member' }
    $zp=Join-Path $zDir $name
    $zh=Hash $zp; $sh=Hash $dest
    $zb=(Get-Item -LiteralPath $zp).Length
    $sb=$f.Length
    Write-Output ("MEMBER "+$n+" ZIP bytes="+$zb+" sha256="+$zh+" 7Z bytes="+$sb+" sha256="+$sh)
    if ($zb -ne $sb -or $zh -ne $sh) { throw 'Archive member mismatch' }
    $records+= @{member=$n;bytes=$zb;sha256=$zh}
}
foreach ($d in @($zDir,$sDir)) {
    if (@(Get-ChildItem -LiteralPath $d -Force).Count -ne $members.Count) { throw 'Unexpected extracted entries' }
}
Write-Output ('PROVENANCE_JSON='+(@{release='Gyan 9.1 essentials';source='FFmpeg 74e4393595';archives=$spec;members=$records;av_executions=0;renders=0;package_builds=0}|ConvertTo-Json -Depth 6 -Compress))
Write-Output 'AV_PROVENANCE_PASS=ARCHIVES_AND_MEMBERS_IDENTICAL; NOT_RUNTIME_ACCEPTANCE'
