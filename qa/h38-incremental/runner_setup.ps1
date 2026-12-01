# Runner-only acquisition, derived from verified #61 prepare-successor.ps1.
param([Parameter(Mandatory=$true)][string]$RecipeCommit,[Parameter(Mandatory=$true)][string]$RecipeTree)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Runner only' }
$root = Join-Path $env:RUNNER_TEMP "MontaraV2Lab"
if (Test-Path -LiteralPath $root) { throw 'Scratch already exists' }
$dotnet = (Get-Command dotnet.exe -CommandType Application -ErrorAction Stop).Source
$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'System curl absent' }
$u = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($u); $acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @($u,$system)) {
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
# Apply private ACL at creation, not after writing anything.
[void][System.IO.FileSystemAclExtensions]::CreateDirectory($acl,$root)
$actual = Get-Acl -LiteralPath $root
if ($actual.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $u.Value -or !$actual.AreAccessRulesProtected) { throw 'Private ACL root' }
foreach ($ace in $actual.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
    if ($ace.IdentityReference.Value -notin @($u.Value,$system.Value) -or $ace.AccessControlType -ne 'Allow') { throw 'Unexpected ACL' }
}
if ((Get-Item -LiteralPath $root).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Reparse root' }
function Need-Exit($stage) { if ($LASTEXITCODE -ne 0) { throw "$stage failed rc=$LASTEXITCODE" } }
function Hash($p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-Fixed($uri,$out,[long]$limit) {
    if (Test-Path -LiteralPath $out) { throw 'Exclusive download required' }
    & $curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 --max-filesize $limit --output $out $uri
    Need-Exit 'DOWNLOAD'
    if ((Get-Item -LiteralPath $out).Length -gt $limit) { throw 'Download bound' }
}
Write-Output 'INCREMENTAL_SCOPE=WINDOWS_RUNNER_SCRATCH_ONLY; BASELINE_FORMAT2_SETUP; AV_RENDERS=0; PUBLIC_BINARY_UPLOADS=0'
$nu = Join-Path $root 'python.3.12.10.nupkg'
Get-Fixed 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' $nu 50000000
$nuHash=Hash $nu
if ($nuHash -ne '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8') { throw 'NuGet differs from accredited candidate' }
Write-Output ("NUGET_SHA256=" + $nuHash)
# Official repository URL + package signature and ID/version metadata. No signature bypass.
& $dotnet nuget verify $nu --all
Need-Exit 'NUGET_SIGNATURE'
Write-Output 'NUGET_SIGNATURE=PASS'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [System.IO.Compression.ZipFile]::OpenRead($nu)
try {
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [long]$total=0
    if ($z.Entries.Count -gt 30000) { throw 'NuGet member count' }
    foreach ($e in $z.Entries) {
        $n=$e.FullName
        if (!$seen.Add($n)) { throw 'Duplicate NuGet entry' }
        $total += $e.Length
        if ($total -gt 1000000000) { throw 'NuGet expansion bound' }
        if ($n -eq 'tools/' -or $n -notmatch '^tools/') { continue }
        $parts=$n.TrimEnd('/').Split('/')
        if ($parts.Count -lt 2 -or $n.Contains('\') -or $n.Contains(':')) { throw 'Invalid NuGet path' }
        foreach ($part in $parts) {
            if (!$part -or $part -in @('.','..') -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^[Cc][Oo][Nn](\.|$)|^[Pp][Rr][Nn](\.|$)|^[Aa][Uu][Xx](\.|$)|^[Nn][Uu][Ll](\.|$)|^(COM|LPT)[1-9](\.|$)') { throw 'Invalid NuGet segment' }
        }
        if ((($e.ExternalAttributes -shr 16) -band 0xF000) -notin @(0,0x8000,0x4000)) { throw 'Nonregular NuGet entry' }
        $dest=Join-Path $root ('runtime\' + (($parts | Select-Object -Skip 1) -join '\'))
        if ($n.EndsWith('/')) { [void][IO.Directory]::CreateDirectory($dest); continue }
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
        $input=$e.Open()
        try {
            $output=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $input.CopyTo($output) } finally { $output.Dispose() }
        } finally { $input.Dispose() }
    }
    $nuspec=@($z.Entries | Where-Object { $_.FullName -eq 'python.nuspec' })
    if ($nuspec.Count -ne 1 -or $nuspec[0].Length -gt 65536) { throw 'NuGet identity absent' }
    $reader=[IO.StreamReader]::new($nuspec[0].Open())
    try { [xml]$meta=$reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($meta.package.metadata.id -ne 'python' -or $meta.package.metadata.version -ne '3.12.10') { throw 'NuGet identity mismatch' }
} finally { $z.Dispose() }
$py=Join-Path $root 'runtime\python.exe'
if (!(Test-Path -LiteralPath $py -PathType Leaf)) { throw 'Private Python missing' }
$pyHash=Hash $py
if ($pyHash -ne '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') { throw 'Python differs from accredited candidate' }
Write-Output ("PRIVATE_PYTHON_SHA256=" + $pyHash)
$ff=Join-Path $root 'ffmpeg-9.1.zip'
Get-Fixed 'https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip' $ff 119467219
if ((Get-Item -LiteralPath $ff).Length -ne 119467219 -or (Hash $ff) -ne 'b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd') { throw 'Gyan archive digest mismatch' }
Write-Output 'GYAN_ARCHIVE=PASS'
# Exact historical wrapper, read-only Actions token; curl does not forward
# authorization to a different host on redirect (no --location-trusted).
$wrapper=Join-Path $root 'historical.zip'
if (!$env:H37_ARTIFACT_TOKEN) { throw 'Read-only Actions token absent' }
& $curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 --max-filesize 113956872 --header ("Authorization: Bearer " + $env:H37_ARTIFACT_TOKEN) --header 'Accept: application/vnd.github+json' --output $wrapper 'https://api.github.com/repos/Montara-Projects/Montara-Core/actions/artifacts/15421600096/zip'
Need-Exit 'HISTORICAL_ARTIFACT_DOWNLOAD'
Remove-Item Env:H37_ARTIFACT_TOKEN
if ((Get-Item -LiteralPath $wrapper).Length -ne 113956872 -or (Hash $wrapper) -ne '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') { throw 'Historical wrapper mismatch' }
Write-Output 'HISTORICAL_WRAPPER=PASS'

# Exact MinGit provider previously accredited; do not use runner-global Git for the install.
$mg=Join-Path $root 'mingit.zip'
Get-Fixed 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-64-bit.zip' $mg 39849768
if((Get-Item -LiteralPath $mg).Length -ne 39849768 -or (Hash $mg) -ne '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd'){throw 'MinGit archive mismatch'}
$z=[IO.Compression.ZipFile]::OpenRead($mg)
try {
 $seen=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 [long]$total=0
 foreach($e in $z.Entries){
  $n=$e.FullName.TrimEnd('/');$total+=$e.Length
  if(!$seen.Add($n) -or $n -match '(^/|\\|:|(^|/)\.\.?(/|$))' -or ($n.Split('/') | Where-Object { !$_.Length -or $_.EndsWith('.') -or $_.EndsWith(' ') -or $_ -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)' }) -or (($e.ExternalAttributes -shr 16) -band 0xF000) -notin @(0,0x8000,0x4000)){throw 'MinGit member denied'}
 }
 if($z.Entries.Count -gt 30000 -or $total -gt 500000000){throw 'MinGit bounds'}
}finally{$z.Dispose()}
[IO.Compression.ZipFile]::ExtractToDirectory($mg,(Join-Path $root 'git'))
$git=Join-Path $root 'git\cmd\git.exe'
if((Hash $git) -ne '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48'){throw 'MinGit executable mismatch'}
foreach($n in @('checkouts','home','tmp','localdata','appdata','updates')){
 [void][IO.Directory]::CreateDirectory((Join-Path $root $n))
}
$env:PATH=(Split-Path -Parent $git)+';'+(Join-Path $root 'runtime')+';'+(Join-Path $env:SystemRoot 'System32')+';'+$env:SystemRoot
foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
$env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
$env:LOCALAPPDATA=Join-Path $root 'localdata';$env:APPDATA=Join-Path $root 'appdata'
$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL';$env:PIP_DISABLE_PIP_VERSION_CHECK='1'
function G([string[]]$a){$v=& $git @a;if($LASTEXITCODE -ne 0){throw 'private Git failed'};return ($v -join [Environment]::NewLine).Trim()}
function Fetch([string]$path,[string]$url,[string]$commit,[string]$tree){
 [void](G @('init','--template=',$path))
 [void](G @('-C',$path,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags',$url,$commit))
 [void](G @('-C',$path,'-c','core.hooksPath=NUL','checkout','--detach',$commit))
 if((G @('-C',$path,'rev-parse','HEAD')) -ne $commit -or (G @('-C',$path,'rev-parse','HEAD^{tree}')) -ne $tree -or (G @('-C',$path,'status','--porcelain','--untracked-files=all'))){throw 'checkout mismatch'}
}
$repo='https://github.com/Montara-Projects/Montara-Core.git'
Fetch (Join-Path $root 'checkouts\core') $repo '8acd735d5699cdbfa1917437bb158bbec8bae2f5' 'b529cf5e5b6e3b630fff3f7104250a0cb0e4b516'
Fetch (Join-Path $root 'checkouts\recipe') $repo 'cc32dea54b5d284ee8286c435a5cf4c8fbeec4a9' 'd7b329b1fd5d6c21f4c453744d4c038bbe754500'
Fetch (Join-Path $root 'checkouts\renderer') 'https://github.com/Montara-Projects/Montara.git' '1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d' '08d1f8698f105b3dd5d972880a15b810b751f55f'
Fetch (Join-Path $root 'checkouts\engine') 'https://github.com/amehcgracia-byte/zucker_videos.git' '9af275b18535005e36bd289a68ceb4a1d2f6c506' '6f128e48e8691b613e8694ef9de14386bbcb7cda'
$u=Join-Path (Join-Path $root 'updates') $RecipeCommit
[void][IO.Directory]::CreateDirectory($u)
$recipe=Join-Path $u 'recipe'
Fetch $recipe $repo $RecipeCommit $RecipeTree
Write-Output 'EXACT_PRIVATE_CHECKOUTS=PASS'
# Actual Windows PowerShell 5.1 parser and physical admission guard refusal on hosted Server.
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script=Join-Path $recipe 'release\companion-h3.8-incremental\update.ps1'
& $ps -NoProfile -File (Join-Path $PSScriptRoot 'ps51-check.ps1') -Script $script -RecipeCommit $RecipeCommit -RecipeTree $RecipeTree
Need-Exit 'POWERSHELL51'
# Old baseline setup and real incremental work in one scratch root.
[string[]]$a=@('-I','-B',(Join-Path $PSScriptRoot 'runner_gate.py'),'prepare',$root,$RecipeCommit,$RecipeTree)
& $py @a
Need-Exit 'INCREMENTAL_RUNNER'
Write-Output 'INCREMENTAL_RUNNER_COMPLETE; NO_BINARY_UPLOAD'
