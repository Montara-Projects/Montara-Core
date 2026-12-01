# H3.8 #62 -- proposed local laboratory bootstrap. No operation without explicit future approval.
# Windows PowerShell 5.1; no policy bypass, elevation, services, registry writes or global PATH changes.
[CmdletBinding()]
param(
 [ValidateSet('Preflight','Install','Experiment')][string]$Mode='Preflight',
 [string]$Wrapper,
 [string]$RecipeCommit,
 [string]$RecipeTree,
 [string]$CandidateSha256,
 [string]$Approval=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($MyInvocation.InvocationName -eq '.'){throw 'Launch in a separate PowerShell process; do not dot-source'}
function Need($ok,[string]$why){if(!$ok){throw $why}}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Plain([string]$p){
 $x=Get-Item -LiteralPath $p -Force
 Need ($x.FullName -eq [IO.Path]::GetFullPath($p)) 'noncanonical path'
 while($null -ne $x){
  Need (!(($x.Attributes -band [IO.FileAttributes]::ReparsePoint))) 'reparse ancestor denied'
  if($x -is [IO.FileInfo]){$x=$x.Directory}else{$x=$x.Parent}
 }
}
function RootAcl([string]$p){
 Plain $p
 $a=Get-Acl -LiteralPath $p
 $u=[Security.Principal.WindowsIdentity]::GetCurrent().User
 Need ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $u.Value -and $a.AreAccessRulesProtected) 'private owner/DACL'
 $own=$false
 foreach($ace in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  Need ($ace.IdentityReference.Value -in @($u.Value,'S-1-5-18') -and $ace.AccessControlType -eq 'Allow') 'unexpected ACL'
  if($ace.IdentityReference.Value -eq $u.Value -and ($ace.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl){$own=$true}
 }
 Need $own 'private owner rights missing'
}
function New-Private([string]$p){
 Need (!(Test-Path -LiteralPath $p)) 'existing root refused; preserve evidence'
 Plain ([IO.Path]::GetDirectoryName($p))
 $u=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $a=New-Object Security.AccessControl.DirectorySecurity
 $a.SetOwner($u);$a.SetAccessRuleProtection($true,$false)
 foreach($sid in @($u,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
  $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 if($PSVersionTable.PSEdition -eq 'Desktop'){[void][IO.Directory]::CreateDirectory($p,$a)}
 else{[void][IO.FileSystemAclExtensions]::CreateDirectory($a,$p)}
 RootAcl $p
}
function Download([string]$uri,[string]$p,[long]$limit,[string]$expected,[long]$size=0){
 Need (!(Test-Path -LiteralPath $p)) 'exclusive download required'
 & $curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 240 --max-filesize $limit --output $p $uri
 Need ($LASTEXITCODE -eq 0) 'provider download failed'
 $n=(Get-Item -LiteralPath $p).Length
 Need ($n -gt 0 -and $n -le $limit -and ($size -eq 0 -or $n -eq $size) -and (Hash $p) -eq $expected) 'provider archive identity'
}
function Expand-Verified([string]$archive,[string]$target,[string]$prefix=''){
 Need (!(Test-Path -LiteralPath $target)) 'exclusive extraction required'
 $z=[IO.Compression.ZipFile]::OpenRead($archive)
 try{
  $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  [long]$total=0
  foreach($e in $z.Entries){
   $n=$e.FullName.TrimEnd('/');$total+=$e.Length
   Need ($seen.Add($n) -and $n -notmatch '(^/|\\|:|(^|/)\.\.?(/|$))' -and !(($n.Split('/') | Where-Object { !$_.Length -or $_.EndsWith('.') -or $_.EndsWith(' ') -or $_ -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)' }))) 'unsafe archive path'
   Need ((($e.ExternalAttributes -shr 16) -band 0xF000) -in @(0,0x8000,0x4000)) 'nonregular archive member'
  }
  Need ($z.Entries.Count -le 30000 -and $total -le 1000000000) 'archive expansion bounds'
  if($prefix -eq 'tools/'){
   $meta=@($z.Entries | Where-Object {$_.FullName -eq 'python.nuspec'})
   Need ($meta.Count -eq 1 -and $meta[0].Length -le 65536) 'NuGet metadata absent'
   $reader=[IO.StreamReader]::new($meta[0].Open())
   try{[xml]$m=$reader.ReadToEnd()}finally{$reader.Dispose()}
   Need ($m.package.metadata.id -eq 'python' -and $m.package.metadata.version -eq '3.12.10') 'NuGet identity'
  }
  [void][IO.Directory]::CreateDirectory($target)
  foreach($e in $z.Entries){
   $n=$e.FullName
   if($prefix -and (!$n.StartsWith($prefix,[StringComparison]::Ordinal) -or $n -eq $prefix)){continue}
   $rel=$n.Substring($prefix.Length).TrimEnd('/')
   $dest=Join-Path $target ($rel.Replace('/','\'))
   Need ([IO.Path]::GetFullPath($dest).StartsWith($target+'\',[StringComparison]::OrdinalIgnoreCase)) 'archive containment'
   if($n.EndsWith('/')){[void][IO.Directory]::CreateDirectory($dest);continue}
   [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
   $a=$e.Open()
   try{$o=[IO.File]::Open($dest,'CreateNew','Write','None');try{$a.CopyTo($o)}finally{$o.Dispose()}}finally{$a.Dispose()}
  }
 }finally{$z.Dispose()}
}
function Private-Environment([string]$root,[string]$git,[switch]$Media){
 foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
 $paths=@((Join-Path $root 'runtime'),(Split-Path -Parent $git),(Join-Path $env:SystemRoot 'System32'),$env:SystemRoot)
 if($Media){$paths=@((Join-Path $root 'media'))+$paths}
 $env:PATH=$paths -join ';'
 foreach($n in @('home','tmp','localdata','appdata')){RootAcl (Join-Path $root $n)}
 $env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
 $env:LOCALAPPDATA=Join-Path $root 'localdata';$env:APPDATA=Join-Path $root 'appdata'
 $env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
 $env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
 $env:PIP_CONFIG_FILE='NUL';$env:PIP_DISABLE_PIP_VERSION_CHECK='1';$env:PYTHONDONTWRITEBYTECODE='1'
}
# Read-only host admission before any writes/downloads by this script.
$principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'non-elevated user required'
$os=Get-CimInstance Win32_OperatingSystem
Need ($os.ProductType -eq 1 -and [int]$os.BuildNumber -eq 19045 -and [Environment]::Is64BitOperatingSystem -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') 'Win10 22H2 x64 required; other profile needs review'
Need ([Environment]::Is64BitProcess) '64-bit PowerShell required'
$local=[Environment]::GetFolderPath('LocalApplicationData')
Need (![string]::IsNullOrWhiteSpace($local)) 'local appdata unavailable'
Plain $local
$root=Join-Path $local 'MontaraV2Lab'
$drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
$minimum=10GB;if($Mode -eq 'Experiment'){$minimum=2GB}
Need ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS' -and $drive.AvailableFreeSpace -ge $minimum) 'fixed NTFS and free space admission failed'
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
Need (Test-Path -LiteralPath $curl -PathType Leaf) 'system HTTPS curl unavailable'
Need (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\ucrtbase.dll') -PathType Leaf) 'UCRT missing'
if($Mode -eq 'Experiment'){
 Need ($Approval -eq 'FER_APPROVED_H38_EXPERIMENT' -and $CandidateSha256 -match '^[0-9a-f]{64}
 $Wrapper=[IO.Path]::GetFullPath($Wrapper);Plain $Wrapper
 Need ((Get-Item -LiteralPath $Wrapper).Length -eq 113956872 -and (Hash $Wrapper) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'historical wrapper differs; STOP'
}
Write-Output ("HOST_PREFLIGHT_READONLY=PASS; BUILD="+$os.BuildNumber+"; ARCH=AMD64; NTFS=PASS; FREE_GIB="+[math]::Floor($drive.AvailableFreeSpace/1GB)+"; NON_ELEVATED=PASS; WRAPPER_CHECKED="+[bool]$Wrapper)
if($Mode -eq 'Preflight'){return}
Need ($Approval -eq 'FER_APPROVED_H38_INSTALL' -and $Wrapper -and $RecipeCommit -match '^[0-9a-f]{40}$' -and $RecipeTree -match '^[0-9a-f]{40}$') 'explicit reviewed recipe and future FER installation approval required'
# From this point writes are restricted to a NEW V2 laboratory root.
New-Private $root
Add-Type -AssemblyName System.IO.Compression.FileSystem
$gitZip=Join-Path $root 'mingit.zip'
Download 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-64-bit.zip' $gitZip 39849768 '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd' 39849768
Expand-Verified $gitZip (Join-Path $root 'git')
$git=Join-Path $root 'git\cmd\git.exe'
Need ((Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private Git binary mismatch'
$nu=Join-Path $root 'python.3.12.10.nupkg'
Download 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' $nu 50000000 '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8'
# Same bytes as repository-signed NuGet checked in #60/#61; no local .NET SDK dependency.
Expand-Verified $nu (Join-Path $root 'runtime') 'tools/'
$py=Join-Path $root 'runtime\python.exe'
Need ((Hash $py) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'private Python binary mismatch'
$ff=Join-Path $root 'ffmpeg-9.1.zip'
Download 'https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip' $ff 119467219 'b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd' 119467219
# No token needed, no read or modification of V1. Only read the explicitly selected historical wrapper.
$copy=Join-Path $root 'historical.zip'
[IO.File]::Copy($Wrapper,$copy,$false)
Need ((Hash $copy) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'wrapper copy mismatch'
# Child process only. Caller launches a separate PowerShell, not dot-sourced.
foreach($n in @('home','tmp','checkouts','localdata','appdata')){New-Private (Join-Path $root $n)}
Private-Environment $root $git
function G([string[]]$a){$v=& $git @a;Need ($LASTEXITCODE -eq 0) 'private Git failed';return ($v -join "`n").Trim()}
Need ((G @('--version')) -eq 'git version 2.56.1.windows.1') 'private Git version'
foreach($spec in @(
 @('core','https://github.com/Montara-Projects/Montara-Core.git','8acd735d5699cdbfa1917437bb158bbec8bae2f5','b529cf5e5b6e3b630fff3f7104250a0cb0e4b516'),
 @('renderer','https://github.com/Montara-Projects/Montara.git','1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d','08d1f8698f105b3dd5d972880a15b810b751f55f'),
 @('engine','https://github.com/amehcgracia-byte/zucker_videos.git','9af275b18535005e36bd289a68ceb4a1d2f6c506','6f128e48e8691b613e8694ef9de14386bbcb7cda'),
 @('recipe','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit,$RecipeTree)
)){
 $d=Join-Path (Join-Path $root 'checkouts') $spec[0]
 [void](G @('init','--template=',$d))
 [void](G @('-C',$d,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags',$spec[1],$spec[2]))
 [void](G @('-C',$d,'-c','core.hooksPath=NUL','checkout','--detach',$spec[2]))
 Need ((G @('-C',$d,'rev-parse','HEAD')) -eq $spec[2] -and (G @('-C',$d,'rev-parse','HEAD^{tree}')) -eq $spec[3] -and !(G @('-C',$d,'status','--porcelain','--untracked-files=all'))) 'checkout mismatch'
}
$recipe=Join-Path $root 'checkouts\recipe\release\companion-h3.8'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $recipe 'prepare-fer.ps1'))) 'bootstrap differs from reviewed checkout'
# Verify the private interpreter's full tree, assemble and install once; no render, pairing or auto-start.
Push-Location -LiteralPath $root
try{
 [string[]]$a=@('-I','-B',(Join-Path $recipe 'provision.py'),$root,$RecipeCommit,$RecipeTree)
 & $py @a
 Need ($LASTEXITCODE -eq 0) 'provision failed; preserve root for diagnosis'
}finally{Pop-Location}
Write-Output 'FER_PROVISION_COMPLETE; NO_RENDER; NO_PAIRING; NO_AUTOSTART'
 -and $RecipeCommit -match '^[0-9a-f]{40}
 $Wrapper=[IO.Path]::GetFullPath($Wrapper);Plain $Wrapper
 Need ((Get-Item -LiteralPath $Wrapper).Length -eq 113956872 -and (Hash $Wrapper) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'historical wrapper differs; STOP'
}
Write-Output ("HOST_PREFLIGHT_READONLY=PASS; BUILD="+$os.BuildNumber+"; ARCH=AMD64; NTFS=PASS; FREE_GIB="+[math]::Floor($drive.AvailableFreeSpace/1GB)+"; NON_ELEVATED=PASS; WRAPPER_CHECKED="+[bool]$Wrapper)
if($Mode -eq 'Preflight'){return}
Need ($Approval -eq 'FER_APPROVED_H38_INSTALL' -and $Wrapper -and $RecipeCommit -match '^[0-9a-f]{40}$' -and $RecipeTree -match '^[0-9a-f]{40}$') 'explicit reviewed recipe and future FER installation approval required'
# From this point writes are restricted to a NEW V2 laboratory root.
New-Private $root
Add-Type -AssemblyName System.IO.Compression.FileSystem
$gitZip=Join-Path $root 'mingit.zip'
Download 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-64-bit.zip' $gitZip 39849768 '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd' 39849768
Expand-Verified $gitZip (Join-Path $root 'git')
$git=Join-Path $root 'git\cmd\git.exe'
Need ((Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private Git binary mismatch'
$nu=Join-Path $root 'python.3.12.10.nupkg'
Download 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' $nu 50000000 '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8'
# Same bytes as repository-signed NuGet checked in #60/#61; no local .NET SDK dependency.
Expand-Verified $nu (Join-Path $root 'runtime') 'tools/'
$py=Join-Path $root 'runtime\python.exe'
Need ((Hash $py) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'private Python binary mismatch'
$ff=Join-Path $root 'ffmpeg-9.1.zip'
Download 'https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip' $ff 119467219 'b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd' 119467219
# No token needed, no read or modification of V1. Only read the explicitly selected historical wrapper.
$copy=Join-Path $root 'historical.zip'
[IO.File]::Copy($Wrapper,$copy,$false)
Need ((Hash $copy) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'wrapper copy mismatch'
# Child process only. Caller launches a separate PowerShell, not dot-sourced.
foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
$env:PATH=(Split-Path -Parent $git)+';'+(Join-Path $root 'runtime')+';'+(Join-Path $env:SystemRoot 'System32')+';'+$env:SystemRoot
foreach($n in @('home','tmp','checkouts','localdata','appdata')){New-Private (Join-Path $root $n)}
$env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
$env:LOCALAPPDATA=Join-Path $root 'localdata';$env:APPDATA=Join-Path $root 'appdata'
$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL';$env:PIP_DISABLE_PIP_VERSION_CHECK='1';$env:PYTHONDONTWRITEBYTECODE='1'
function G([string[]]$a){$v=& $git @a;Need ($LASTEXITCODE -eq 0) 'private Git failed';return ($v -join "`n").Trim()}
Need ((G @('--version')) -eq 'git version 2.56.1.windows.1') 'private Git version'
foreach($spec in @(
 @('core','https://github.com/Montara-Projects/Montara-Core.git','8acd735d5699cdbfa1917437bb158bbec8bae2f5','b529cf5e5b6e3b630fff3f7104250a0cb0e4b516'),
 @('renderer','https://github.com/Montara-Projects/Montara.git','1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d','08d1f8698f105b3dd5d972880a15b810b751f55f'),
 @('engine','https://github.com/amehcgracia-byte/zucker_videos.git','9af275b18535005e36bd289a68ceb4a1d2f6c506','6f128e48e8691b613e8694ef9de14386bbcb7cda'),
 @('recipe','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit,$RecipeTree)
)){
 $d=Join-Path (Join-Path $root 'checkouts') $spec[0]
 [void](G @('init','--template=',$d))
 [void](G @('-C',$d,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags',$spec[1],$spec[2]))
 [void](G @('-C',$d,'-c','core.hooksPath=NUL','checkout','--detach',$spec[2]))
 Need ((G @('-C',$d,'rev-parse','HEAD')) -eq $spec[2] -and (G @('-C',$d,'rev-parse','HEAD^{tree}')) -eq $spec[3] -and !(G @('-C',$d,'status','--porcelain','--untracked-files=all'))) 'checkout mismatch'
}
$recipe=Join-Path $root 'checkouts\recipe\release\companion-h3.8'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $recipe 'prepare-fer.ps1'))) 'bootstrap differs from reviewed checkout'
# Verify the private interpreter's full tree, assemble and install once; no render, pairing or auto-start.
Push-Location -LiteralPath $root
try{
 [string[]]$a=@('-I','-B',(Join-Path $recipe 'provision.py'),$root,$RecipeCommit,$RecipeTree)
 & $py @a
 Need ($LASTEXITCODE -eq 0) 'provision failed; preserve root for diagnosis'
}finally{Pop-Location}
Write-Output 'FER_PROVISION_COMPLETE; NO_RENDER; NO_PAIRING; NO_AUTOSTART'
 -and $RecipeTree -match '^[0-9a-f]{40}
 $Wrapper=[IO.Path]::GetFullPath($Wrapper);Plain $Wrapper
 Need ((Get-Item -LiteralPath $Wrapper).Length -eq 113956872 -and (Hash $Wrapper) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'historical wrapper differs; STOP'
}
Write-Output ("HOST_PREFLIGHT_READONLY=PASS; BUILD="+$os.BuildNumber+"; ARCH=AMD64; NTFS=PASS; FREE_GIB="+[math]::Floor($drive.AvailableFreeSpace/1GB)+"; NON_ELEVATED=PASS; WRAPPER_CHECKED="+[bool]$Wrapper)
if($Mode -eq 'Preflight'){return}
Need ($Approval -eq 'FER_APPROVED_H38_INSTALL' -and $Wrapper -and $RecipeCommit -match '^[0-9a-f]{40}$' -and $RecipeTree -match '^[0-9a-f]{40}$') 'explicit reviewed recipe and future FER installation approval required'
# From this point writes are restricted to a NEW V2 laboratory root.
New-Private $root
Add-Type -AssemblyName System.IO.Compression.FileSystem
$gitZip=Join-Path $root 'mingit.zip'
Download 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-64-bit.zip' $gitZip 39849768 '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd' 39849768
Expand-Verified $gitZip (Join-Path $root 'git')
$git=Join-Path $root 'git\cmd\git.exe'
Need ((Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private Git binary mismatch'
$nu=Join-Path $root 'python.3.12.10.nupkg'
Download 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' $nu 50000000 '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8'
# Same bytes as repository-signed NuGet checked in #60/#61; no local .NET SDK dependency.
Expand-Verified $nu (Join-Path $root 'runtime') 'tools/'
$py=Join-Path $root 'runtime\python.exe'
Need ((Hash $py) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'private Python binary mismatch'
$ff=Join-Path $root 'ffmpeg-9.1.zip'
Download 'https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip' $ff 119467219 'b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd' 119467219
# No token needed, no read or modification of V1. Only read the explicitly selected historical wrapper.
$copy=Join-Path $root 'historical.zip'
[IO.File]::Copy($Wrapper,$copy,$false)
Need ((Hash $copy) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'wrapper copy mismatch'
# Child process only. Caller launches a separate PowerShell, not dot-sourced.
foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
$env:PATH=(Split-Path -Parent $git)+';'+(Join-Path $root 'runtime')+';'+(Join-Path $env:SystemRoot 'System32')+';'+$env:SystemRoot
foreach($n in @('home','tmp','checkouts','localdata','appdata')){New-Private (Join-Path $root $n)}
$env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
$env:LOCALAPPDATA=Join-Path $root 'localdata';$env:APPDATA=Join-Path $root 'appdata'
$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL';$env:PIP_DISABLE_PIP_VERSION_CHECK='1';$env:PYTHONDONTWRITEBYTECODE='1'
function G([string[]]$a){$v=& $git @a;Need ($LASTEXITCODE -eq 0) 'private Git failed';return ($v -join "`n").Trim()}
Need ((G @('--version')) -eq 'git version 2.56.1.windows.1') 'private Git version'
foreach($spec in @(
 @('core','https://github.com/Montara-Projects/Montara-Core.git','8acd735d5699cdbfa1917437bb158bbec8bae2f5','b529cf5e5b6e3b630fff3f7104250a0cb0e4b516'),
 @('renderer','https://github.com/Montara-Projects/Montara.git','1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d','08d1f8698f105b3dd5d972880a15b810b751f55f'),
 @('engine','https://github.com/amehcgracia-byte/zucker_videos.git','9af275b18535005e36bd289a68ceb4a1d2f6c506','6f128e48e8691b613e8694ef9de14386bbcb7cda'),
 @('recipe','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit,$RecipeTree)
)){
 $d=Join-Path (Join-Path $root 'checkouts') $spec[0]
 [void](G @('init','--template=',$d))
 [void](G @('-C',$d,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags',$spec[1],$spec[2]))
 [void](G @('-C',$d,'-c','core.hooksPath=NUL','checkout','--detach',$spec[2]))
 Need ((G @('-C',$d,'rev-parse','HEAD')) -eq $spec[2] -and (G @('-C',$d,'rev-parse','HEAD^{tree}')) -eq $spec[3] -and !(G @('-C',$d,'status','--porcelain','--untracked-files=all'))) 'checkout mismatch'
}
$recipe=Join-Path $root 'checkouts\recipe\release\companion-h3.8'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $recipe 'prepare-fer.ps1'))) 'bootstrap differs from reviewed checkout'
# Verify the private interpreter's full tree, assemble and install once; no render, pairing or auto-start.
Push-Location -LiteralPath $root
try{
 [string[]]$a=@('-I','-B',(Join-Path $recipe 'provision.py'),$root,$RecipeCommit,$RecipeTree)
 & $py @a
 Need ($LASTEXITCODE -eq 0) 'provision failed; preserve root for diagnosis'
}finally{Pop-Location}
Write-Output 'FER_PROVISION_COMPLETE; NO_RENDER; NO_PAIRING; NO_AUTOSTART'
) 'explicit experiment approval and reviewed candidate identity required'
 RootAcl $root
 $record=Join-Path $root 'candidate.json'
 RootAcl $record
 Need ((Get-Item -LiteralPath $record).Length -le 65536) 'candidate record bounds'
 $c=Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
 Need ($c.format -eq 1 -and $c.scope -eq 'FER-synthetic-laboratory-only' -and $c.preflight -eq 'installed-no-render' -and $c.recipe_commit -eq $RecipeCommit -and $c.recipe_tree -eq $RecipeTree -and $c.archive_sha256 -eq $CandidateSha256 -and $c.slot_relative_path -eq ('slots/'+$CandidateSha256)) 'candidate identity mismatch'
 foreach($n in @('runtime','media','git','checkouts','slots','state','experiment')){RootAcl (Join-Path $root $n)}
 $archive=Join-Path $root 'companion-local.zip';$manifest=Join-Path $root 'candidate-manifest.json'
 Plain $archive;Plain $manifest
 Need ((Hash $archive) -eq $CandidateSha256 -and (Hash $manifest) -eq $c.manifest_sha256) 'candidate archive/manifest mismatch'
 $slot=Join-Path $root ('slots\'+$CandidateSha256);RootAcl $slot
 $seal=Join-Path $slot 'installed.json';RootAcl $seal
 Need ((Get-Item -LiteralPath $seal).Length -le 8MB -and (Hash $seal) -eq $c.installed_seal_sha256) 'installed seal mismatch'
 $sealed=Get-Content -Raw -LiteralPath $seal | ConvertFrom-Json
 $slotPy=Join-Path $slot 'venv\Scripts\python.exe'
 $entry=$sealed.files.PSObject.Properties['venv/Scripts/python.exe']
 Need ($null -ne $entry) 'slot interpreter not in seal'
 Plain $slotPy
 Need ((Hash $slotPy) -eq $entry.Value.sha256 -and (Hash (Join-Path $root 'runtime\python.exe')) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'interpreter identity'
 $git=Join-Path $root 'git\cmd\git.exe'
 Plain $git
 Need ((Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48' -and (Hash (Join-Path $root 'mingit.zip')) -eq '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd') 'private Git identity'
 Private-Environment $root $git -Media
 $repo=Join-Path $root 'checkouts\recipe';RootAcl $repo
 $head=& $git -C $repo rev-parse HEAD;Need ($LASTEXITCODE -eq 0 -and $head -eq $RecipeCommit) 'recipe commit'
 $tree=& $git -C $repo rev-parse 'HEAD^{tree}';Need ($LASTEXITCODE -eq 0 -and $tree -eq $RecipeTree) 'recipe tree'
 $dirty=& $git -C $repo status --porcelain --untracked-files=all;Need ($LASTEXITCODE -eq 0 -and !$dirty) 'recipe checkout dirty'
 $recipe=Join-Path $repo 'release\companion-h3.8'
 Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $recipe 'prepare-fer.ps1'))) 'bootstrap differs from reviewed checkout'
 foreach($n in @('prepare-fer.ps1','provision.py','wheel-lock.json','experiment.py','ENSAYO-FER.md','README.md')){
  $f=Join-Path $recipe $n;Plain $f
  $expected=$c.recipe_files.PSObject.Properties[$n]
  Need ($null -ne $expected -and (Hash $f) -eq $expected.Value) 'recipe member mismatch'
 }
 # No second install, no automatic retry; the harness verifies full runtime, slot, sources and consent.
 Push-Location -LiteralPath (Join-Path $root 'experiment')
 try{
  & $slotPy -I -B (Join-Path $recipe 'experiment.py') --root $root --candidate $CandidateSha256 --approve FER_APPROVED_H38_EXPERIMENT
  Need ($LASTEXITCODE -eq 0) 'experiment STOP; preserve evidence'
 }finally{Pop-Location}
 return
}
Need (!(Test-Path -LiteralPath $root)) 'existing V2 laboratory root; no automatic overwrite or cleanup'
if($Wrapper){
 $Wrapper=[IO.Path]::GetFullPath($Wrapper);Plain $Wrapper
 Need ((Get-Item -LiteralPath $Wrapper).Length -eq 113956872 -and (Hash $Wrapper) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'historical wrapper differs; STOP'
}
Write-Output ("HOST_PREFLIGHT_READONLY=PASS; BUILD="+$os.BuildNumber+"; ARCH=AMD64; NTFS=PASS; FREE_GIB="+[math]::Floor($drive.AvailableFreeSpace/1GB)+"; NON_ELEVATED=PASS; WRAPPER_CHECKED="+[bool]$Wrapper)
if($Mode -eq 'Preflight'){return}
Need ($Approval -eq 'FER_APPROVED_H38_INSTALL' -and $Wrapper -and $RecipeCommit -match '^[0-9a-f]{40}$' -and $RecipeTree -match '^[0-9a-f]{40}$') 'explicit reviewed recipe and future FER installation approval required'
# From this point writes are restricted to a NEW V2 laboratory root.
New-Private $root
Add-Type -AssemblyName System.IO.Compression.FileSystem
$gitZip=Join-Path $root 'mingit.zip'
Download 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-64-bit.zip' $gitZip 39849768 '4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd' 39849768
Expand-Verified $gitZip (Join-Path $root 'git')
$git=Join-Path $root 'git\cmd\git.exe'
Need ((Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private Git binary mismatch'
$nu=Join-Path $root 'python.3.12.10.nupkg'
Download 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' $nu 50000000 '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8'
# Same bytes as repository-signed NuGet checked in #60/#61; no local .NET SDK dependency.
Expand-Verified $nu (Join-Path $root 'runtime') 'tools/'
$py=Join-Path $root 'runtime\python.exe'
Need ((Hash $py) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'private Python binary mismatch'
$ff=Join-Path $root 'ffmpeg-9.1.zip'
Download 'https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip' $ff 119467219 'b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd' 119467219
# No token needed, no read or modification of V1. Only read the explicitly selected historical wrapper.
$copy=Join-Path $root 'historical.zip'
[IO.File]::Copy($Wrapper,$copy,$false)
Need ((Hash $copy) -eq '45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4') 'wrapper copy mismatch'
# Child process only. Caller launches a separate PowerShell, not dot-sourced.
foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
$env:PATH=(Split-Path -Parent $git)+';'+(Join-Path $root 'runtime')+';'+(Join-Path $env:SystemRoot 'System32')+';'+$env:SystemRoot
foreach($n in @('home','tmp','checkouts','localdata','appdata')){New-Private (Join-Path $root $n)}
$env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
$env:LOCALAPPDATA=Join-Path $root 'localdata';$env:APPDATA=Join-Path $root 'appdata'
$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL';$env:PIP_DISABLE_PIP_VERSION_CHECK='1';$env:PYTHONDONTWRITEBYTECODE='1'
function G([string[]]$a){$v=& $git @a;Need ($LASTEXITCODE -eq 0) 'private Git failed';return ($v -join "`n").Trim()}
Need ((G @('--version')) -eq 'git version 2.56.1.windows.1') 'private Git version'
foreach($spec in @(
 @('core','https://github.com/Montara-Projects/Montara-Core.git','8acd735d5699cdbfa1917437bb158bbec8bae2f5','b529cf5e5b6e3b630fff3f7104250a0cb0e4b516'),
 @('renderer','https://github.com/Montara-Projects/Montara.git','1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d','08d1f8698f105b3dd5d972880a15b810b751f55f'),
 @('engine','https://github.com/amehcgracia-byte/zucker_videos.git','9af275b18535005e36bd289a68ceb4a1d2f6c506','6f128e48e8691b613e8694ef9de14386bbcb7cda'),
 @('recipe','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit,$RecipeTree)
)){
 $d=Join-Path (Join-Path $root 'checkouts') $spec[0]
 [void](G @('init','--template=',$d))
 [void](G @('-C',$d,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags',$spec[1],$spec[2]))
 [void](G @('-C',$d,'-c','core.hooksPath=NUL','checkout','--detach',$spec[2]))
 Need ((G @('-C',$d,'rev-parse','HEAD')) -eq $spec[2] -and (G @('-C',$d,'rev-parse','HEAD^{tree}')) -eq $spec[3] -and !(G @('-C',$d,'status','--porcelain','--untracked-files=all'))) 'checkout mismatch'
}
$recipe=Join-Path $root 'checkouts\recipe\release\companion-h3.8'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $recipe 'prepare-fer.ps1'))) 'bootstrap differs from reviewed checkout'
# Verify the private interpreter's full tree, assemble and install once; no render, pairing or auto-start.
Push-Location -LiteralPath $root
try{
 [string[]]$a=@('-I','-B',(Join-Path $recipe 'provision.py'),$root,$RecipeCommit,$RecipeTree)
 & $py @a
 Need ($LASTEXITCODE -eq 0) 'provision failed; preserve root for diagnosis'
}finally{Pop-Location}
Write-Output 'FER_PROVISION_COMPLETE; NO_RENDER; NO_PAIRING; NO_AUTOSTART'
