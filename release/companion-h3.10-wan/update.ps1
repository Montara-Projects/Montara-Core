# H3.10a incremental -- ONLY after Alfred acceptance and explicit FER authorization.
[CmdletBinding()]
param(
 [ValidateSet('Plan','Update','Verify')][string]$Mode='Plan',
 [Parameter(Mandatory=$true)][string]$RecipeCommit,
 [Parameter(Mandatory=$true)][string]$RecipeTree,
 [string]$CandidateSha256,
 [string]$Approval=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($MyInvocation.InvocationName -eq '.'){throw 'Separate PowerShell process required'}
function Need($ok,[string]$message){if(!$ok){throw $message}}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Plain([string]$p){
 $x=Get-Item -LiteralPath $p -Force
 Need ($x.FullName -eq [IO.Path]::GetFullPath($p)) 'canonical path required'
 while($null -ne $x){
  Need (!(($x.Attributes -band [IO.FileAttributes]::ReparsePoint))) 'reparse denied'
  if($x -is [IO.FileInfo]){$x=$x.Directory}else{$x=$x.Parent}
 }
}
function Private([string]$p){
 Plain $p
 $a=Get-Acl -LiteralPath $p
 $u=[Security.Principal.WindowsIdentity]::GetCurrent().User
 Need ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $u.Value) 'owner mismatch'
 $own=$false
 foreach($ace in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  Need ($ace.IdentityReference.Value -in @($u.Value,'S-1-5-18') -and $ace.AccessControlType -eq 'Allow') 'unexpected ACL'
  if($ace.IdentityReference.Value -eq $u.Value -and ($ace.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl){$own=$true}
 }
 Need $own 'private owner rights missing'
}
function NewPrivate([string]$p){
 Need (!(Test-Path -LiteralPath $p)) 'exclusive new directory required'
 Private ([IO.Path]::GetDirectoryName($p))
 $u=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $a=New-Object Security.AccessControl.DirectorySecurity
 $a.SetOwner($u);$a.SetAccessRuleProtection($true,$false)
 foreach($sid in @($u,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
  $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 if($PSVersionTable.PSEdition -eq 'Desktop'){[void][IO.Directory]::CreateDirectory($p,$a)}
 else{[void][IO.FileSystemAclExtensions]::CreateDirectory($a,$p)}
 Private $p
}
Need ($RecipeCommit -cmatch '^[0-9a-f]{40}$' -and $RecipeTree -cmatch '^[0-9a-f]{40}$') 'reviewed recipe identity required'
$principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
$os=Get-CimInstance Win32_OperatingSystem
Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $os.ProductType -eq 1 -and [int]$os.BuildNumber -eq 19045 -and [Environment]::Is64BitProcess -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') 'ordinary Win10 x64 required'
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
Private $root
$drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
Need ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS' -and $drive.AvailableFreeSpace -ge 2GB) 'fixed NTFS and minimum free space'
$old='cc2d4a7a4441b701b756b7d83eeb8755dff425e0831103e63e64e270ae674fd8'
$oldslot=Join-Path $root ('slots\'+$old)
$oldrecord=Join-Path $root 'updates\370586995fb61b3531ad494196dc48a930a08816\candidate.json'
$oldseal=Join-Path $oldslot 'installed.json'
foreach($n in @('runtime','media','git','checkouts','slots','state','experiment','home','tmp','localdata','appdata')){Private (Join-Path $root $n)}
Private $oldslot;Private $oldrecord;Private $oldseal
Need ((Get-Item -LiteralPath $oldrecord).Length -le 65536 -and (Get-Item -LiteralPath $oldseal).Length -le 8MB) 'original metadata bounds'
$c=Get-Content -Raw -LiteralPath $oldrecord | ConvertFrom-Json
Need ($c.archive_sha256 -eq $old -and $c.recipe_commit -eq '370586995fb61b3531ad494196dc48a930a08816' -and $c.recipe_tree -eq 'be1e7d51c52a8cd2f7ef8d8ac27eb0cd0998e582' -and $c.slot_relative_path -eq ('slots/'+$old) -and $c.manifest_sha256 -eq '438fc85416e38e4e428a318562e5353683e9acdbf8cf0d0802687878c7cd5e8e' -and $c.installed_seal_sha256 -eq '8f3f7e9641feda628de8a3de0efef06a0e8ce75d361b3b2eda9971c9b28c4384') 'original identity'
Need ((Hash $oldseal) -eq $c.installed_seal_sha256) 'original seal mismatch'
$seal=Get-Content -Raw -LiteralPath $oldseal | ConvertFrom-Json
$oldpy=Join-Path $oldslot 'venv\Scripts\python.exe'
$git=Join-Path $root 'git\cmd\git.exe'
foreach($f in @($oldpy,$git,(Join-Path $root 'runtime\python.exe'))){Plain $f}
Need ((Hash $oldpy) -eq $seal.files.PSObject.Properties['venv/Scripts/python.exe'].Value.sha256 -and (Hash (Join-Path $root 'runtime\python.exe')) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a' -and (Hash $git) -eq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private executable identity'
# No mutation of existing runtime or configuration, only child process environment.
foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
$env:PATH=((Join-Path $root 'media'),(Join-Path $root 'runtime'),(Split-Path -Parent $git),(Join-Path $env:SystemRoot 'System32'),$env:SystemRoot) -join ';'
$env:HOME=Join-Path $root 'home';$env:USERPROFILE=$env:HOME;$env:TEMP=Join-Path $root 'tmp';$env:TMP=$env:TEMP
$env:APPDATA=Join-Path $root 'appdata';$env:LOCALAPPDATA=Join-Path $root 'localdata'
$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_TERMINAL_PROMPT='0';$env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL';$env:PIP_NO_INDEX='1';$env:PIP_DISABLE_PIP_VERSION_CHECK='1'
function G([string[]]$a){$v=& $git @a;Need ($LASTEXITCODE -eq 0) 'private Git failed';return ($v -join [Environment]::NewLine).Trim()}
$updates=Join-Path $root 'updates'
$u=Join-Path $updates $RecipeCommit
$repo=Join-Path $u 'recipe'
$code=Join-Path $repo 'release\companion-h3.10-wan'
$marker=Join-Path $root 'state\continuation-v1.json'
Need (!(Test-Path -LiteralPath $marker)) 'continuation already admitted; no retry'
# Stage only reviewed source recipe, no binaries. Staging requires separate explicit consent.
if(!(Test-Path -LiteralPath $repo)){
 Need ($Mode -ne 'Experiment' -and $Approval -eq 'FER_APPROVED_H38_INCREMENTAL') 'explicit authorization for recipe staging required'
 Need ($drive.AvailableFreeSpace -ge (2GB+64MB)) 'recipe staging space'
 Need ((Read-Host 'Autorizar descarga exclusiva de receta revisada (sin runtime ni medios) [s/N]') -eq 's') 'staging refused'
 if(!(Test-Path -LiteralPath $updates)){NewPrivate $updates}else{Private $updates}
 NewPrivate $u
 NewPrivate $repo
 [void](G @('init','--template=',$repo))
 [void](G @('-C',$repo,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit))
 [void](G @('-C',$repo,'-c','core.hooksPath=NUL','checkout','--detach',$RecipeCommit))
}
Private $updates;Private $u;Private $repo
Need ((G @('-C',$repo,'rev-parse','HEAD')) -eq $RecipeCommit -and (G @('-C',$repo,'rev-parse','HEAD^{tree}')) -eq $RecipeTree -and !(G @('-C',$repo,'status','--porcelain','--untracked-files=all'))) 'recipe checkout mismatch'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $code 'update.ps1'))) 'bootstrap differs from reviewed checkout'
$recover=Join-Path $repo 'release\companion-h3.8\recover_fixture.py'
$provision=Join-Path $code 'provision.py'
function Recover([string]$action){
 & $oldpy -I -B $recover $action --root $root --candidate $old --approve FER_APPROVED_H38_FIXTURE_RETIREMENT
 Need ($LASTEXITCODE -eq 0) 'fixture STOP; preserve, no retry'
}
Push-Location -LiteralPath $root
try{
 if($Mode -eq 'Experiment'){
  Need ($Approval -eq 'FER_APPROVED_H38_CONTINUATION' -and $CandidateSha256 -cmatch '^[0-9a-f]{64}$' -and $CandidateSha256 -ne $old) 'separate experiment authorization required'
  $record=Join-Path $u 'candidate.json';Private $record
  Need ((Get-Item -LiteralPath $record).Length -le 1MB) 'candidate record bounds'
  $n=Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
  Need ($n.archive_sha256 -eq $CandidateSha256 -and $n.layout -eq 'short-v1' -and $n.old_candidate_sha256 -eq $old -and $n.recipe_commit -eq $RecipeCommit -and $n.recipe_tree -eq $RecipeTree -and $n.slot_relative_path -eq ('slots/'+$CandidateSha256)) 'new candidate mismatch'
  $slot=Join-Path $root ('slots\'+$CandidateSha256);Private $slot
  $ns=Join-Path $slot 'installed.json';Private $ns
  Need ((Get-Item -LiteralPath $ns).Length -le 8MB -and (Hash $ns) -eq $n.installed_seal_sha256 -and (Hash (Join-Path $u 'companion.zip')) -eq $CandidateSha256 -and (Hash (Join-Path $u 'manifest.json')) -eq $n.manifest_sha256) 'candidate seal/manifest'
  $sealed=Get-Content -Raw -LiteralPath $ns | ConvertFrom-Json
  $py=Join-Path $slot 'venv\Scripts\python.exe';Plain $py
  Need ((Hash $py) -eq $sealed.files.PSObject.Properties['venv/Scripts/python.exe'].Value.sha256) 'new interpreter identity'
  & $py -I -B (Join-Path $code 'continue_experiment.py') --root $root --candidate $CandidateSha256 --approve FER_APPROVED_H38_CONTINUATION
  Need ($LASTEXITCODE -eq 0) 'continuation STOP; preserve'
  return
 }
 & $oldpy -I -B $provision plan $root $RecipeCommit $RecipeTree
 Need ($LASTEXITCODE -eq 0) 'incremental preflight STOP'
 if($Mode -eq 'Plan'){return}
 Need ($Approval -eq 'FER_APPROVED_H38_INCREMENTAL') 'explicit update approval required'
 Need (!(Test-Path -LiteralPath (Join-Path $u 'build-started.json')) -and !(Test-Path -LiteralPath (Join-Path $u 'candidate.json'))) 'previous build; preserve'
 $fence=Join-Path $root 'state\fixture-retirement-v1.json'
 if(!(Test-Path -LiteralPath $fence)){Recover prepare}
 # If prepare reports FULL_RESTART_REQUIRED, return before any cancellation/build.
 # A human Restart (not shutdown) is separate; re-run this same verified script.
 Private $fence
 $f=Get-Content -Raw -LiteralPath $fence | ConvertFrom-Json
 Need ($f.candidate -eq $old -and $f.run -cmatch '^[0-9a-f]{32}$') 'fixture fence identity'
 $complete=Join-Path (Join-Path (Join-Path $root 'experiment') $f.run) 'recovery-complete.json'
 if(!(Test-Path -LiteralPath $complete)){
  if((Read-Host 'Continuar solo si hay evidencia de arranque completo posterior; si se requiere Restart, N y reanudar despues [s/N]') -ne 's'){Write-Output 'RECOVERY_PAUSED; NO_BUILD';return}
  Recover resolve
 }
 Recover verify
 & $oldpy -I -B $provision install $root $RecipeCommit $RecipeTree
 Need ($LASTEXITCODE -eq 0) 'incremental install STOP; preserve'
 Write-Output 'INCREMENTAL_COMPLETE; NO_RENDER; NO_AUTOSTART'
}finally{Pop-Location}# Stage reviewed source only; never fetch media, Python, FFmpeg or wheels.
if(!(Test-Path -LiteralPath $repo)){
 Need ($Mode -ne 'Verify' -and $Approval -eq 'FER_APPROVED_H310_UPDATE') 'explicit staging approval required'
 Need ($drive.AvailableFreeSpace -ge (2GB+64MB)) 'recipe staging space'
 Need ((Read-Host 'Autorizar descarga exclusiva de receta revisada (sin runtime ni medios) [s/N]') -eq 's') 'staging refused'
 Private $updates
 NewPrivate $u
 NewPrivate $repo
 [void](G @('init','--template=',$repo))
 [void](G @('-C',$repo,'-c','credential.helper=','-c','protocol.file.allow=never','fetch','--depth=1','--no-tags','https://github.com/Montara-Projects/Montara-Core.git',$RecipeCommit))
 [void](G @('-C',$repo,'-c','core.hooksPath=NUL','checkout','--detach',$RecipeCommit))
}
Private $u;Private $repo
Need ((G @('-C',$repo,'rev-parse','HEAD')) -eq $RecipeCommit -and (G @('-C',$repo,'rev-parse','HEAD^{tree}')) -eq $RecipeTree -and !(G @('-C',$repo,'status','--porcelain','--untracked-files=all'))) 'recipe checkout mismatch'
Need ((Hash $PSCommandPath) -eq (Hash (Join-Path $code 'update.ps1'))) 'bootstrap differs from reviewed checkout'
Push-Location $root
try {
 if($Mode -eq 'Verify'){
  Need ($CandidateSha256 -cmatch '^[0-9a-f]{64}$' -and $CandidateSha256 -ne $old) 'explicit new candidate required'
  $record=Join-Path $u 'candidate.json';Private $record
  $n=Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
  Need ($n.archive_sha256 -eq $CandidateSha256 -and $n.recipe_commit -eq $RecipeCommit -and $n.recipe_tree -eq $RecipeTree) 'candidate identity'
  $slot=Join-Path $root ('slots\'+$CandidateSha256);Private $slot
  $ns=Join-Path $slot 'installed.json';Private $ns
  Need ((Get-Item -LiteralPath $ns).Length -le 8MB -and (Hash $ns) -eq $n.installed_seal_sha256 -and (Hash (Join-Path $u 'companion.zip')) -eq $CandidateSha256) 'candidate seal/archive'
  $sealed=Get-Content -Raw -LiteralPath $ns | ConvertFrom-Json
  $py=Join-Path $slot 'venv\Scripts\python.exe';Plain $py
  Need ((Hash $py) -eq $sealed.files.PSObject.Properties['venv/Scripts/python.exe'].Value.sha256) 'new interpreter identity'
  & $py -I -B (Join-Path $code 'selector.py') verify $root $CandidateSha256 $RecipeCommit
  Need ($LASTEXITCODE -eq 0) 'selector STOP; preserve'
  return
 }
 $provision=Join-Path $code 'provision.py'
 & $oldpy -I -B $provision plan $root $RecipeCommit $RecipeTree
 Need ($LASTEXITCODE -eq 0) 'preflight STOP'
 if($Mode -eq 'Plan'){return}
 Need ($Approval -eq 'FER_APPROVED_H310_UPDATE') 'explicit update approval required'
 & $oldpy -I -B $provision install $root $RecipeCommit $RecipeTree
 Need ($LASTEXITCODE -eq 0) 'incremental install STOP; preserve'
 Write-Output 'WAN_INCREMENTAL_COMPLETE; NO_RENDER; NO_AUTOSTART; NO_DIAL'
}finally{Pop-Location}
