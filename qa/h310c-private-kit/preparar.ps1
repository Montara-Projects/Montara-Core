# H3.10c - Run only after separate authorization from FER. No pairing or WAN.
[CmdletBinding()]
param([string]$Approval='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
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
 Need (!(Test-Path -LiteralPath $p)) 'exclusive staging required'
 Private ([IO.Path]::GetDirectoryName($p))
 $u=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $a=New-Object Security.AccessControl.DirectorySecurity
 $a.SetOwner($u);$a.SetAccessRuleProtection($true,$false)
 foreach($sid in @($u,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
  $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 [void][IO.Directory]::CreateDirectory($p,$a)
 Private $p
}
try {
 Need ($MyInvocation.InvocationName -ne '.' -and $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1) 'separate PowerShell 5.1 process required'
 Need ($Approval -eq 'FER_APPROVED_H310C_PREPARE') 'separate FER authorization required'
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 $os=Get-CimInstance Win32_OperatingSystem
 Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $os.ProductType -eq 1 -and [int]$os.BuildNumber -eq 19045 -and [Environment]::Is64BitProcess -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') 'ordinary Win10 x64 required'
 $revision='fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4'
 $tree='b0647da1db7ce0e4c4f1f0d28ec3ca9f224b0908'
 $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
 Private $root
 $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
 Need ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS' -and $drive.AvailableFreeSpace -ge (2GB+64MB)) 'disk preflight'
 $now=[DateTimeOffset]::UtcNow
 Need ($now -ge [DateTimeOffset]::Parse('2026-12-03T00:56:36Z') -and $now.AddMinutes(1530) -lt [DateTimeOffset]::Parse('2026-12-10T00:57:36Z')) 'CA window insufficient'
 $files=@{
  'client-ca.pem'='0f96d768765736bfa7938d2f0d3f92fd2ed92e2b883554f29c4cd15c2a2c1234';
  'server-ca.pem'='48219b3db704f6b2bd69eb6bc9ce48cf10e5a8295de03dde9eddaf6c5c3cc4e0';
  'trust.py'='69de24b93ddabdcb8c97bff9673b08832ac0dd89f802483806fa1665b83f83cc'
 }
 foreach($n in $files.Keys){
  $f=Join-Path $PSScriptRoot $n;Plain $f
  Need ((Get-Item -LiteralPath $f).Length -le 16384 -and (Hash $f) -eq $files[$n]) 'kit digest mismatch'
 }
 $stage=Join-Path $root 'h310c-prep'
 Need (!(Test-Path -LiteralPath $stage) -and !(Test-Path -LiteralPath (Join-Path $root 'wan-trust')) -and !(Test-Path -LiteralPath (Join-Path $root ('updates\'+$revision)))) 'previous preparation; preserve'
 Need ((Read-Host 'Autorizar preparacion local sin vincular ni renderizar [s/N]') -eq 's') 'preparation refused'
 NewPrivate $stage
 foreach($n in $files.Keys){
  $dest=Join-Path $stage $n
  [IO.File]::Copy((Join-Path $PSScriptRoot $n),$dest,$false)
  Private $dest;Need ((Hash $dest) -eq $files[$n]) 'staged kit digest'
 }
 $script=Join-Path $stage 'update.ps1'
 $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
 $url="https://raw.githubusercontent.com/Montara-Projects/Montara-Core/$revision/release/companion-h3.10-wan/update.ps1"
 & $curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 8872 --output $script $url
 Need ($LASTEXITCODE -eq 0) 'bootstrap download failed'
 Private $script
 Need ((Get-Item -LiteralPath $script).Length -eq 8872 -and (Hash $script) -eq 'f243f3d1e38c37aec49ec3d9bd3ef24982f93ccdc9afa880a27e34c1b009fba8') 'bootstrap digest mismatch'
 $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 & $ps -NoProfile -File $script -Mode Update -RecipeCommit $revision -RecipeTree $tree -Approval FER_APPROVED_H310_UPDATE
 Need ($LASTEXITCODE -eq 0) 'incremental update STOP'
 $record=Join-Path $root ('updates\'+$revision+'\candidate.json');Private $record
 Need ((Get-Item -LiteralPath $record).Length -le 1MB) 'candidate record bounds'
 $c=Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
 Need ($c.recipe_commit -eq $revision -and $c.recipe_tree -eq $tree -and $c.core_commit -eq '6814747b69349bb1c528c7648f0a54f171396c65' -and $c.core_tree -eq '8252dc8efcfc29e31b200963636ea155edd3ddaa' -and $c.archive_sha256 -cmatch '^[0-9a-f]{64}$' -and $c.scope -eq 'FER-synthetic-wan-preparation') 'candidate identity'
 $candidate=$c.archive_sha256
 & $ps -NoProfile -File $script -Mode Verify -RecipeCommit $revision -RecipeTree $tree -CandidateSha256 $candidate
 Need ($LASTEXITCODE -eq 0) 'incremental selector STOP'
 $slot=Join-Path $root ('slots\'+$candidate);Private $slot
 $sealPath=Join-Path $slot 'installed.json';Private $sealPath
 Need ((Get-Item -LiteralPath $sealPath).Length -le 8MB -and (Hash $sealPath) -eq $c.installed_seal_sha256) 'verified seal mismatch'
 $seal=Get-Content -Raw -LiteralPath $sealPath | ConvertFrom-Json
 $py=Join-Path $slot 'venv\Scripts\python.exe';Plain $py
 Need ((Hash $py) -eq $seal.files.PSObject.Properties['venv/Scripts/python.exe'].Value.sha256) 'verified interpreter mismatch'
 $helper=Join-Path $stage 'trust.py';Private $helper
 Need ((Hash $helper) -eq $files['trust.py']) 'trust helper mismatch'
 & $py -I -B $helper stage --root $root --candidate $candidate
 Need ($LASTEXITCODE -eq 0) 'trust staging STOP'
 Write-Output 'H310C_PREPARATION=PASS; NO_PAIRING; NO_WAN; NO_RENDER; NO_AUTOSTART'
 Write-Output ('H310C_CANDIDATE_SHA256='+$candidate)
} catch {
 Write-Output ('H310C_STOP='+$_.Exception.GetType().Name+'; PRESERVE; NO_RETRY')
 exit 1
}
