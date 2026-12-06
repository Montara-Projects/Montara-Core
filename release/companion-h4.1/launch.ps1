# H3.12: only after approved WAN READY. Alfred supplies the private launch values;
# the user launches once, no protocol input, no installation or admin.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$Origin,
 [Parameter(Mandatory=$true)][string]$Endpoint,
 [Parameter(Mandatory=$true)][long]$CloseAt,
 [Parameter(Mandatory=$true)][string]$Approval
)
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
 Need ($Approval -eq 'FER_APPROVED_H41_RECIPE_SLICE') 'explicit FER/JM authorization'
 Need ($MyInvocation.InvocationName -ne '.') 'separate PowerShell process'
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 $os=Get-CimInstance Win32_OperatingSystem
 Need ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1 -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $os.ProductType -eq 1 -and [int]$os.BuildNumber -eq 19045 -and [Environment]::Is64BitProcess -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') 'ordinary Win10 PowerShell5.1 x64 required'
 Need ($Endpoint -cmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}:28444$' -and $Origin -cmatch '^https://[a-z0-9.-]+$') 'exact private READY settings'
 $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
 Need ($CloseAt -gt ($now+360) -and $CloseAt -le ($now+3600)) 'window margin'
 $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
 Private $root
 $candidate='a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8'
 $slot=Join-Path $root ('slots\'+$candidate)
 $sealPath=Join-Path $slot 'installed.json'
 Private $slot;Private $sealPath
 Need ((Get-Item -LiteralPath $sealPath).Length -le 8MB -and (Hash $sealPath) -eq 'eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595') 'accepted seal mismatch'
 $seal=Get-Content -Raw -LiteralPath $sealPath | ConvertFrom-Json
 $py=Join-Path $slot 'venv\Scripts\python.exe'
 Private $py
 Need ((Hash $py) -eq $seal.files.PSObject.Properties['venv/Scripts/python.exe'].Value.sha256 -and (Hash (Join-Path $root 'runtime\python.exe')) -eq '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a') 'physical interpreter identity'
 Private (Join-Path $root 'wan-profiles\h311-fer')
 Need (!(Test-Path -LiteralPath (Join-Path $root 'wan-profiles\h41-fer')) -and !(Test-Path -LiteralPath (Join-Path $root 'h41-export'))) 'H4.1 exists; preserve'
 Private (Join-Path $root 'wan-profiles\h312-fer')
 Private (Join-Path $root 'h312-ui')
 Private (Join-Path $root 'h312-ui-precsr')
 $stage=Join-Path $root 'h41-ui'
 NewPrivate $stage
 $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
 $pins=@{
  'bridge.py'=@(40542,'3d06b4c70a3fec62071b0bc7b0e9124f27cde538e82ccd0715bca271f7e4ffc9');
  'local.html'=@(1040,'e1bc57b867e1498b418b2dc977740ae0f6a11631687bec80fc040184c2e5a037');
  'local.js'=@(9361,'613469e9b9fbc5633eadb7a6549fc04610fae9d85c7a247545898e7aa27e753e')
 }
 $revision='5d192e6db6639501e1caa9df01c35ed93216e557'
 foreach($n in $pins.Keys){
  $file=Join-Path $stage $n
  $url="https://raw.githubusercontent.com/Montara-Projects/Montara-Core/$revision/release/companion-h4.1/$n"
  & $curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize $pins[$n][0] --output $file $url
  Need ($LASTEXITCODE -eq 0) 'code download STOP'
  Private $file
  Need ((Get-Item -LiteralPath $file).Length -eq $pins[$n][0] -and (Hash $file) -eq $pins[$n][1]) 'code digest mismatch'
 }
 # Child process only. Keep real browser/user profile, resolve tools privately.
 foreach($v in @(Get-ChildItem Env: | Where-Object {$_.Name -match '^(PYTHON|PIP_|GIT_)'})){Remove-Item ("Env:"+$v.Name)}
 $env:PATH=((Join-Path $root 'media'),(Join-Path $root 'runtime'),(Join-Path $root 'git\cmd'),(Join-Path $env:SystemRoot 'System32'),$env:SystemRoot) -join ';'
 $env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_OPTIONAL_LOCKS='0'
 $env:PIP_CONFIG_FILE='NUL';$env:PIP_NO_INDEX='1'
 & $py -I -B (Join-Path $stage 'bridge.py') --root $root --origin $Origin --endpoint $Endpoint --close-at $CloseAt --approval $Approval
 Need ($LASTEXITCODE -eq 0) 'local bridge STOP'
} catch {
 Write-Output ('H312_LAUNCH_STOP='+$_.Exception.GetType().Name+'; PRESERVE; NO_RETRY')
 exit 1
}
