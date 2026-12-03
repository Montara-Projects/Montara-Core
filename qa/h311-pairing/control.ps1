# Execute only after FER/JM GO, Alfred READY and explicit acceptance of this candidate.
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
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 $os=Get-CimInstance Win32_OperatingSystem
 Need ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1 -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $os.ProductType -eq 1 -and [int]$os.BuildNumber -eq 19045 -and [Environment]::Is64BitProcess -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') 'ordinary Win10 PowerShell 5.1 x64 required'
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
 Need (!(Test-Path -LiteralPath (Join-Path $root 'wan-profiles'))) 'existing profile; preserve'
 $stage=Join-Path $root 'h311-control'
 NewPrivate $stage
 $helper=Join-Path $stage 'control.py'
 $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
 # Helper is the immutable donor of the initial focal test; later edge-only
 # changes do not change its bytes. No dependency or media downloads.
 $url='https://raw.githubusercontent.com/Montara-Projects/Montara-Core/a5190283060f121536dffcdd4f4bb3653ca32b5d/qa/h311-pairing/control.py'
 & $curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 9219 --output $helper $url
 Need ($LASTEXITCODE -eq 0) 'control helper download'
 Private $helper
 Need ((Get-Item -LiteralPath $helper).Length -eq 9219 -and (Hash $helper) -eq 'e7d229714eb24736f0957c99381a39538cb167ac03c95e6cdaf9bf38142d7a31') 'control helper digest'
 & $py -I -B $helper --root $root --approval FER_APPROVED_H311_CONTROL
 Need ($LASTEXITCODE -eq 0) 'control STOP'
} catch {
 Write-Output ('H311_LOADER_STOP='+$_.Exception.GetType().Name+'; PRESERVE; NO_RETRY')
}
