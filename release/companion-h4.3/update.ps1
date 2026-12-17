# H4.3 private successor; future authorized intervention only.
# No downloads, deletion, global installs, WAN, or automatic activation.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$RecipeCommit,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$RecipeTree,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$CoreManifestSha256,
    [ValidateSet('Plan','Build','Verify','Session','Maintenance')][string]$Mode='Plan',
    [string]$Approval,
    [string]$Closure,
    [string]$ClosureSha256,
    [string]$ManifestSha256,
    [string]$SealSha256,
    [string]$Config,
    [string]$MaintenancePlan,
    [string]$PlanSha256,
    [string]$ConfigSha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Need($ok,[string]$label){if(!$ok){throw $label}}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Plain([string]$p){
    Need ([System.IO.Path]::IsPathRooted($p) -and [System.IO.Path]::GetFullPath($p) -eq $p) 'canonical path'
    $item=Get-Item -LiteralPath $p -Force
    while($null -ne $item){
        Need (([int]$item.Attributes -band 1024) -eq 0) 'reparse path'
        if($item -is [System.IO.FileInfo]){$item=$item.Directory}else{$item=$item.Parent}
    }
}
function RunPython([string]$exe,[string[]]$arguments){
    & $exe @arguments
    Need ($LASTEXITCODE -eq 0) 'python step failed'
}
function Digest([string]$value){Need ($value -cmatch '^[0-9a-f]{64}$') 'digest required'}
try{
    Need ($PSVersionTable.PSVersion.Major -eq 5 -and [Environment]::Is64BitProcess) 'ordinary PS5.1 x64 required'
    $principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'no elevation'
    Plain $Root
    Need ((Split-Path -Leaf $Root) -ceq 'MontaraV2Lab') 'private baseline root'
    $old=Join-Path $Root 'slots/a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8'
    $seal=Join-Path $old 'installed.json'
    Plain $seal
    Need ((Hash $seal) -ceq 'eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595') 'historical seal'
    $py=Join-Path $old 'venv/Scripts/python.exe'
    Plain $py
    $oldRecord=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
    Need ((Hash $py) -ceq $oldRecord.files.'venv/Scripts/python.exe'.sha256) 'historical interpreter'
    $recipe=Join-Path $Root ('updates/'+$RecipeCommit+'/recipe')
    $here=Join-Path $recipe 'release/companion-h4.3'
    Need ([System.IO.Path]::GetFullPath($PSScriptRoot) -eq [System.IO.Path]::GetFullPath($here)) 'recipe path'
    $git=Join-Path $Root 'git/cmd/git.exe';Plain $git
    Need ((Hash $git) -ceq '177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48') 'private Git'
    Get-ChildItem Env: | Where-Object {$_.Name -like 'GIT_*'} | ForEach-Object {Remove-Item -LiteralPath ('Env:'+$_.Name)}
    $env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_CONFIG_GLOBAL='NUL';$env:GIT_OPTIONAL_LOCKS='0'
    $env:GIT_CONFIG_COUNT='1';$env:GIT_CONFIG_KEY_0='core.autocrlf';$env:GIT_CONFIG_VALUE_0='false'
    $head=& $git -C $recipe rev-parse HEAD;Need ($LASTEXITCODE -eq 0 -and $head -ceq $RecipeCommit) 'recipe commit'
    $tree=& $git -C $recipe rev-parse 'HEAD^{tree}';Need ($LASTEXITCODE -eq 0 -and $tree -ceq $RecipeTree) 'recipe tree'
    $dirty=& $git -C $recipe status --porcelain --untracked-files=all;Need ($LASTEXITCODE -eq 0 -and !$dirty) 'recipe clean'
    $prep=Join-Path $here 'prepare.py';Plain $prep
    $common=@('-I','-B',$prep,'--root',$Root,'--recipe-commit',$RecipeCommit,'--recipe-tree',$RecipeTree,'--core-manifest-sha256',$CoreManifestSha256)
    if($Mode -eq 'Plan'){
        RunPython $py ($common+@('--mode','plan'))
    }elseif($Mode -eq 'Build'){
        Need ($Approval -ceq 'FER_APPROVED_H43_PRIVATE_BUILD') 'build authorization'
        Digest $ClosureSha256;Plain $Closure
        Need ((Hash $Closure) -ceq $ClosureSha256) 'release decision digest'
        RunPython $py ($common+@('--mode','build','--approval',$Approval,'--closure',$Closure,'--closure-sha256',$ClosureSha256))
        $record=Join-Path (Split-Path -Parent $recipe) 'candidate-h43.json'
        Plain $record
        $candidate=Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
        $ManifestSha256=$candidate.manifest_sha256;$SealSha256=$candidate.seal_sha256
        Digest $ManifestSha256;Digest $SealSha256
        RunPython $py ($common+@('--mode','verify','--manifest-sha256',$ManifestSha256,'--seal-sha256',$SealSha256))
        Write-Output 'H43_UPDATE_BLOCK=PASS; ACTIVATION=NO; AV=0'
    }else{
        Digest $ManifestSha256;Digest $SealSha256
        if($Mode -eq 'Maintenance'){
            Need ($Approval -ceq 'FER_APPROVED_H44_LEAF_7D_MAINTENANCE') 'maintenance authorization'
            Digest $PlanSha256;Plain $MaintenancePlan
            Need ((Hash $MaintenancePlan) -ceq $PlanSha256) 'maintenance plan digest'
            RunPython $py ($common+@('--mode','maintenance','--manifest-sha256',$ManifestSha256,'--seal-sha256',$SealSha256,
                                  '--maintenance-plan',$MaintenancePlan,'--plan-sha256',$PlanSha256,'--approval',$Approval))
        }elseif($Mode -eq 'Session'){
            Need ($Approval -ceq 'FER_APPROVED_H43_PHYSICAL_SESSION') 'session authorization'
            Digest $ConfigSha256;Plain $Config
            Need ((Hash $Config) -ceq $ConfigSha256) 'session config digest'
            RunPython $py ($common+@('--mode','session','--manifest-sha256',$ManifestSha256,'--seal-sha256',$SealSha256,
                                  '--config',$Config,'--config-sha256',$ConfigSha256,'--approval',$Approval))
        }else{
            RunPython $py ($common+@('--mode','verify','--manifest-sha256',$ManifestSha256,'--seal-sha256',$SealSha256))
        }
    }
}catch{
    Write-Output 'H43_BLOCK_STOP; PRESERVE; NO_RETRY; CONSULT_OWNER'
    exit 1
}
