# Successor #61: authorized hosted Windows runner only; no human installation or binary publication.
# Acquisition controls reused from profile-gate.ps1 at 5811531 (PASS run46543292908).
param([Parameter(Mandatory=$true)][string]$Source,
      [Parameter(Mandatory=$true)][string]$Renderer,
      [Parameter(Mandatory=$true)][string]$Engine)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'Runner only' }
$root = Join-Path $env:RUNNER_TEMP ("h37-successor-" + $env:GITHUB_RUN_ID + "-" + $env:GITHUB_RUN_ATTEMPT)
if (Test-Path -LiteralPath $root) { throw 'Scratch already exists' }
# Same native Git executable as checkout@v4 on this hosted runner.
$git = Join-Path $env:ProgramFiles 'Git\bin\git.exe'
if (!(Test-Path -LiteralPath $git -PathType Leaf)) { throw 'Runner native Git absent' }
$git = (Get-Item -LiteralPath $git).FullName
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
Write-Output 'SUCCESSOR_SCOPE=WINDOWS_RUNNER_SCRATCH_ONLY; AV_RENDERS=0; PUBLIC_BINARY_UPLOADS=0'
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
# No global Python or FFmpeg directories admitted. Existing Git in this runner only.
$env:PATH = (Split-Path -Parent $git) + ';' + (Join-Path $env:SystemRoot 'System32') + ';' + $env:SystemRoot
foreach ($key in @('PYTHONHOME','PYTHONPATH','PYTHONUSERBASE','GIT_DIR','GIT_WORK_TREE','GIT_CONFIG','GIT_CONFIG_COUNT','GIT_CONFIG_GLOBAL','GIT_CONFIG_SYSTEM','GIT_CONFIG_PARAMETERS')) {
    Remove-Item "Env:$key" -ErrorAction SilentlyContinue
}
$env:GIT_CONFIG_NOSYSTEM='1'; $env:GIT_CONFIG_GLOBAL='NUL'; $env:GIT_OPTIONAL_LOCKS='0'
$env:GIT_CONFIG_COUNT='1'; $env:GIT_CONFIG_KEY_0='core.autocrlf'; $env:GIT_CONFIG_VALUE_0='false'
$env:PIP_CONFIG_FILE='NUL'; $env:PIP_DISABLE_PIP_VERSION_CHECK='1'
$env:PYTHONDONTWRITEBYTECODE='1'
& $git --version
Need-Exit 'RUNNER_GIT_NATIVE'
[string[]]$gateArgs = @('-I','-B',(Join-Path $PSScriptRoot 'successor.py'),'prepare',$root,$Source,$Renderer,$Engine,$git)
if ($gateArgs.Count -ne 9 -or @($gateArgs | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -ne 0) { throw 'Invalid gate argument vector' }
Write-Output 'SUCCESSOR_LAUNCH=prepare; argc=6'
& $py @gateArgs
Need-Exit 'SUCCESSOR'
Write-Output 'SUCCESSOR_RUNNER_COMPLETE; NO_BINARY_UPLOAD'
