param([Parameter(Mandatory=$true)][string]$Script,[string]$RecipeCommit,[string]$RecipeTree)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'PS5.1 required'}
$tokens=$null;$errors=$null
[void][System.Management.Automation.Language.Parser]::ParseFile($Script,[ref]$tokens,[ref]$errors)
if($errors.Count){$errors | ForEach-Object { Write-Output ("PS_PARSE_ERROR line="+$_.Extent.StartLineNumber+" "+$_.Message) };throw 'PS parse'}
Write-Output 'POWERSHELL51_PARSE=PASS'
Write-Output ('BOOTSTRAP_SHA256='+(Get-FileHash -LiteralPath $Script -Algorithm SHA256).Hash.ToLowerInvariant())
Write-Output ('BOOTSTRAP_BYTES='+(Get-Item -LiteralPath $Script).Length)
$os=Get-CimInstance Win32_OperatingSystem
if($os.ProductType -eq 1){throw 'runner must be Windows Server'}
# Call the exact script under the incompatible Server profile; the first host guard must reject before writes.
$denied=$false
try { & $Script -Mode Plan -RecipeCommit $RecipeCommit -RecipeTree $RecipeTree }
catch {
 if($_.Exception.Message -ne 'ordinary Win10 x64 required'){throw}
 $denied=$true
}
if(!$denied){throw 'physical guard admitted Server'}
Write-Output 'POWERSHELL51_REAL_HOST_GUARD=PASS; SERVER_REFUSED; NO_HOST_MUTATION'
