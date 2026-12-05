# Makes `marsadix` available in every new terminal (Windows): powershell -File scripts\install-cli.ps1
$bin = (Resolve-Path (Join-Path $PSScriptRoot "..\bin")).Path
$cur = [Environment]::GetEnvironmentVariable("Path", "User")
if (($cur -split ";") -notcontains $bin) {
    [Environment]::SetEnvironmentVariable("Path", "$cur;$bin", "User")
}
Write-Host "Done. Open a NEW terminal, then run: marsadix doctor"
