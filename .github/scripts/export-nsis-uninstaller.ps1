[CmdletBinding()]
param([Parameter(Mandatory)][string]$BinaryDirectory)

$ErrorActionPreference = 'Stop'
foreach ($name in 'Picocrypt-NG-portable.exe', 'Picocrypt-NG-cli.exe') {
    Copy-Item -LiteralPath (Join-Path $BinaryDirectory $name) -Destination (Join-Path 'src' $name) -Force
}
$version = (Get-Content -Path "VERSION" -Raw).Trim()
$scriptPath = (Resolve-Path "dist\windows\installer.nsi").Path
foreach ($output in 'dist/windows/Uninstall.exe', 'dist/windows/Picocrypt-NG-Setup.exe') {
    if (Test-Path -LiteralPath $output) { Remove-Item -Force -LiteralPath $output }
}
& $env:NSIS_EXE `
  -WX `
  -V4 `
  "-DVERSION=$version" `
  "-DEXPORT_UNINST" `
  "$scriptPath"
if ($LASTEXITCODE -ne 0) {
  throw "makensis failed to export the uninstaller with exit code $LASTEXITCODE"
}

$uninstaller = Get-Item -LiteralPath "dist/windows/Uninstall.exe" -ErrorAction Stop
if ($uninstaller.Length -lt 10KB -or $uninstaller.Length -gt 10MB) {
  throw "Uninstall.exe size outside expected range: $($uninstaller.Length) bytes"
}
Remove-Item dist/windows/Picocrypt-NG-Setup.exe -Force -ErrorAction Stop
