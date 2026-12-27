$root = Split-Path $PSScriptRoot -Parent
$csc  = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { $csc = "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe" }
if (-not (Test-Path $csc)) { throw 'csc.exe (.NET Framework 4.x) not found' }

$src = Join-Path $root 'Daleel.ps1'
$txt = [IO.File]::ReadAllText($src)
[IO.File]::WriteAllText($src, $txt, (New-Object Text.UTF8Encoding($true)))

& $csc /nologo /target:exe /platform:anycpu /optimize+ `
    /out:"$root\Daleel.exe" `
    /resource:"$src",Daleel.ps1 `
    /win32manifest:"$PSScriptRoot\app.manifest" `
    /win32icon:"$root\assets\daleel.ico" `
    "$PSScriptRoot\Launcher.cs"

if ($LASTEXITCODE -eq 0) {
    Write-Host "[+] Built: $root\Daleel.exe" -ForegroundColor Green
    Get-FileHash "$root\Daleel.exe" -Algorithm SHA256 | Format-List
}
