param([string]$Thumbprint, [string]$TimestampServer = 'http://timestamp.digicert.com', [string]$Root = (Split-Path $PSScriptRoot -Parent))
$ErrorActionPreference = 'Stop'

$files = 'Daleel.exe', 'DaleelGUI.exe' | ForEach-Object { Join-Path $Root $_ }
foreach ($f in $files) { if (-not (Test-Path -LiteralPath $f)) { throw "Not found: $f. Build it first." } }

$now = Get-Date
$certs = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt $now -and $_.NotBefore -le $now } | Sort-Object Thumbprint -Unique)
if ($Thumbprint) {
    $want = $Thumbprint -replace '[^0-9A-Fa-f]', ''
    $certs = @($certs | Where-Object { $_.Thumbprint -eq $want })
    if ($certs.Count -eq 0) { throw 'No valid code signing certificate with this thumbprint was found.' }
}
if ($certs.Count -eq 0) { throw 'No valid code signing certificate was found in the Windows certificate store. If yours is on a USB token, connect it and install its software first.' }
if ($certs.Count -gt 1) {
    $certs | Format-Table Thumbprint, @{ n = 'Expires'; e = { $_.NotAfter.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } }, Subject -AutoSize | Out-Host
    throw 'Several certificates were found. Run this again with -Thumbprint and the one to use.'
}
$cert = $certs[0]
Write-Host "[*] Signing as: $($cert.Subject)"

foreach ($f in $files) {
    $null = Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256 -IncludeChain NotRoot -TimestampServer $TimestampServer
    $s = Get-AuthenticodeSignature -LiteralPath $f
    if ($s.Status -ne 'Valid') { throw "$f was not signed correctly: $($s.Status). $($s.StatusMessage)" }
    if ($s.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "$f is signed with a different certificate." }
    if (-not $s.TimeStamperCertificate) { throw "$f has no time stamp, so its signature would end with the certificate. Check the internet connection and run this again." }
    Write-Host "[+] Signed: $f" -ForegroundColor Green
}
Get-FileHash -LiteralPath $files -Algorithm SHA256 | Format-List Path, Hash
