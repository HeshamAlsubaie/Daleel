$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
if (-not (Test-Path "$fw\csc.exe")) { $fw = "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319" }
if (-not (Test-Path "$fw\csc.exe")) { throw 'csc.exe (.NET Framework 4.x) not found' }

$refs = "$fw\WPF\PresentationFramework.dll", "$fw\WPF\PresentationCore.dll", "$fw\WPF\WindowsBase.dll", "$fw\WPF\UIAutomationProvider.dll", "$fw\WPF\UIAutomationTypes.dll",
        "$fw\System.Xaml.dll", "$fw\System.dll", "$fw\System.Core.dll", "$fw\System.Xml.dll", "$fw\System.Windows.Forms.dll", "$fw\System.Drawing.dll"
$cscArgs = @('/nologo', '/target:winexe', '/platform:anycpu', '/optimize+', '/codepage:65001', "/out:$root\DaleelGUI.exe",
    "/win32manifest:$PSScriptRoot\gui.manifest", "/win32icon:$root\assets\daleel.ico",
    "/resource:$root\Daleel.ps1,Daleel.ps1", "/resource:$PSScriptRoot\Main.xaml,Main.xaml", "/resource:$root\assets\daleel-icon-256.png,Logo.png")
$cscArgs += $refs | ForEach-Object { "/reference:$_" }
$cscArgs += "$PSScriptRoot\Engine.cs", "$PSScriptRoot\Case.cs", "$PSScriptRoot\Program.cs", "$PSScriptRoot\CasePages.cs", "$PSScriptRoot\Leads.cs", "$PSScriptRoot\Report.cs", "$PSScriptRoot\LeadPages.cs", "$PSScriptRoot\RawCopy.cs", "$PSScriptRoot\Compare.cs", "$PSScriptRoot\ComparePage.cs", "$PSScriptRoot\Image.cs", "$PSScriptRoot\Programs.cs", "$PSScriptRoot\Ad1.cs", "$PSScriptRoot\Machines.cs", "$PSScriptRoot\MachinePage.cs", "$PSScriptRoot\Indicators.cs", "$PSScriptRoot\IndicatorPage.cs", "$PSScriptRoot\Evtx.cs", "$PSScriptRoot\Sigma.cs", "$PSScriptRoot\Attack.cs", "$PSScriptRoot\Detect.cs", "$PSScriptRoot\DetectPage.cs", "$PSScriptRoot\Kit.cs", "$PSScriptRoot\KitPage.cs", "$PSScriptRoot\CaseReport.cs", "$PSScriptRoot\CaseReportPage.cs"
& "$fw\csc.exe" $cscArgs
if ($LASTEXITCODE -ne 0) { throw 'Build failed. See the messages above.' }
Write-Host "[+] Built: $root\DaleelGUI.exe" -ForegroundColor Green
Get-FileHash "$root\DaleelGUI.exe" -Algorithm SHA256 | Format-List
