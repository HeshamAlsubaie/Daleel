<#
.SYNOPSIS
    Daleel - Windows Artifacts Collector & Viewer  (Live system or mounted image)
.DESCRIPTION
    Collects key Windows forensic artifacts from the LIVE machine or from a
    MOUNTED IMAGE / triage folder, writes one CSV per artifact plus a merged
    timeline, and includes a console viewer with search / filter / sort.
    All timestamps are UTC (yyyy-MM-dd HH:mm:ss) unless the column says Local.
.EXAMPLE
    .\Daleel.ps1                                         # interactive menu
    .\Daleel.ps1 -Mode Live -NoView                      # live, all modules
    .\Daleel.ps1 -Mode Image -ImagePath F:\              # mounted image (Arsenal / FTK)
    .\Daleel.ps1 -Mode Image -ImagePath D:\case\disk.vhdx
    .\Daleel.ps1 -Mode Image -ImagePath D:\KAPE\out      # KAPE triage folder
    .\Daleel.ps1 -View -Path .\Daleel_Output\Daleel_PC01_20261017_101500
    .\Daleel.ps1 -ListModules
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu','Live','Image','File')]
    [string]   $Mode       = 'Menu',
    [string]   $ImagePath,
    [string[]] $FilePath,
    [ValidateSet('','View','Csv','Browse')]
    [string]   $Action = '',
    [switch]   $AllEvents,
    [string]   $OutputPath = (Join-Path $PWD 'Daleel_Output'),
    [string[]] $Modules    = @('All'),
    [int]      $Days       = -1,
    [int]      $MaxEvents  = 5000,
    [switch]   $NoHash,
    [switch]   $MinimalHives,
    [switch]   $NoView,
    [switch]   $Zip,
    [switch]   $View,
    [string]   $Path,
    [switch]   $ListModules
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$script:CsvSeparator = ','
try { $script:CsvSeparator = (Get-Culture).TextInfo.ListSeparator } catch {}
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
$Modules = @($Modules | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$script:Version  = '1.0.9'
$script:Timeline = New-Object System.Collections.Generic.List[object]
$script:Ctx      = $null
$script:LoadedHives = New-Object System.Collections.Generic.List[string]
$script:MountedDiskImage = $null

if (-not ('Daleel.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
namespace Daleel {
  public static class Native {
    [DllImport("ntdll.dll")]
    public static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint bufWs, out uint fragWs);
    [DllImport("ntdll.dll")]
    public static extern uint RtlDecompressBufferEx(ushort fmt, byte[] outBuf, int outSize, byte[] inBuf, int inSize, out int finalSize, byte[] ws);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr cls, IntPtr clsLen, IntPtr res,
        IntPtr subKeys, IntPtr maxSubKeyLen, IntPtr maxClassLen, IntPtr values, IntPtr maxValueNameLen,
        IntPtr maxValueLen, IntPtr secDesc, out long lastWrite);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint QueryDosDevice(string dev, System.Text.StringBuilder buf, int max);
    public static string DosDevice(string drive) {
        var sb = new System.Text.StringBuilder(1024);
        return QueryDosDevice(drive, sb, 1024) > 0 ? sb.ToString() : null;
    }
    [DllImport("ntdll.dll")]
    static extern int RtlAdjustPrivilege(int priv, [MarshalAs(UnmanagedType.U1)] bool enable, [MarshalAs(UnmanagedType.U1)] bool thread, [MarshalAs(UnmanagedType.U1)] out bool was);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyEx(IntPtr hKey, string sub, int options, int sam, out IntPtr result);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryValueEx(IntPtr hKey, string name, IntPtr reserved, out int type, byte[] data, ref int cb);
    [DllImport("advapi32.dll")]
    static extern int RegCloseKey(IntPtr h);
    public static byte[] BackupReadValue(string subKeyOfHklm, string valueName) {
        bool was; RtlAdjustPrivilege(17, true, false, out was);
        IntPtr h;
        if (RegOpenKeyEx(new IntPtr(unchecked((int)0x80000002)), subKeyOfHklm, 4, 0x20019, out h) != 0) return null;
        try {
            int type, cb = 0;
            if (RegQueryValueEx(h, valueName, IntPtr.Zero, out type, null, ref cb) != 0 || cb <= 0) return null;
            byte[] data = new byte[cb];
            if (RegQueryValueEx(h, valueName, IntPtr.Zero, out type, data, ref cb) != 0) return null;
            return data;
        } finally { RegCloseKey(h); }
    }
    public static long KeyLastWrite(RegistryKey k) {
        long ft = 0;
        if (k == null) return 0;
        if (RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
            IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) != 0) return 0;
        return ft;
    }
  }
}
'@ -ErrorAction SilentlyContinue
}

function Write-K {
    param([string]$Msg, [ValidateSet('Info','Ok','Warn','Err','Head')][string]$Level = 'Info')
    $c = @{ Info='Gray'; Ok='Green'; Warn='Yellow'; Err='Red'; Head='Cyan' }[$Level]
    $p = @{ Info='[*]';  Ok='[+]';   Warn='[!]';    Err='[-]'; Head='[#]' }[$Level]
    Write-Host "$p $Msg" -ForegroundColor $c
    if ($script:LogFile) { "$(Get-Date -Format s) $p $Msg" | Out-File -FilePath $script:LogFile -Append -Encoding UTF8 }
}

function Format-UTC {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    try {
        if ($Value -is [datetime]) {
            if ($Value.Year -lt 1971) { return '' }
            return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        }
        if ($Value -is [long] -or $Value -is [uint64] -or $Value -is [int64]) {
            if ($Value -le 0) { return '' }
            return [datetime]::FromFileTimeUtc([long]$Value).ToString('yyyy-MM-dd HH:mm:ss')
        }
        return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    } catch { return '' }
}

function ConvertFrom-FileTimeBytes {
    param([byte[]]$Bytes, [int]$Offset = 0)
    if ($null -eq $Bytes -or $Bytes.Length -lt ($Offset + 8)) { return '' }
    $ft = [BitConverter]::ToInt64($Bytes, $Offset)
    if ($ft -le 0) { return '' }
    try { return [datetime]::FromFileTimeUtc($ft).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' }
}

function ConvertFrom-SystemTimeBytes {
    param([byte[]]$b)
    if ($null -eq $b -or $b.Length -lt 16) { return '' }
    try {
        $d = New-Object datetime ([BitConverter]::ToUInt16($b,0)), ([BitConverter]::ToUInt16($b,2)), ([BitConverter]::ToUInt16($b,6)),
                                  ([BitConverter]::ToUInt16($b,8)), ([BitConverter]::ToUInt16($b,10)), ([BitConverter]::ToUInt16($b,12))
        return $d.ToString('yyyy-MM-dd HH:mm:ss')
    } catch { return '' }
}

$script:Epoch = New-Object datetime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
function ConvertFrom-KUnixSeconds {
    param($S)
    try { $l = [int64]$S; if ($l -le 0) { return '' }; return $script:Epoch.AddSeconds($l).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' }
}

function Add-Timeline {
    param([string]$Time, [string]$Source, [string]$Action, [string]$Item, [string]$User = '', [string]$Detail = '')
    if ([string]::IsNullOrWhiteSpace($Time)) { return }
    $script:Timeline.Add([pscustomobject]@{ TimestampUTC = $Time; Source = $Source; Action = $Action; Item = $Item; User = $User; Detail = $Detail })
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-KKeyTime {
    param($Key)
    try { return [long][Daleel.Native]::KeyLastWrite($Key) } catch { return [long]0 }
}

function Get-KeyLastWrite {
    param([string]$RegPath)
    try { $k = Get-Item -LiteralPath $RegPath -ErrorAction Stop; $t = Format-UTC ((Get-KKeyTime $k)); $k.Close(); return $t } catch { return '' }
}

function Resolve-KSid {
    param([string]$Sid)
    $wk = @{ 'S-1-5-18' = 'SYSTEM'; 'S-1-5-19' = 'LOCAL SERVICE'; 'S-1-5-20' = 'NETWORK SERVICE'; 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-545' = 'Users' }
    if ($wk.ContainsKey($Sid)) { return $wk[$Sid] }
    if ($script:Ctx -and $script:Ctx.SidMap.ContainsKey($Sid)) { return $script:Ctx.SidMap[$Sid] }
    if ($script:Ctx -and $script:Ctx.Mode -eq 'Live') {
        try { return (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value } catch {}
    }
    return $Sid
}

function Get-FileHashSafe {
    param([string]$FilePath)
    if ($NoHash -or [string]::IsNullOrWhiteSpace($FilePath) -or ($script:Ctx -and $script:Ctx.Mode -eq 'File')) { return '' }
    if (-not $script:HashCache) { $script:HashCache = @{} }
    if ($script:HashCache.ContainsKey($FilePath)) { return $script:HashCache[$FilePath] }
    $h = ''
    try { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $FilePath -PathType Leaf) { $h = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash } } catch {}
    $script:HashCache[$FilePath] = $h; return $h
}

function Get-SignatureSafe {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or ($script:Ctx -and $script:Ctx.Mode -eq 'File')) { return '' }
    if (-not $script:SigCache) { $script:SigCache = @{} }
    if ($script:SigCache.ContainsKey($FilePath)) { return $script:SigCache[$FilePath] }
    $s = ''
    try {
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $FilePath -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
            $s = "$($sig.Status)"
            if ($sig.SignerCertificate) { $s += ' | ' + ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1') }
            elseif ($script:Ctx -and $script:Ctx.Mode -eq 'Image' -and $s -eq 'NotSigned') { $s = 'NotSigned (no embedded signature; catalog-signed Windows files cannot be verified from an image)' }
        }
    } catch {}
    $script:SigCache[$FilePath] = $s; return $s
}

function Convert-KPath {
    param([string]$P)
    if ([string]::IsNullOrWhiteSpace($P)) { return $P }
    $P = $P -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', '%SystemRoot%' -replace '^(?i)system32\\', '%SystemRoot%\System32\'
    $P = $P -ireplace '%SystemRoot%', $script:Ctx.WinDir -ireplace '%windir%', $script:Ctx.WinDir
    $P = $P -ireplace '%ProgramFiles%', "$($script:Ctx.Root)\Program Files" -ireplace '%ProgramData%', "$($script:Ctx.Root)\ProgramData"
    $P = $P -ireplace '%SystemDrive%', $script:Ctx.Root
    if ($script:Ctx.Mode -eq 'Image') { $P = $P -replace '^[A-Za-z]:', $script:Ctx.Root }
    return $P
}

function Get-KCsvDelimiter {
    $d = $script:CsvSeparator
    if (-not $d -or $d.Length -ne 1) { $d = ',' }
    return [char]$d
}

function ConvertTo-KFlatRows {
    param($Rows)
    $list = @($Rows | Where-Object { $null -ne $_ })
    $cols = New-Object System.Collections.Generic.List[string]
    foreach ($r in $list) { foreach ($pr in $r.PSObject.Properties) { if (-not $cols.Contains($pr.Name)) { $cols.Add($pr.Name) } } }
    foreach ($r in $list) {
        $o = [ordered]@{}
        foreach ($c in $cols) {
            $v = $r.$c
            if ($null -eq $v) { $v = '' }
            elseif ($v -isnot [string] -and $v -is [Collections.IEnumerable]) { $v = (@($v) | ForEach-Object { "$_" }) -join '; ' }
            else { $v = "$v" }
            $v = ($v -replace "[\r\n\t]+", ' ').Replace([string][char]0, '')
            if ($v.Length -gt 32000) { $v = $v.Substring(0, 32000) + ' ...[truncated]' }
            if ($v -match '^[=+@]' -or $v -match '^-[^\d]') { $v = "'" + $v }
            $o[$c] = $v
        }
        [pscustomobject]$o
    }
}

function Export-KCsv {
    param($Rows, [string]$Path)
    if (Test-KTyped $Rows) { [Daleel.Fast]::WriteCsv([object[]]$Rows, $Path, (Get-KCsvDelimiter)); return }
    $flat = @(ConvertTo-KFlatRows $Rows)
    if ($flat.Count -eq 0) { return }
    $lines = [string[]]@($flat | ConvertTo-Csv -NoTypeInformation -Delimiter (Get-KCsvDelimiter))
    [IO.File]::WriteAllLines($Path, $lines, (New-Object Text.UTF8Encoding($true)))
}

function Import-KCsv {
    param([string]$Path)
    $first = ''
    try { $first = [string](Get-Content -LiteralPath $Path -TotalCount 1 -Encoding UTF8) } catch {}
    $best = ','; $bestN = -1
    foreach ($d in ',', ';', "`t") { $n = ($first.ToCharArray() | Where-Object { "$_" -eq $d }).Count; if ($n -gt $bestN) { $best = $d; $bestN = $n } }
    @(Import-Csv -LiteralPath $Path -Delimiter $best -Encoding UTF8)
}

function Get-KLabel {
    param([string]$Key)
    if ($script:ModuleTable -and $script:ModuleTable.Contains($Key) -and $script:ModuleTable[$Key].Label) { return $script:ModuleTable[$Key].Label }
    return $Key
}

function Get-KCount {
    param($X)
    if ($null -eq $X) { return 0 }
    if ($X -is [Collections.ICollection]) { return $X.Count }
    return 1
}

function Get-KUniquePath {
    param([string]$P)
    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $P)) { return $P }
    $d = Split-Path $P; $b = [IO.Path]::GetFileNameWithoutExtension($P); $e = [IO.Path]::GetExtension($P); $i = 2
    while (Test-Path -ErrorAction SilentlyContinue -LiteralPath (Join-Path $d "$b ($i)$e")) { $i++ }
    return (Join-Path $d "$b ($i)$e")
}

function Write-KHashes {
    param([string]$Dir)
    $h = @(Get-ChildItem -LiteralPath $Dir -Filter *.csv | Where-Object Name -ne 'hashes_sha256.csv' | Get-FileHash -Algorithm SHA256 |
        Select-Object @{ n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash)
    Export-KCsv $h (Join-Path $Dir 'hashes_sha256.csv')
}

function Get-ExeFromCommand {
    param([string]$Cmd)
    if ($Cmd -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($Cmd -match '^\s*(.+?\.(exe|sys|dll|com|bat|cmd|ps1|vbs|js))(\s|$)') { return $Matches[1] }
    return ''
}

function Repair-KHiveHeader {
    param([string]$Path)
    $fs = [IO.File]::Open($Path, 'Open', 'ReadWrite')
    try {
        $h = New-Object byte[] 512; [void]$fs.Read($h, 0, 512)
        if ([Text.Encoding]::ASCII.GetString($h, 0, 4) -ne 'regf') { return $false }
        $s1 = [BitConverter]::ToUInt32($h, 4); $s2 = [BitConverter]::ToUInt32($h, 8)
        [Array]::Copy([BitConverter]::GetBytes($s1), 0, $h, 8, 4)
        [uint32]$x = 0; for ($i = 0; $i -lt 508; $i += 4) { $x = $x -bxor [BitConverter]::ToUInt32($h, $i) }
        if ($x -eq 0) { $x = 1 } elseif ($x -eq [uint32]::MaxValue) { $x = [uint32]::MaxValue - 1 }
        [Array]::Copy([BitConverter]::GetBytes([uint32]$x), 0, $h, 508, 4)
        $fs.Position = 0; $fs.Write($h, 0, 512)
        return ($s1 -ne $s2)
    } finally { $fs.Close() }
}

function Test-KHiveDirty {
    param([string]$Path)
    try { $fs = [IO.File]::OpenRead($Path); $h = New-Object byte[] 12; [void]$fs.Read($h, 0, 12); $fs.Close() } catch { return $false }
    return ([BitConverter]::ToUInt32($h, 4) -ne [BitConverter]::ToUInt32($h, 8))
}

function Mount-KHive {
    param([string]$HiveFile, [string]$Name)
    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $HiveFile)) { return $null }
    if (-not $script:TempDir) { $script:TempDir = Join-Path $env:TEMP ('Daleel_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    $dir = Join-Path $script:TempDir "hive_$Name"; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $regName = "HKLM\$Name"
    & reg.exe unload $regName 2>&1 | Out-Null
    $copy = Join-Path $dir "$Name.hiv"
    $copyOne = {
        param($src, $dst)
        try { Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop } catch {
            & esentutl.exe /y $src /vss /d $dst 2>&1 | Out-Null
        }
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $dst) { (Get-Item -LiteralPath $dst -Force).Attributes = 'Normal'; return $true }
        return $false
    }
    if (-not (& $copyOne $HiveFile $copy)) { Write-K "Cannot copy hive $HiveFile" Warn; return $null }
    $logs = 0
    foreach ($ext in '.LOG', '.LOG1', '.LOG2') {
        $src = "$HiveFile$ext"
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $src) { if (& $copyOne $src "$copy$ext") { $logs++ } }
    }
    $dirty = Test-KHiveDirty $copy
    $o = & reg.exe load $regName $copy 2>&1
    if ($LASTEXITCODE -ne 0) {
        Get-ChildItem -LiteralPath $dir -Filter "$Name.hiv.LOG*" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        $null = Repair-KHiveHeader $copy
        $o2 = & reg.exe load $regName $copy 2>&1
        if ($LASTEXITCODE -ne 0) { Write-K "reg load failed for $HiveFile : $o | after header repair: $o2" Warn; return $null }
        Write-K ("  {0}: dirty hive{1} - opened anyway (changes that were only in .LOG1/.LOG2 may be missing)" -f (Split-Path $HiveFile -Leaf), $(if ($logs) { ', logs could not be replayed' } else { ', no .LOG1/.LOG2 beside it' })) Info
    } elseif ($dirty) {
        Write-K ("  {0}: dirty hive - {1}" -f (Split-Path $HiveFile -Leaf), $(if ($logs) { "transaction logs ($logs) replayed by Windows" } else { 'loaded as-is' })) Info
    }
    $script:LoadedHives.Add($regName)
    return "Registry::HKEY_LOCAL_MACHINE\$Name"
}

function Dismount-KHives {
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    foreach ($h in $script:LoadedHives) {
        for ($i = 0; $i -lt 3; $i++) {
            & reg.exe unload $h 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Milliseconds 500; [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
    $script:LoadedHives.Clear()
    if ($script:MountedDiskImage) { try { Dismount-DiskImage -ImagePath $script:MountedDiskImage | Out-Null } catch {}; $script:MountedDiskImage = $null }
    if ($script:TempDir -and (Test-Path -ErrorAction SilentlyContinue $script:TempDir)) { Remove-Item $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Find-WindowsRoot {
    param([string]$P)
    $P = $P.TrimEnd('\')
    if ($P -match '^[A-Za-z]$') { $P = "$($P):" }
    $cands = @($P, "$P\C", "$P\C`$", "$P\[root]")
    Get-ChildItem -LiteralPath "$P\" -Directory -ErrorAction SilentlyContinue | Select-Object -First 30 | ForEach-Object {
        $cands += $_.FullName; $cands += "$($_.FullName)\C"
    }
    foreach ($c in $cands) { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath "$c\Windows\System32\config\SYSTEM") { return $c.TrimEnd('\') } }
    return $null
}

function Resolve-ImageRoot {
    param([string]$P)
    $P = $P.Trim('"', ' ') -replace '/', '\'
    $ext = [IO.Path]::GetExtension($P).ToLower()
    if ($ext -in '.vhd', '.vhdx', '.iso') {
        Write-K "Mounting $ext read-only ..." Info
        $img = $null
        try { $img = Mount-DiskImage -ImagePath $P -Access ReadOnly -PassThru -ErrorAction Stop; $script:MountedDiskImage = $P }
        catch {
            $img = Get-DiskImage -ImagePath $P -ErrorAction SilentlyContinue
            if (-not $img -or -not $img.Attached) { throw }
            Write-K 'Image is already attached - using its existing drive letter(s)' Info
        }
        Start-Sleep -Seconds 2
        $letters = @()
        if ($ext -eq '.iso') { $letters = @(($img | Get-Volume).DriveLetter) }
        else { $letters = @(Get-Disk -Number (($img | Get-DiskImage).Number) | Get-Partition | Where-Object DriveLetter | Select-Object -ExpandProperty DriveLetter) }
        foreach ($l in $letters) { $r = Find-WindowsRoot "$($l):"; if ($r) { return $r } }
        throw 'Image mounted, but no Windows volume found. If partitions got no drive letter, assign one in Disk Management and use that letter.'
    }
    if ($ext -in '.e01', '.ex01', '.ad1', '.dd', '.raw', '.img', '.001', '.vmdk', '.aff', '.aff4') {
        throw "$ext cannot be mounted natively by Windows. Open it in DaleelGUI.exe (.e01, .dd, .raw, .img, .001, .ad1), or mount it first (Arsenal Image Mounter or FTK Imager -> Image Mounting, read-only), then give Daleel the drive letter, e.g. F:\"
    }
    $r = Find-WindowsRoot $P
    if (-not $r) { throw "No Windows\System32\config\SYSTEM found under $P" }
    return $r
}

function Initialize-KContext {
    param([string]$CtxMode, [string]$Root, [string[]]$Needs = @('System','Software','Users','Amcache'))
    $need = @{}; foreach ($x in $Needs) { $need[$x] = $true }
    if ($need.Users -or $need.Classes) { $need.Software = $true }
    Write-K ("Hives to load: {0}" -f $(if ($need.Count) { ($need.Keys | Sort-Object) -join ', ' } else { 'none' })) Info
    $script:TempDir = Join-Path $env:TEMP ("Daleel_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null

    $ctx = [pscustomobject]@{
        Mode = $CtxMode; Root = $Root; WinDir = "$Root\Windows"; UsersDir = "$Root\Users"
        System = $null; Software = $null; ControlSet = 'CurrentControlSet'; Amcache = $null
        UserHives = @(); ClassHives = @(); Sam = $null; Security = $null; SidMap = @{}; ComputerName = ''; BiasMinutes = $null
    }
    $script:Ctx = $ctx

    if ($CtxMode -eq 'Live') {
        $ctx.System = 'HKLM:\SYSTEM'; $ctx.Software = 'HKLM:\SOFTWARE'; $ctx.ComputerName = $env:COMPUTERNAME
    } else {
        if ($need.System) {
            $ctx.System = Mount-KHive "$Root\Windows\System32\config\SYSTEM" 'DALEEL_SYSTEM'
            if (-not $ctx.System) { throw 'Could not load SYSTEM hive (run as Administrator).' }
            $cur = (Get-ItemProperty "$($ctx.System)\Select" -ErrorAction SilentlyContinue).Current
            if (-not $cur) { $cur = 1 }
            $ctx.ControlSet = 'ControlSet{0:D3}' -f [int]$cur
            $ctx.ComputerName = (Get-ItemProperty "$($ctx.System)\$($ctx.ControlSet)\Control\ComputerName\ComputerName" -ErrorAction SilentlyContinue).ComputerName
        }
        if ($need.Software) { $ctx.Software = Mount-KHive "$Root\Windows\System32\config\SOFTWARE" 'DALEEL_SOFTWARE' }
        if (-not $ctx.ComputerName) { $ctx.ComputerName = 'IMAGE' }
    }

    $profiles = @()
    if ($ctx.Software) {
        Get-ChildItem "$($ctx.Software)\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction SilentlyContinue | ForEach-Object {
            $pp = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            $sid = $_.PSChildName
            $pth = "$($pp.ProfileImagePath)"
            $name = Split-Path $pth -Leaf
            if ($name) { $ctx.SidMap[$sid] = $name }
            $profiles += [pscustomobject]@{ Sid = $sid; Path = $pth; Name = $name; Key = $_.PSPath }
        }
    }
    $ctx | Add-Member -NotePropertyName Profiles -NotePropertyValue $profiles

    $uh = @()
    $loadedSids = @()
    if ($CtxMode -eq 'Live') {
        Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
            $uh += [pscustomobject]@{ Sid = $_.PSChildName; User = (Resolve-KSid $_.PSChildName); Root = "Registry::HKEY_USERS\$($_.PSChildName)" }
            $loadedSids += $_.PSChildName
        }
    }
    $n = 0
    if (-not $need.Users) { $profiles2 = @() } else { $profiles2 = $profiles }
    if (-not $need.Users) { $uh = @() }
    foreach ($p in ($profiles2 | Where-Object { $_.Sid -match '^S-1-5-21-' -and $_.Sid -notin $loadedSids })) {
        $n++
        $dir = Convert-KPath $p.Path
        $nt  = Join-Path $dir 'NTUSER.DAT'
        if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $nt)) { continue }
        $root = Mount-KHive $nt ("DALEEL_U$n")
        if ($root) { $uh += [pscustomobject]@{ Sid = $p.Sid; User = $p.Name; Root = $root } }
    }
    $ctx.UserHives = $uh

    $ch = @(); $loadedC = @()
    if ($need.Classes) {
        if ($CtxMode -eq 'Live') {
            Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^(S-1-5-21-[\d-]+)_Classes$' } | ForEach-Object {
                $sid = $_.PSChildName -replace '_Classes$', ''
                $ch += [pscustomobject]@{ Sid = $sid; User = (Resolve-KSid $sid); Root = "Registry::HKEY_USERS\$($_.PSChildName)" }; $loadedC += $sid
            }
        }
        $n = 0
        foreach ($p in ($profiles | Where-Object { $_.Sid -match '^S-1-5-21-' -and $_.Sid -notin $loadedC })) {
            $n++
            $uc = Join-Path (Convert-KPath $p.Path) 'AppData\Local\Microsoft\Windows\UsrClass.dat'
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $uc)) { continue }
            $root = Mount-KHive $uc ("DALEEL_C$n")
            if ($root) { $ch += [pscustomobject]@{ Sid = $p.Sid; User = $p.Name; Root = $root } }
        }
    }
    $ctx.ClassHives = $ch

    if ($need.Sam) { $ctx.Sam = Mount-KHive "$Root\Windows\System32\config\SAM" 'DALEEL_SAM'; if ($ctx.Sam) { Grant-KHiveRead $ctx.Sam } }
    if ($need.Security) { $ctx.Security = Mount-KHive "$Root\Windows\System32\config\SECURITY" 'DALEEL_SECURITY'; if ($ctx.Security) { Grant-KHiveRead $ctx.Security } }

    if ($ctx.System) {
        $b = (Get-ItemProperty "$($ctx.System)\$($ctx.ControlSet)\Control\TimeZoneInformation" -ErrorAction SilentlyContinue).ActiveTimeBias
        if ($null -ne $b) { $ctx.BiasMinutes = [BitConverter]::ToInt32([BitConverter]::GetBytes([int64]$b), 0) }
    }

    $am = "$Root\Windows\AppCompat\Programs\Amcache.hve"
    if ($need.Amcache -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $am)) { $ctx.Amcache = Mount-KHive $am 'DALEEL_AMCACHE' }

    Write-K ("Context ready: {0} | Root={1} | Computer={2} | ControlSet={3} | UserHives={4} | ClassHives={5}" -f $CtxMode, $Root, $ctx.ComputerName, $ctx.ControlSet, $uh.Count, $ch.Count) Ok
}

function Get-UserProfileDirs {
    Get-ChildItem $script:Ctx.UsersDir -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public','Default','Default User','All Users') -and ($_.Attributes -notmatch 'ReparsePoint') }
}

function Expand-MamBytes {
    param([byte[]]$Data)
    if ([Text.Encoding]::ASCII.GetString($Data, 0, 3) -ne 'MAM') { return $Data }
    $uSize = [BitConverter]::ToInt32($Data, 4)
    $comp  = New-Object byte[] ($Data.Length - 8)
    [Array]::Copy($Data, 8, $comp, 0, $comp.Length)
    $ws = [uint32]0; $fs = [uint32]0
    [void][Daleel.Native]::RtlGetCompressionWorkSpaceSize(4, [ref]$ws, [ref]$fs)
    $work = New-Object byte[] $ws; $out = New-Object byte[] $uSize; $final = 0
    $rc = [Daleel.Native]::RtlDecompressBufferEx(4, $out, $uSize, $comp, $comp.Length, [ref]$final, $work)
    if ($rc -ne 0) { throw ('RtlDecompressBufferEx failed: 0x{0:X}' -f $rc) }
    return $out
}

function Get-KSystemInfo {
    $cv = Get-ItemProperty "$($script:Ctx.Software)\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    $cs = "$($script:Ctx.System)\$($script:Ctx.ControlSet)"
    $tz = Get-ItemProperty "$cs\Control\TimeZoneInformation" -ErrorAction SilentlyContinue
    $shutdown = ConvertFrom-FileTimeBytes ((Get-ItemProperty "$cs\Control\Windows" -ErrorAction SilentlyContinue).ShutdownTime) 0
    $install = ''
    if ($cv.InstallDate) { $install = ConvertFrom-KUnixSeconds (ConvertTo-UInt32 $cv.InstallDate) }
    Add-Timeline $install  'SystemInfo' 'OS Installed'  "$($cv.ProductName)"
    Add-Timeline $shutdown 'SystemInfo' 'Last Shutdown' $script:Ctx.ComputerName
    $row = [ordered]@{
        Mode = $script:Ctx.Mode; Source = $script:Ctx.Root; ComputerName = $script:Ctx.ComputerName
        ProductName = $cv.ProductName; DisplayVersion = $cv.DisplayVersion; Build = "$($cv.CurrentBuild).$($cv.UBR)"
        RegisteredOwner = $cv.RegisteredOwner; InstallDateUTC = $install; LastShutdownUTC = $shutdown
        TimeZone = $tz.TimeZoneKeyName; ActiveBiasMinutes = $tz.ActiveTimeBias
        LastBootUTC = ''; Domain = ''; Model = ''
    }
    if ($script:Ctx.Mode -eq 'Live') {
        $os = Get-CimInstance Win32_OperatingSystem; $c = Get-CimInstance Win32_ComputerSystem
        $row.LastBootUTC = Format-UTC $os.LastBootUpTime; $row.Domain = $c.Domain; $row.Model = "$($c.Manufacturer) $($c.Model)"
        Add-Timeline $row.LastBootUTC 'SystemInfo' 'Last Boot' $script:Ctx.ComputerName
    }
    $row.CollectedBy = "$env:USERDOMAIN\$env:USERNAME"; $row.CollectedUTC = Format-UTC (Get-Date); $row.DaleelVersion = $script:Version
    [pscustomobject]$row
}

function Get-KUsers {
    $local = @{}
    if ($script:Ctx.Mode -eq 'Live' -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) { Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object { $local["$($_.SID)"] = $_ } }
    foreach ($p in $script:Ctx.Profiles) {
        $pp = Get-ItemProperty $p.Key -ErrorAction SilentlyContinue
        $load = ''; $unload = ''
        if ($null -ne $pp.LocalProfileLoadTimeHigh)   { $load   = Format-UTC ([int64](([uint64](ConvertTo-UInt32 $pp.LocalProfileLoadTimeHigh) -shl 32) -bor (ConvertTo-UInt32 $pp.LocalProfileLoadTimeLow))) }
        if ($null -ne $pp.LocalProfileUnloadTimeHigh) { $unload = Format-UTC ([int64](([uint64](ConvertTo-UInt32 $pp.LocalProfileUnloadTimeHigh) -shl 32) -bor (ConvertTo-UInt32 $pp.LocalProfileUnloadTimeLow))) }
        Add-Timeline $load   'Profiles' 'Profile Loaded (logon)'    $p.Name $p.Name
        Add-Timeline $unload 'Profiles' 'Profile Unloaded (logoff)' $p.Name $p.Name
        $lu = $local[$p.Sid]
        [pscustomobject]@{
            User = $p.Name; SID = $p.Sid; ProfilePath = $p.Path
            ProfileKeyLastWriteUTC = (Get-KeyLastWrite $p.Key)
            ProfileLoadUTC = $load; ProfileUnloadUTC = $unload
            Enabled = if ($lu) { $lu.Enabled } else { '' }
            LastLogonUTC = if ($lu) { Format-UTC $lu.LastLogon } else { '' }
            PasswordSetUTC = if ($lu) { Format-UTC $lu.PasswordLastSet } else { '' }
        }
    }
}

function Convert-KPrefetchFile {
    param([IO.FileInfo]$f)
    $row = [ordered]@{ Executable = ''; RunCount = ''; LastRunUTC = ''; PreviousRunsUTC = ''; ExecutablePath = ''
        PfFile = $f.Name; PfCreatedUTC = (Format-UTC $f.CreationTime); PfModifiedUTC = (Format-UTC $f.LastWriteTime); Version = ''; ParseError = ''; FilesReferencedCount = ''; FilesReferenced = '' }
    try {
        $data = Expand-MamBytes ([IO.File]::ReadAllBytes($f.FullName))
        $ver  = [BitConverter]::ToUInt32($data, 0)
        $row.Version = $ver
        $row.Executable = ([Text.Encoding]::Unicode.GetString($data, 0x10, 60)).Split([char]0)[0]
        $times = @()
        switch ($ver) {
            { $_ -in 30, 31 } {
                $rcOff = if ([BitConverter]::ToUInt32($data, 0x54) -eq 0x128) { 0xC8 } else { 0xD0 }
                $times = for ($i = 0; $i -lt 8; $i++) { ConvertFrom-FileTimeBytes $data (0x80 + $i * 8) }
                $row.RunCount = [BitConverter]::ToUInt32($data, $rcOff)
            }
            26 { $times = for ($i = 0; $i -lt 8; $i++) { ConvertFrom-FileTimeBytes $data (0x80 + $i * 8) }; $row.RunCount = [BitConverter]::ToUInt32($data, 0xD0) }
            23 { $times = @(ConvertFrom-FileTimeBytes $data 0x80); $row.RunCount = [BitConverter]::ToUInt32($data, 0x98) }
            17 { $times = @(ConvertFrom-FileTimeBytes $data 0x78); $row.RunCount = [BitConverter]::ToUInt32($data, 0x90) }
            default { $row.ParseError = "Unknown version $ver" }
        }
        $times = @($times | Where-Object { $_ })
        if ($times.Count) { $row.LastRunUTC = $times[0]; $row.PreviousRunsUTC = ($times | Select-Object -Skip 1) -join '; ' }
        $strOff = [BitConverter]::ToUInt32($data, 0x64); $strSize = [BitConverter]::ToUInt32($data, 0x68)
        if ($strOff -gt 0 -and ($strOff + $strSize) -le $data.Length) {
            $refs = @([Text.Encoding]::Unicode.GetString($data, $strOff, $strSize).Split([char]0) | Where-Object { $_ })
            $row.FilesReferencedCount = $refs.Count
            $lib = '\.(dll|mui|nls|sys|drv|ttf|ttc|fon|cpl|ocx|winmd|pyd)$'
            $row.FilesReferenced = (@($refs | Where-Object { $_ -notmatch $lib }) + @($refs | Where-Object { $_ -match $lib })) -join ' | '
            $hit = $refs | Where-Object { $_ -like "*\$($row.Executable)" } | Select-Object -First 1
            if ($hit) { $row.ExecutablePath = $hit }
        }
        foreach ($t in $times) { Add-Timeline $t 'Prefetch' 'Executed' $row.Executable '' "RunCount=$($row.RunCount)" }
    } catch { $row.ParseError = $_.Exception.Message }
    [pscustomobject]$row
}

function Get-KRADAR {
    $root = "$($script:Ctx.Software)\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications"
    if (-not (Test-Path -LiteralPath $root -ErrorAction SilentlyContinue)) { Write-K '  RADAR: no DiagnosedApplications key (no program was examined on this system)' Info; return }
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $v = $k.GetValue('LastDetectionTime')
        $t = if ($v -is [byte[]]) { ConvertFrom-FileTimeBytes $v 0 } elseif ($null -ne $v) { Format-UTC ([long]$v) } else { '' }
        Add-Timeline $t 'RADAR' 'Program was running (high memory use)' $k.PSChildName
        [pscustomobject]@{ Program = $k.PSChildName; LastDetectionUTC = $t; KeyLastWriteUTC = (Format-UTC (Get-KKeyTime $k)) }
    }
}

function Get-KPrefetch {
    $pfDir = "$($script:Ctx.WinDir)\Prefetch"
    $setting = $null
    if ($script:Ctx.System) {
        $setting = (Get-ItemProperty "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Control\Session Manager\Memory Management\PrefetchParameters" -ErrorAction SilentlyContinue).EnablePrefetcher
    }
    $why = switch ("$setting") { '0' { 'Prefetch was DISABLED on this system (EnablePrefetcher=0 - the default on Windows Server)' } '1' { 'EnablePrefetcher=1 (application launch prefetch on)' } '2' { 'EnablePrefetcher=2 (boot prefetch only - no application .pf files)' } '3' { 'EnablePrefetcher=3 (enabled)' } default { 'EnablePrefetcher value not available' } }
    $item = $null
    try { $item = Get-Item -LiteralPath $pfDir -Force -ErrorAction Stop } catch {
        if ($_.Exception -is [UnauthorizedAccessException] -or "$($_.Exception.Message)" -match 'denied') {
            Write-K "Prefetch: ACCESS DENIED to $pfDir (NTFS permissions of the image). Run as Administrator, or mount with Arsenal / FTK 'Block Device' and retry." Err
        } else {
            Write-K "Prefetch: folder $pfDir does not exist. $why" Warn
        }
        return
    }
    try { $pf = @(Get-ChildItem -LiteralPath $pfDir -Filter *.pf -Force -ErrorAction Stop) }
    catch { Write-K "Prefetch: ACCESS DENIED listing $pfDir ($($_.Exception.Message)). Run as Administrator." Err; return }
    if ($pf.Count -eq 0) { Write-K "Prefetch: $pfDir exists but has no .pf files. $why" Warn; return }
    $pf | ForEach-Object { Convert-KPrefetchFile $_ }
}

function ConvertFrom-KShimCache {
    param([byte[]]$Data)
    $rows = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Data -or $Data.Length -lt 8) { Write-K 'ShimCache: AppCompatCache value is empty' Warn; return }
    $sig = [BitConverter]::ToUInt32($Data, 0)
    $mk = { param($i, $path, $mod, $flag, $fmt)
        $path = $path -replace '^\\\?\?\\', ''
        Add-Timeline $mod 'ShimCache' 'File LastModified (in cache)' $path '' "Position=$i"
        $rows.Add([pscustomobject]@{ Position = $i; Path = $path; LastModifiedUTC = $mod; ExecutedFlag = $flag; Format = $fmt; Note = 'Presence != proof of execution' }) }
    $p10 = { param([int]$pos, [bool]$dry)
        $i = 0; $ok = 0
        while ($pos + 12 -lt $Data.Length -and [Text.Encoding]::ASCII.GetString($Data, $pos, 4) -eq '10ts') {
            $size = [BitConverter]::ToUInt32($Data, $pos + 8); $p = $pos + 12
            if ($size -lt 14 -or $pos + 12 + $size -gt $Data.Length) { break }
            $pl = [BitConverter]::ToUInt16($Data, $p); $p += 2
            if ($pl -eq 0 -or $pl % 2 -or $p + $pl + 12 -gt $Data.Length) { break }
            $path = [Text.Encoding]::Unicode.GetString($Data, $p, $pl); $p += $pl
            $mod = ConvertFrom-FileTimeBytes $Data $p; $p += 8
            $dl = [BitConverter]::ToUInt32($Data, $p); $p += 4
            $flag = ''; if ($dl -ge 4 -and $p + $dl -le $Data.Length) { $flag = [BitConverter]::ToUInt32($Data, $p + $dl - 4) }
            if ($path -match '\\') { $ok++ }
            if (-not $dry) { & $mk $i $path $mod $flag 'Win10/11' }
            $i++; $pos += 12 + [int]$size
        }
        return $ok
    }
    $p8 = { param([int]$pos, [bool]$dry)
        $i = 0; $ok = 0
        while ($pos + 12 -lt $Data.Length) {
            $tag = [Text.Encoding]::ASCII.GetString($Data, $pos, 4); if ($tag -notin '00ts', '10ts') { break }
            $size = [BitConverter]::ToUInt32($Data, $pos + 8); $p = $pos + 12
            if ($size -lt 14 -or $pos + 12 + $size -gt $Data.Length) { break }
            $pl = [BitConverter]::ToUInt16($Data, $p); $p += 2
            if ($pl -eq 0 -or $pl % 2 -or $p + $pl + 2 -gt $Data.Length) { break }
            $path = [Text.Encoding]::Unicode.GetString($Data, $p, $pl); $p += $pl
            $kl = [BitConverter]::ToUInt16($Data, $p); $p += 2 + $kl
            if ($p + 16 -gt $Data.Length) { break }
            $flags = [BitConverter]::ToUInt32($Data, $p); $p += 8
            $mod = ConvertFrom-FileTimeBytes $Data $p
            if ($path -match '\\' -and ($mod -eq '' -or $mod -match '^(19[89]\d|2[01]\d\d)-')) { $ok++ }
            if (-not $dry) { & $mk $i $path $mod $(if ($flags -band 0x2) { 'Yes (InsertFlags)' } else { '' }) $(if ($tag -eq '00ts') { 'Win8.0/2012' } else { 'Win8.1/2012R2' }) }
            $i++; $pos += 12 + [int]$size
        }
        return $ok
    }
    if ($sig -in 0x30, 0x34) { [void](& $p10 ([int]$sig) $false) }
    elseif ($sig -eq 0x80) { [void](& $p8 0x80 $false) }
    elseif ([BitConverter]::ToInt32($Data, 0) -eq 0xBADC0FEE) {
        $count = [BitConverter]::ToUInt32($Data, 4)
        $off64 = [BitConverter]::ToUInt64($Data, 0x88); $pl0 = [BitConverter]::ToUInt16($Data, 0x80)
        $x64 = ($pl0 -gt 0 -and $off64 -gt 0x80 -and $off64 + $pl0 -le [uint64]$Data.Length)
        $es = if ($x64) { 0x30 } else { 0x20 }
        for ($i = 0; $i -lt $count; $i++) {
            $e = 0x80 + $i * $es; if ($e + $es -gt $Data.Length) { break }
            $pl = [BitConverter]::ToUInt16($Data, $e)
            if ($x64) { $po = [long][BitConverter]::ToUInt64($Data, $e + 8); $mo = $e + 16; $ins = [BitConverter]::ToUInt32($Data, $e + 24) }
            else { $po = [long][BitConverter]::ToUInt32($Data, $e + 4); $mo = $e + 8; $ins = [BitConverter]::ToUInt32($Data, $e + 16) }
            if ($po + $pl -gt $Data.Length) { break }
            & $mk $i ([Text.Encoding]::Unicode.GetString($Data, [int]$po, $pl)) (ConvertFrom-FileTimeBytes $Data $mo) $(if ($ins -band 0x2) { 'Yes (InsertFlags)' } else { '' }) $(if ($x64) { 'Win7/2008R2 x64' } else { 'Win7/2008 x86' })
        }
    }
    if ($rows.Count -eq 0) {
        $first = -1
        for ($o = 0; $o + 16 -le $Data.Length; $o += 4) { $t = [Text.Encoding]::ASCII.GetString($Data, $o, 4); if ($t -eq '10ts' -or $t -eq '00ts') { $first = $o; break } }
        $nz = 0; foreach ($x in $Data) { if ($x -ne 0) { $nz++; break } }
        if ($first -ge 0) {
            $n8 = & $p8 $first $true; $n10 = & $p10 $first $true
            if ($n8 -gt 0 -and $n8 -ge $n10) { [void](& $p8 $first $false) } elseif ($n10 -gt 0) { [void](& $p10 $first $false) }
            if ($rows.Count) { Write-K ('  ShimCache: header 0x{0:X8} unusual - {1} entries recovered by signature scan' -f $sig, $rows.Count) Info }
        }
        if ($rows.Count -eq 0) {
            if ($nz -eq 0) { Write-K "ShimCache: the AppCompatCache value ($($Data.Length) bytes) is all zeros - Windows writes this cache at shutdown, so a system that was never cleanly shut down / rebooted may hold no entries" Warn }
            else { Write-K ('ShimCache: header 0x{0:X8}, {1} bytes - no cache entries found (XP/Vista format or empty cache)' -f $sig, $Data.Length) Warn }
        }
    }
    $rows.ToArray()
}

function Get-KShimCache {
    $key = "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Control\Session Manager\AppCompatCache"
    $data = (Get-ItemProperty $key -Name AppCompatCache -ErrorAction SilentlyContinue).AppCompatCache
    if (-not $data) {
        $data = (Get-ItemProperty "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Control\Session Manager\AppCompatibility" -Name AppCompatCache -ErrorAction SilentlyContinue).AppCompatCache
    }
    if (-not $data) { Write-K 'AppCompatCache value not readable' Warn; return }
    ConvertFrom-KShimCache $data
}

function Convert-KRecentFileCache {
    param([string]$Path)
    $c = Copy-KLockedFile $Path; if (-not $c) { return }
    $b = [IO.File]::ReadAllBytes($c); $mod = Format-UTC (Get-Item -LiteralPath $Path -Force).LastWriteTime
    $pos = 0x14; $i = 0
    while ($pos + 4 -le $b.Length) {
        $n = [BitConverter]::ToUInt32($b, $pos); if ($n -eq 0 -or $n -gt 2048 -or $pos + 4 + $n * 2 -gt $b.Length) { break }
        $path = [Text.Encoding]::Unicode.GetString($b, $pos + 4, $n * 2); $pos += 4 + $n * 2 + 2
        [pscustomobject]@{ Path = $path; Name = (Split-Path $path -Leaf); SHA1 = ''; Publisher = ''; Product = ''; Version = ''; Size = ''; LinkDate = ''; IsOsComponent = ''
            KeyLastWriteUTC = ''; FileModifiedUTC = ''; FileCreatedUTC = ''; Format = 'RecentFileCache.bcf (Win7)'; Note = "Position $i; .bcf last written $mod" }
        $i++
    }
}

function Get-KAmcache {
    $any = $false
    if ($script:Ctx.Amcache) {
        $new = "$($script:Ctx.Amcache)\Root\InventoryApplicationFile"
        $old = "$($script:Ctx.Amcache)\Root\File"
        if (Test-Path -ErrorAction SilentlyContinue $new) {
            $any = $true
            Get-ChildItem $new -ErrorAction SilentlyContinue | ForEach-Object {
                $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                $lw = Format-UTC ((Get-KKeyTime $_))
                $sha1 = "$($v.FileId)"; if ($sha1.Length -eq 44) { $sha1 = $sha1.Substring(4) }
                Add-Timeline $lw 'Amcache' 'Program entry (key LastWrite)' $v.LowerCaseLongPath '' "SHA1=$sha1"
                [pscustomobject]@{ Path = $v.LowerCaseLongPath; Name = $v.Name; SHA1 = $sha1; Publisher = $v.Publisher; Product = $v.ProductName
                    Version = $v.Version; Size = $v.Size; LinkDate = $v.LinkDate; IsOsComponent = $v.IsOsComponent; KeyLastWriteUTC = $lw
                    FileModifiedUTC = ''; FileCreatedUTC = ''; Format = 'InventoryApplicationFile (Win10 1709+)'; Note = '' }
            }
        } elseif (Test-Path -ErrorAction SilentlyContinue $old) {
            $any = $true
            Write-K '  Amcache old format (Win8/8.1/2012/Win10 before 1709) - reading Root\File' Info
            Get-ChildItem $old -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
                    $k = $_
                    $path = "$($k.GetValue('15'))"; if (-not $path) { return }
                    $lw = Format-UTC ((Get-KKeyTime $k))
                    $sha1 = "$($k.GetValue('101'))"; if ($sha1.Length -eq 44) { $sha1 = $sha1.Substring(4) }
                    $link = ''; $lv = $k.GetValue('f'); if ($lv) { $link = ConvertFrom-KUnixSeconds (ConvertTo-UInt32 $lv) }
                    Add-Timeline $lw 'Amcache' 'Program entry (key LastWrite ~ first run)' $path '' "SHA1=$sha1"
                    [pscustomobject]@{ Path = $path; Name = (Split-Path $path -Leaf); SHA1 = $sha1; Publisher = "$($k.GetValue('1'))"; Product = "$($k.GetValue('0'))"
                        Version = "$($k.GetValue('5'))"; Size = "$($k.GetValue('6'))"; LinkDate = $link; IsOsComponent = ''; KeyLastWriteUTC = $lw
                        FileModifiedUTC = (Format-UTC $k.GetValue('11')); FileCreatedUTC = (Format-UTC $k.GetValue('12')); Format = 'Root\File (old)'; Note = '' }
                }
            }
        } else { Write-K 'Amcache: neither InventoryApplicationFile nor Root\File found' Warn }
    } else { Write-K 'Amcache.hve not available' Warn }
    $bcf = "$($script:Ctx.WinDir)\AppCompat\Programs\RecentFileCache.bcf"
    if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $bcf) { $any = $true; Convert-KRecentFileCache $bcf }
    if (-not $any) { Write-K 'Amcache: no Amcache.hve or RecentFileCache.bcf in this system' Warn }
}

function Convert-KDevicePath {
    param([string]$P)
    if ($P -notlike '\Device\*') { return $P }
    if ($script:Ctx.Mode -ne 'Live') { return $P }
    if (-not $script:DosMap) {
        $script:DosMap = @{}
        foreach ($l in [char[]](67..90)) {
            $d = $null; try { $d = [Daleel.Native]::DosDevice("$($l):") } catch {}
            if ($d) { $script:DosMap[$d.ToLower()] = "$($l):" }
        }
    }
    foreach ($k in $script:DosMap.Keys) { if ($P.ToLower().StartsWith("$k\")) { return $script:DosMap[$k] + $P.Substring($k.Length) } }
    return $P
}

function Get-KBAM {
    $cs = "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Services"
    $seen = @{ BAM = 0; DAM = 0 }; $keyFound = @{ BAM = $false; DAM = $false }
    foreach ($src in @(@('BAM', "$cs\bam\State\UserSettings"), @('BAM', "$cs\bam\UserSettings"), @('DAM', "$cs\dam\State\UserSettings"), @('DAM', "$cs\dam\UserSettings"))) {
        $r = $src[1]
        if (-not (Test-Path -ErrorAction SilentlyContinue $r)) { continue }
        $keyFound[$src[0]] = $true
        Get-ChildItem $r -ErrorAction SilentlyContinue | ForEach-Object {
            $sid = $_.PSChildName; $user = Resolve-KSid $sid
            foreach ($name in $_.GetValueNames()) {
                if ($name -in 'Version', 'SequenceNumber') { continue }
                $v = $_.GetValue($name)
                if ($v -isnot [byte[]] -or $v.Length -lt 8) { continue }
                $t = ConvertFrom-FileTimeBytes $v 0
                $path = Convert-KDevicePath $name
                $prog = if ($path -match '\\') { Split-Path $path -Leaf } else { ($path -split '_')[0] }
                Add-Timeline $t $src[0] 'Executed (last)' $path $user
                $seen[$src[0]]++
                [pscustomobject]@{ User = $user; Program = $prog; LastExecutionUTC = $t; Path = $path; Source = $src[0]; SID = $sid }
            }
        }
    }
    foreach ($x in 'BAM', 'DAM') {
        $state = if ($seen[$x]) { "$($seen[$x]) entries" } elseif ($keyFound[$x]) { 'key present but empty' } else { 'key not present' }
        $note = if ($x -eq 'DAM' -and -not $seen[$x]) { ' (normal: DAM records only on Modern Standby laptops/tablets, not on desktops or VMs)' } else { '' }
        Write-K "  $x : $state$note" Info
    }
}

function ConvertFrom-Rot13 {
    param([string]$s)
    -join ($s.ToCharArray() | ForEach-Object {
        $c = [int]$_
        if ($c -ge 65 -and $c -le 90) { [char](((($c - 65) + 13) % 26) + 65) }
        elseif ($c -ge 97 -and $c -le 122) { [char](((($c - 97) + 13) % 26) + 97) }
        else { $_ }
    })
}

function Get-KUserAssist {
    foreach ($h in $script:Ctx.UserHives) {
        $ua = "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        if (-not (Test-Path -ErrorAction SilentlyContinue $ua)) { continue }
        Get-ChildItem $ua -ErrorAction SilentlyContinue | ForEach-Object {
            $guid = $_.PSChildName
            $ck = Get-Item (Join-Path $_.PSPath 'Count') -ErrorAction SilentlyContinue
            if (-not $ck) { return }
            foreach ($name in $ck.GetValueNames()) {
                $v = $ck.GetValue($name); $dec = ConvertFrom-Rot13 $name
                $row = [ordered]@{ User = $h.User; Program = $dec; RunCount = ''; FocusCount = ''; FocusTimeSec = ''; LastRunUTC = ''; GUID = $guid }
                if ($v -is [byte[]] -and $v.Length -ge 68) {
                    $row.RunCount = [BitConverter]::ToUInt32($v, 4); $row.FocusCount = [BitConverter]::ToUInt32($v, 8)
                    $row.FocusTimeSec = [math]::Round([BitConverter]::ToUInt32($v, 12) / 1000); $row.LastRunUTC = ConvertFrom-FileTimeBytes $v 60
                    Add-Timeline $row.LastRunUTC 'UserAssist' 'GUI Program Run' $dec $h.User "RunCount=$($row.RunCount)"
                }
                [pscustomobject]$row
            }
            $ck.Close()
        }
    }
}

function Get-KUserMRU {
    foreach ($h in $script:Ctx.UserHives) {
        $exp = "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer"
        $k = Get-Item "$exp\RunMRU" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k))
            $order = "$($k.GetValue('MRUList'))".ToCharArray()
            $i = 0
            foreach ($l in $order) { $i++
                $val = "$($k.GetValue("$l"))" -replace '\\1$', ''
                if ($i -eq 1) { Add-Timeline $lw 'RunMRU' 'Win+R command (most recent)' $val $h.User }
                [pscustomobject]@{ User = $h.User; Type = 'RunMRU'; Order = $i; Value = $val; KeyLastWriteUTC = if ($i -eq 1) { $lw } else { '' } }
            }
            $k.Close()
        }
        $k = Get-Item "$exp\TypedPaths" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k))
            $k.GetValueNames() | Sort-Object { [int]($_ -replace '\D', '') } | ForEach-Object {
                [pscustomobject]@{ User = $h.User; Type = 'TypedPaths'; Order = ($_ -replace '\D', ''); Value = "$($k.GetValue($_))"; KeyLastWriteUTC = if ($_ -eq 'url1') { $lw } else { '' } }
            }
            $k.Close()
        }
        $k = Get-Item "$exp\WordWheelQuery" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k))
            foreach ($n in ($k.GetValueNames() | Where-Object { $_ -match '^\d+$' })) {
                $b = $k.GetValue($n)
                $txt = if ($b -is [byte[]]) { [Text.Encoding]::Unicode.GetString($b).TrimEnd([char]0) } else { "$b" }
                [pscustomobject]@{ User = $h.User; Type = 'ExplorerSearch'; Order = $n; Value = $txt; KeyLastWriteUTC = $lw }
            }
            $k.Close()
        }
    }
}

function Convert-KStartupItem {
    param([IO.FileInfo]$F, [string]$User)
    $target = ''
    if ($F.Extension -eq '.lnk') { try { $target = (ConvertFrom-KLnkBytes ([IO.File]::ReadAllBytes($F.FullName))).TargetPath } catch {} }
    $cmd = if ($target) { $target } else { $F.FullName }
    Add-Timeline (Format-UTC $F.CreationTime) 'Autoruns' 'Startup item created' $cmd $User
    [pscustomobject]@{ Category = 'StartupFolder'; Location = $F.DirectoryName; Name = $F.Name; Command = $cmd; User = $User; KeyLastWriteUTC = ''; Extra = "Created=$(Format-UTC $F.CreationTime)" }
}

function Convert-KWmiRepo {
    param([string]$Path)
    $p = Copy-KLockedFile $Path; if (-not $p) { return }
    $b = [IO.File]::ReadAllBytes($p)
    $txt = [Text.Encoding]::Unicode.GetString($b) + [Text.Encoding]::ASCII.GetString($b)
    $hits = [regex]::Matches($txt, '(CommandLineEventConsumer|ActiveScriptEventConsumer)').Count
    if ($hits -eq 0) { return }
    $cmds = [regex]::Matches([Text.Encoding]::ASCII.GetString($b), '(?i)(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32)[^\x00]{0,300}') | ForEach-Object { $_.Value } | Select-Object -Unique -First 20
    [pscustomobject]@{ Category = 'WMI-Consumer'; Location = 'OBJECTS.DATA'; Name = "$hits consumer reference(s)"; Command = ($cmds -join ' || '); User = ''; KeyLastWriteUTC = ''; Extra = 'Heuristic - confirm with a WMI repository parser' }
}

function Get-KAutoruns {
    $out = New-Object System.Collections.Generic.List[object]
    $runPaths = 'Microsoft\Windows\CurrentVersion\Run', 'Microsoft\Windows\CurrentVersion\RunOnce',
                'Wow6432Node\Microsoft\Windows\CurrentVersion\Run', 'Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                'Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    $hives = @()
    if ($script:Ctx.Software) { $hives += [pscustomobject]@{ User = 'MACHINE'; Root = $script:Ctx.Software } }
    $hives += $script:Ctx.UserHives | ForEach-Object { [pscustomobject]@{ User = $_.User; Root = "$($_.Root)\Software" } }
    foreach ($h in $hives) {
        foreach ($rp in $runPaths) {
            $k = Get-Item "$($h.Root)\$rp" -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            $lw = Format-UTC ((Get-KKeyTime $k))
            foreach ($n in $k.GetValueNames()) {
                $cmd = "$($k.GetValue($n))"
                Add-Timeline $lw 'Autoruns' 'Run key LastWrite' "$n -> $cmd" $h.User
                $out.Add([pscustomobject]@{ Category = 'RunKey'; Location = $rp; Name = $n; Command = $cmd; User = $h.User; KeyLastWriteUTC = $lw; Extra = '' })
            }
            $k.Close()
        }
    }
    $wl = $null
    if ($script:Ctx.Software) { $wl = Get-ItemProperty "$($script:Ctx.Software)\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue }
    foreach ($n in 'Shell', 'Userinit', 'Taskman', 'AppSetup') {
        if ($wl.$n) { $out.Add([pscustomobject]@{ Category = 'Winlogon'; Location = 'Winlogon'; Name = $n; Command = $wl.$n; User = 'MACHINE'; KeyLastWriteUTC = ''; Extra = 'Expected: explorer.exe / userinit.exe,' }) }
    }
    $ifeo = @(); if ($script:Ctx.Software) { $ifeo = @(Get-ChildItem "$($script:Ctx.Software)\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue) }
    $ifeo | ForEach-Object {
        $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger
        if ($d) { $out.Add([pscustomobject]@{ Category = 'IFEO-Debugger'; Location = 'IFEO'; Name = $_.PSChildName; Command = $d; User = 'MACHINE'; KeyLastWriteUTC = (Format-UTC ((Get-KKeyTime $_))); Extra = 'Highly suspicious if unexpected' }) }
    }
    $startDirs = @(@('All users', "$($script:Ctx.Root)\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"))
    Get-UserProfileDirs | ForEach-Object { $startDirs += , @($_.Name, "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") }
    foreach ($d in $startDirs) {
        Get-ChildItem -LiteralPath $d[1] -Force -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object { $out.Add((Convert-KStartupItem $_ $d[0])) }
    }
    if ($script:Ctx.Mode -eq 'Live') {
        try {
            Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop | ForEach-Object {
                $cmd = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } elseif ($_.ScriptText) { $_.ScriptText } else { '' }
                $out.Add([pscustomobject]@{ Category = 'WMI-Consumer'; Location = 'root\subscription'; Name = $_.Name; Command = $cmd; User = ''; KeyLastWriteUTC = ''; Extra = $_.CimClass.CimClassName })
            }
        } catch {}
    } else {
        $objs = "$($script:Ctx.WinDir)\System32\wbem\Repository\OBJECTS.DATA"
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $objs) { Convert-KWmiRepo $objs | ForEach-Object { $out.Add($_) } }
    }
    $out
}

function Get-KServices {
    $startMap = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    $live = @{}
    if ($script:Ctx.Mode -eq 'Live') { Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $live[$_.Name] = $_.State } }
    Get-ChildItem "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Services" -ErrorAction SilentlyContinue | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if (-not $v.ImagePath) { return }
        $dll = (Get-ItemProperty (Join-Path $_.PSPath 'Parameters') -ErrorAction SilentlyContinue).ServiceDll
        $exe = Convert-KPath (Get-ExeFromCommand ([Environment]::ExpandEnvironmentVariables("$($v.ImagePath)") -replace [regex]::Escape($env:SystemRoot), '%SystemRoot%'))
        $lw  = Format-UTC ((Get-KKeyTime $_))
        $start = if ($null -ne $v.Start) { $startMap[[int]$v.Start] } else { '' }
        if ($start -eq 'Auto' -or $start -eq 'Manual') { Add-Timeline $lw 'Services' 'Service key LastWrite' $_.PSChildName '' "$($v.ImagePath)" }
        [pscustomobject]@{
            Name = $_.PSChildName; DisplayName = $v.DisplayName; Start = $start; State = $live[$_.PSChildName]
            RunAs = $v.ObjectName; ImagePath = $v.ImagePath; ServiceDll = $dll; KeyLastWriteUTC = $lw
            Signature = Get-SignatureSafe $exe; SHA256 = Get-FileHashSafe $exe
        }
    }
}

function Convert-KTaskFile {
    param([IO.FileInfo]$f, [string]$Rel, $Info)
    try { [xml]$x = [IO.File]::ReadAllText($f.FullName) } catch { return }
    if (-not $x.Task) { return }
    $ns = New-Object Xml.XmlNamespaceManager($x.NameTable); $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    $acts = @($x.SelectNodes('//t:Actions/t:Exec', $ns) | ForEach-Object { ("$($_.Command) $($_.Arguments)").Trim() })
    $com  = @($x.SelectNodes('//t:Actions/t:ComHandler/t:ClassId', $ns) | ForEach-Object { "COM:$($_.InnerText)" })
    $actions = ($acts + $com) -join ' || '
    $date = "$($x.SelectSingleNode('//t:RegistrationInfo/t:Date', $ns).InnerText)"
    $author = "$($x.SelectSingleNode('//t:RegistrationInfo/t:Author', $ns).InnerText)"
    $uri = "$($x.SelectSingleNode('//t:RegistrationInfo/t:URI', $ns).InnerText)"
    $runAs = "$($x.SelectSingleNode('//t:Principals/t:Principal/t:UserId', $ns).InnerText)"
    $enabled = "$($x.SelectSingleNode('//t:Settings/t:Enabled', $ns).InnerText)"
    $hidden = "$($x.SelectSingleNode('//t:Settings/t:Hidden', $ns).InnerText)"
    $trig = @($x.SelectNodes('//t:Triggers/*', $ns) | ForEach-Object { $_.LocalName }) -join ', '
    if (-not $Rel) { $Rel = if ($uri) { $uri } else { $f.Name } }
    $fileCreated = Format-UTC $f.CreationTime
    $isMs = $Rel -like '\Microsoft\*'
    if (-not $isMs) { Add-Timeline $fileCreated 'ScheduledTask' 'Task file created' $Rel $author $actions }
    if ($Info -and $Info.Last) { Add-Timeline $Info.Last 'ScheduledTask' 'Task ran' $Rel '' $actions }
    [pscustomobject]@{
        Task = $Rel; Actions = $actions; Triggers = $trig; Author = $author; RunAs = (Resolve-KSid $runAs)
        Enabled = $enabled; Hidden = $hidden; RegistrationDate = $date; FileCreatedUTC = $fileCreated; FileModifiedUTC = (Format-UTC $f.LastWriteTime)
        LastRunUTC = if ($Info) { $Info.Last } else { '' }; NextRunUTC = if ($Info) { $Info.Next } else { '' }; LastResult = if ($Info) { $Info.Res } else { '' }
        IsMicrosoft = $isMs
    }
}

function Convert-KStartupInfoFile {
    param([IO.FileInfo]$F)
    $sid = if ($F.Name -match '^(S-1-[\d-]+)_') { $Matches[1] } else { '' }
    $user = if ($sid) { Resolve-KSid $sid } else { '' }
    $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null
    try {
        $rd = [Xml.XmlReader]::Create((New-Object IO.StringReader(((Read-KTextFile $F.FullName) -join "`n").Trim([char]0xFEFF, [char]0, ' ', "`n"))))
        $x.Load($rd); $rd.Close()
    } catch { Write-K "StartupInfo: $($F.Name) could not be read: $($_.Exception.Message)" Warn; return }
    $get = { param($n, $name) $a = $n.Attributes[$name]; if ($a) { return $a.Value.Trim() }; $e = $n.SelectSingleNode("*[local-name()='$name']"); if ($e) { return $e.InnerText.Trim() }; return '' }
    $utc = { param($t) if ($t -match '^(\d{4})[/-](\d{2})[/-](\d{2})[:T ](\d{2}:\d{2}:\d{2})') { "$($Matches[1])-$($Matches[2])-$($Matches[3]) $($Matches[4])" } else { '' } }
    foreach ($p in $x.SelectNodes("//*[local-name()='Process']")) {
        $start = & $utc (& $get $p 'StartTime')
        $cmd = & $get $p 'CommandLine'; $name = & $get $p 'Name'
        Add-Timeline $start 'StartupInfo' 'Started after sign-in' $(if ($cmd) { $cmd } else { $name }) $user $(if ($name) { "Program: $name" } else { '' })
        [pscustomobject]@{
            StartTimeUTC = $start; User = $user; Program = $name; CommandLine = $cmd; PID = (& $get $p 'PID')
            ParentName = (& $get $p 'ParentName'); ParentPID = (& $get $p 'ParentPID'); ParentStartTimeUTC = (& $utc (& $get $p 'ParentStartTime'))
            SecondsIntoTrace = (& $get $p 'StartedInTraceSec'); DiskUsageBytes = (& $get $p 'DiskUsage'); CpuUsageMicroseconds = (& $get $p 'CpuUsage')
            SID = $sid; File = $F.Name; FileModifiedUTC = (Format-UTC $F.LastWriteTime)
        }
    }
}

function Get-KStartupInfo {
    Get-ChildItem -LiteralPath "$($script:Ctx.WinDir)\System32\wdi\LogFiles\StartupInfo" -Filter '*.xml' -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KStartupInfoFile $_ }
}

function Get-KScheduledTasks {
    $dir = "$($script:Ctx.WinDir)\System32\Tasks"
    $info = @{}
    if ($script:Ctx.Mode -eq 'Live') {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            try { $i = $_ | Get-ScheduledTaskInfo -ErrorAction Stop; $info["$($_.TaskPath)$($_.TaskName)"] = @{ Last = (Format-UTC $i.LastRunTime); Next = (Format-UTC $i.NextRunTime); Res = ('0x{0:X}' -f $i.LastTaskResult) } } catch {}
        }
    }
    Get-ChildItem -LiteralPath $dir -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $rel = $_.FullName.Substring($dir.Length)
        Convert-KTaskFile $_ $rel $info[$rel]
    }
}

function Get-KDevPropTime {
    param([string]$KeyPath)
    try { $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop; $v = $k.GetValue(''); $k.Close(); if ($v -is [byte[]]) { return (ConvertFrom-FileTimeBytes $v 0) } } catch {}
    $sub = $KeyPath -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::HKEY_LOCAL_MACHINE\\', '' -replace '^HKLM:\\', ''
    try { $v = [Daleel.Native]::BackupReadValue($sub, ''); if ($v -is [byte[]] -and $v.Length -ge 8) { return (ConvertFrom-FileTimeBytes $v 0) } } catch {}
    return ''
}

function ConvertTo-UInt32 { param($v) if ($null -eq $v) { return [uint32]0 }; return [uint32]([int64]$v -band 0xFFFFFFFFL) }

function Get-KUSBDevices {
    $base = "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Enum\USBSTOR"
    if (-not (Test-Path -ErrorAction SilentlyContinue $base)) { return }
    $mounted = @{}
    $md = Get-Item "$($script:Ctx.System)\MountedDevices" -ErrorAction SilentlyContinue
    if ($md) {
        foreach ($n in ($md.GetValueNames() | Where-Object { $_ -like '\DosDevices\*' })) {
            $b = $md.GetValue($n); if ($b -is [byte[]]) { $mounted[$n.Substring(12)] = [Text.Encoding]::Unicode.GetString($b) }
        }
        $md.Close()
    }
    $pk = '{83da6326-97a6-4088-9453-a1923f573b29}'
    Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {
        $devClass = $_.PSChildName
        Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
            $serial = $_.PSChildName
            $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            $first = ''; $arrival = ''; $removal = ''
            $first   = Get-KDevPropTime "$($_.PSPath)\Properties\$pk\0064"
            $arrival = Get-KDevPropTime "$($_.PSPath)\Properties\$pk\0066"
            $removal = Get-KDevPropTime "$($_.PSPath)\Properties\$pk\0067"
            if ($script:Ctx.Mode -eq 'Live' -and -not $first) {
                try {
                    $pp = Get-PnpDeviceProperty -InstanceId "USBSTOR\$devClass\$serial" -KeyName 'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate' -ErrorAction Stop
                    $first   = Format-UTC ($pp | Where-Object KeyName -eq 'DEVPKEY_Device_FirstInstallDate').Data
                    $arrival = Format-UTC ($pp | Where-Object KeyName -eq 'DEVPKEY_Device_LastArrivalDate').Data
                    $removal = Format-UTC ($pp | Where-Object KeyName -eq 'DEVPKEY_Device_LastRemovalDate').Data
                } catch {}
            }
            $s0 = ($serial -split '&')[0]
            $letter = ($mounted.GetEnumerator() | Where-Object { $_.Value -like "*$s0*" } | Select-Object -First 1).Key
            $name = if ($props.FriendlyName) { $props.FriendlyName } else { $devClass }
            Add-Timeline $first 'USB' 'First Connected' $name '' "Serial=$serial"
            Add-Timeline $arrival 'USB' 'Last Connected' $name '' "Serial=$serial"
            Add-Timeline $removal 'USB' 'Last Removed' $name '' "Serial=$serial"
            [pscustomobject]@{ FriendlyName = $name; DeviceClass = $devClass; Serial = $serial; LastDriveLetter = $letter
                FirstInstallUTC = $first; LastArrivalUTC = $arrival; LastRemovalUTC = $removal; KeyLastWriteUTC = (Format-UTC ((Get-KKeyTime $_))) }
        }
    }
}

function Get-KNetworkProfiles {
    $base = "$($script:Ctx.Software)\Microsoft\Windows NT\CurrentVersion\NetworkList"
    $sig = @{}
    foreach ($t in 'Managed', 'Unmanaged') {
        Get-ChildItem "$base\Signatures\$t" -ErrorAction SilentlyContinue | ForEach-Object {
            $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            $mac = ''; if ($v.DefaultGatewayMac -is [byte[]]) { $mac = ($v.DefaultGatewayMac | ForEach-Object { $_.ToString('X2') }) -join '-' }
            $sig["$($v.ProfileGuid)"] = @{ Mac = $mac; Desc = $v.Description; Dns = $v.DnsSuffix }
        }
    }
    $cat = @{ 0 = 'Public'; 1 = 'Private'; 2 = 'Domain' }
    $typ = @{ 6 = 'Wired'; 23 = 'VPN'; 71 = 'Wireless'; 243 = 'Mobile' }
    Get-ChildItem "$base\Profiles" -ErrorAction SilentlyContinue | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $s = $sig[$_.PSChildName]
        $created = ConvertFrom-SystemTimeBytes $v.DateCreated; $last = ConvertFrom-SystemTimeBytes $v.DateLastConnected
        [pscustomobject]@{ ProfileName = $v.ProfileName; Type = $typ[[int]$v.NameType]; Category = $cat[[int]$v.Category]
            FirstConnectedLocal = $created; LastConnectedLocal = $last
            GatewayMAC = if ($s) { $s.Mac } else { '' }; DnsSuffix = if ($s) { $s.Dns } else { '' }; ProfileGuid = $_.PSChildName }
    }
}

function Get-KNetInterfaces {
    Get-ChildItem "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Services\Tcpip\Parameters\Interfaces" -ErrorAction SilentlyContinue | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $ip = if ($v.DhcpIPAddress) { $v.DhcpIPAddress } else { ($v.IPAddress -join ',') }
        if (-not $ip -and -not $v.NameServer -and -not $v.DhcpNameServer) { return }
        $lease = ''; if ($v.LeaseObtainedTime) { $lease = ConvertFrom-KUnixSeconds (ConvertTo-UInt32 $v.LeaseObtainedTime) }
        [pscustomobject]@{ InterfaceGuid = $_.PSChildName; IPAddress = $ip; DHCP = [bool]$v.EnableDHCP; Gateway = (@($v.DhcpDefaultGateway) + @($v.DefaultGateway) | Where-Object { $_ }) -join ','
            DNS = if ($v.NameServer) { $v.NameServer } else { $v.DhcpNameServer }; DhcpServer = $v.DhcpServer; Domain = if ($v.Domain) { $v.Domain } else { $v.DhcpDomain }; LeaseObtainedUTC = $lease }
    }
}

function Read-KLnkAnsi { param([byte[]]$B, [int]$Off) $e = $Off; while ($e -lt $B.Length -and $B[$e] -ne 0) { $e++ }; [Text.Encoding]::Default.GetString($B, $Off, $e - $Off) }
function Read-KLnkUni  { param([byte[]]$B, [int]$Off) $e = $Off; while ($e + 1 -lt $B.Length -and ($B[$e] -ne 0 -or $B[$e + 1] -ne 0)) { $e += 2 }; [Text.Encoding]::Unicode.GetString($B, $Off, $e - $Off) }

function ConvertFrom-KLnkBytes {
    param([byte[]]$b)
    $row = [ordered]@{ TargetPath = ''; Arguments = ''; TargetSize = ''; TargetCreatedUTC = ''; TargetModifiedUTC = ''; TargetAccessedUTC = ''
        DriveType = ''; VolumeSerial = ''; VolumeLabel = ''; MachineID = ''; MAC = ''; WorkingDir = ''; ParseError = '' }
    try {
        if ($b.Length -lt 0x4C -or [BitConverter]::ToUInt32($b, 0) -ne 0x4C) { throw 'Not a shell link' }
        $flags = [BitConverter]::ToUInt32($b, 0x14)
        $row.TargetCreatedUTC  = ConvertFrom-FileTimeBytes $b 0x1C
        $row.TargetAccessedUTC = ConvertFrom-FileTimeBytes $b 0x24
        $row.TargetModifiedUTC = ConvertFrom-FileTimeBytes $b 0x2C
        $row.TargetSize = [BitConverter]::ToUInt32($b, 0x34)
        $pos = 0x4C
        $idPath = ''
        if ($flags -band 0x1) {
            $idSize = [BitConverter]::ToUInt16($b, $pos)
            try { $idPath = ConvertFrom-KPidl $b ($pos + 2) ($pos + 2 + $idSize) } catch {}
            $pos += 2 + $idSize
        }
        if ($flags -band 0x2) {
            $li = $pos; $liSize = [BitConverter]::ToUInt32($b, $li); $liHdr = [BitConverter]::ToUInt32($b, $li + 4)
            $liFlags = [BitConverter]::ToUInt32($b, $li + 8)
            $volOff = [BitConverter]::ToUInt32($b, $li + 12); $baseOff = [BitConverter]::ToUInt32($b, $li + 16)
            $netOff = [BitConverter]::ToUInt32($b, $li + 20); $sufOff = [BitConverter]::ToUInt32($b, $li + 24)
            $base = ''; $suffix = ''
            if ($liFlags -band 0x1) {
                $v = $li + $volOff
                $dt = [BitConverter]::ToUInt32($b, $v + 4)
                $row.DriveType = @{ 0 = 'Unknown'; 1 = 'NoRoot'; 2 = 'Removable'; 3 = 'Fixed'; 4 = 'Network'; 5 = 'CD-ROM'; 6 = 'RAM' }[[int]$dt]
                $row.VolumeSerial = '{0:X8}' -f [BitConverter]::ToUInt32($b, $v + 8)
                $lblOff = [BitConverter]::ToUInt32($b, $v + 12)
                if ($lblOff -eq 0x14) { $row.VolumeLabel = Read-KLnkUni $b ($v + [BitConverter]::ToUInt32($b, $v + 16)) }
                else { $row.VolumeLabel = Read-KLnkAnsi $b ($v + $lblOff) }
                $base = if ($liHdr -ge 0x24 -and [BitConverter]::ToUInt32($b, $li + 28) -gt 0) { Read-KLnkUni $b ($li + [BitConverter]::ToUInt32($b, $li + 28)) } else { Read-KLnkAnsi $b ($li + $baseOff) }
            }
            if ($liFlags -band 0x2) {
                $n = $li + $netOff
                $base = Read-KLnkAnsi $b ($n + [BitConverter]::ToUInt32($b, $n + 8))
                if ($row.DriveType -eq '') { $row.DriveType = 'Network' }
            }
            if ($sufOff -gt 0) { $suffix = Read-KLnkAnsi $b ($li + $sufOff) }
            if ($suffix -and $base -and -not $base.EndsWith('\')) { $base += '\' }
            $row.TargetPath = "$base$suffix"
            $pos = $li + $liSize
        }
        $uni = [bool]($flags -band 0x80)
        $strs = @{}
        foreach ($pair in @(@(0x4, 'Name'), @(0x8, 'RelPath'), @(0x10, 'WorkDir'), @(0x20, 'Args'), @(0x40, 'Icon'))) {
            if (-not ($flags -band $pair[0])) { continue }
            $cnt = [BitConverter]::ToUInt16($b, $pos); $pos += 2
            $len = if ($uni) { $cnt * 2 } else { $cnt }
            $strs[$pair[1]] = if ($uni) { [Text.Encoding]::Unicode.GetString($b, $pos, $len) } else { [Text.Encoding]::Default.GetString($b, $pos, $len) }
            $pos += $len
        }
        $row.Arguments = "$($strs['Args'])"; $row.WorkingDir = "$($strs['WorkDir'])"
        if (-not $row.TargetPath -and $idPath) { $row.TargetPath = $idPath }
        if (-not $row.TargetPath -and $strs['RelPath']) { $row.TargetPath = $strs['RelPath'] }
        while ($pos + 8 -le $b.Length) {
            $bs = [BitConverter]::ToUInt32($b, $pos); if ($bs -lt 8) { break }
            if ([BitConverter]::ToInt32($b, $pos + 4) -eq 0xA0000003 -and $bs -ge 0x60) {
                $row.MachineID = (Read-KLnkAnsi $b ($pos + 16)).Trim()
                $fd = $pos + 48
                if ((($b[$fd + 7] -shr 4) -band 0xF) -eq 1) { $row.MAC = (($b[($fd + 10)..($fd + 15)] | ForEach-Object { $_.ToString('X2') }) -join ':') }
            }
            $pos += $bs
        }
    } catch { $row.ParseError = $_.Exception.Message }
    return $row
}

function Convert-KLnkFile {
    param([IO.FileInfo]$F, [string]$User, [string]$Source)
    $l = ConvertFrom-KLnkBytes ([IO.File]::ReadAllBytes($F.FullName))
    $row = [ordered]@{ User = $User; LnkName = $F.Name; TargetPath = $l.TargetPath; Arguments = $l.Arguments; TargetSize = $l.TargetSize
        TargetCreatedUTC = $l.TargetCreatedUTC; TargetModifiedUTC = $l.TargetModifiedUTC; TargetAccessedUTC = $l.TargetAccessedUTC
        LnkCreatedUTC = (Format-UTC $F.CreationTime); LnkModifiedUTC = (Format-UTC $F.LastWriteTime)
        DriveType = $l.DriveType; VolumeSerial = $l.VolumeSerial; VolumeLabel = $l.VolumeLabel; MachineID = $l.MachineID; MAC = $l.MAC
        WorkingDir = $l.WorkingDir; Source = $Source; LnkPath = $F.FullName; ParseError = $l.ParseError }
    $tgt = if ($row.TargetPath) { $row.TargetPath } else { $F.Name }
    Add-Timeline $row.LnkCreatedUTC  'LNK' 'First opened (lnk created)' $tgt $User "Vol=$($row.VolumeSerial) $($row.DriveType)"
    Add-Timeline $row.LnkModifiedUTC 'LNK' 'Last opened (lnk modified)' $tgt $User "Vol=$($row.VolumeSerial) $($row.DriveType)"
    [pscustomobject]$row
}

function Get-KLNKFiles {
    $places = @(@('Recent', 'AppData\Roaming\Microsoft\Windows\Recent'), @('OfficeRecent', 'AppData\Roaming\Microsoft\Office\Recent'), @('Desktop', 'Desktop'))
    foreach ($u in Get-UserProfileDirs) {
        foreach ($pl in $places) {
            Get-ChildItem -LiteralPath (Join-Path $u.FullName $pl[1]) -Filter *.lnk -Force -File -ErrorAction SilentlyContinue |
                ForEach-Object { Convert-KLnkFile $_ $u.Name $pl[0] }
        }
    }
}

$script:AuditCategories = 'System', 'Logon/Logoff', 'Object Access', 'Privilege Use', 'Detailed Tracking', 'Policy Change', 'Account Management', 'DS Access', 'Account Logon'
$script:AuditSubcategories = @{
    'System'             = 'Security State Change', 'Security System Extension', 'System Integrity', 'IPsec Driver', 'Other System Events'
    'Logon/Logoff'       = 'Logon', 'Logoff', 'Account Lockout', 'IPsec Main Mode', 'Special Logon', 'IPsec Quick Mode', 'IPsec Extended Mode', 'Other Logon/Logoff Events', 'Network Policy Server', 'User/Device Claims', 'Group Membership'
    'Object Access'      = 'File System', 'Registry', 'Kernel Object', 'SAM', 'Other Object Access Events', 'Certification Services', 'Application Generated', 'Handle Manipulation', 'File Share', 'Filtering Platform Packet Drop', 'Filtering Platform Connection', 'Detailed File Share', 'Removable Storage', 'Central Policy Staging'
    'Privilege Use'      = 'Sensitive Privilege Use', 'Non Sensitive Privilege Use', 'Other Privilege Use Events'
    'Detailed Tracking'  = 'Process Creation', 'Process Termination', 'DPAPI Activity', 'RPC Events', 'Plug and Play Events', 'Token Right Adjusted Events'
    'Policy Change'      = 'Audit Policy Change', 'Authentication Policy Change', 'Authorization Policy Change', 'MPSSVC Rule-Level Policy Change', 'Filtering Platform Policy Change', 'Other Policy Change Events'
    'Account Management' = 'User Account Management', 'Computer Account Management', 'Security Group Management', 'Distribution Group Management', 'Application Group Management', 'Other Account Management Events'
    'DS Access'          = 'Directory Service Access', 'Directory Service Changes', 'Directory Service Replication', 'Detailed Directory Service Replication'
    'Account Logon'      = 'Credential Validation', 'Kerberos Service Ticket Operations', 'Other Account Logon Events', 'Kerberos Authentication Service'
}
$script:AuditEvents = @{
    'Process Creation' = '4688'; 'Logon' = '4624, 4625'; 'Logoff' = '4634, 4647'; 'Special Logon' = '4672'; 'Account Lockout' = '4625 (lockout)'
    'Security System Extension' = '4697'; 'Other Object Access Events' = '4698, 4699, 4702'; 'File Share' = '5140'; 'Detailed File Share' = '5145'
    'User Account Management' = '4720, 4722, 4724, 4726, 4738, 4740'; 'Security Group Management' = '4732'; 'Audit Policy Change' = '4719'
    'Credential Validation' = '4776'; 'Kerberos Authentication Service' = '4768, 4771'; 'Kerberos Service Ticket Operations' = '4769'
    'Other Logon/Logoff Events' = '4778, 4779'; 'Removable Storage' = '4663 (removable)'
}

function ConvertFrom-KPolAdtEv {
    param([byte[]]$B)
    if ($null -eq $B -or $B.Length -lt 12) { return }
    $n = [BitConverter]::ToUInt16($B, 4); $foot = [BitConverter]::ToUInt16($B, 8)
    if ($n -lt 1 -or $n -gt $script:AuditCategories.Count -or $foot + 2 * $n -gt $B.Length) {
        [pscustomobject]@{ Category = '(unknown format)'; Subcategory = ''; Setting = ''; EventIDs = ''; Note = 'PolAdtEv layout not recognised (pre-Vista?) - raw: ' + (($B | ForEach-Object { $_.ToString('X2') }) -join '') }
        return
    }
    $pos = 12
    for ($c = 0; $c -lt $n; $c++) {
        $cat = $script:AuditCategories[$c]; $labels = @($script:AuditSubcategories[$cat])
        $cnt = [BitConverter]::ToUInt16($B, $foot + 2 * $c)
        for ($j = 0; $j -lt $cnt; $j++) {
            if ($pos + 2 -gt $B.Length) { return }
            $v = [BitConverter]::ToUInt16($B, $pos); $pos += 2
            $name = if ($j -lt $labels.Count) { $labels[$j] } else { 'Unknown' }
            $set = switch ($v -band 3) { 0 { 'No auditing' } 1 { 'Success' } 2 { 'Failure' } 3 { 'Success and Failure' } }
            $ev = "$($script:AuditEvents[$name])"
            [pscustomobject]@{ Category = $cat; Subcategory = $name; Setting = $set; EventIDs = $ev
                Note = $(if ($ev -and $set -eq 'No auditing') { "events $ev were NOT being recorded" } else { '' }) }
        }
    }
}

function Get-KAuditPolicy {
    if (-not $script:Ctx.Security) { Write-K 'AuditPolicy: SECURITY hive not available' Warn; return }
    $k = Get-Item "$($script:Ctx.Security)\Policy\PolAdtEv" -ErrorAction SilentlyContinue
    if (-not $k) { Write-K 'AuditPolicy: Policy\PolAdtEv not found' Warn; return }
    $b = $k.GetValue(''); $k.Close()
    if ($b -is [byte[]]) { ConvertFrom-KPolAdtEv $b }
}

function Export-KRawHive {
    param([string]$Root, [string]$HiveName, [int]$Max = 300000)
    $sub = $Root -replace '^Registry::HKEY_LOCAL_MACHINE\\', ''
    $out = New-Object System.Collections.Generic.List[object]
    $stack = New-Object System.Collections.Stack; $stack.Push($sub)
    while ($stack.Count -gt 0) {
        $p = $stack.Pop()
        $k = $null; try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p) } catch {}
        if (-not $k) { continue }
        $rel = $p.Substring($sub.Length).TrimStart('\'); if (-not $rel) { $rel = '(root)' }
        $lw = Format-UTC ((Get-KKeyTime $k))
        $names = @($k.GetValueNames())
        if ($names.Count -eq 0) { $out.Add([pscustomobject]@{ Hive = $HiveName; KeyPath = $rel; KeyLastWriteUTC = $lw; ValueName = ''; Type = ''; Data = '' }) }
        foreach ($vn in $names) {
            $kind = ''; $d = ''
            try {
                $kind = "$($k.GetValueKind($vn))"
                $v = $k.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $d = if ($v -is [byte[]]) { $hx = ($v | Select-Object -First 512 | ForEach-Object { $_.ToString('X2') }) -join ''; if ($v.Length -gt 512) { "$hx... ($($v.Length) bytes)" } else { $hx } }
                     elseif ($v -is [string[]]) { $v -join ' | ' } else { "$v" }
            } catch { $d = "<$($_.Exception.Message)>" }
            $out.Add([pscustomobject]@{ Hive = $HiveName; KeyPath = $rel; KeyLastWriteUTC = $lw; ValueName = $(if ($vn -eq '') { '(Default)' } else { $vn }); Type = $kind; Data = $d })
        }
        foreach ($c in $k.GetSubKeyNames()) { $stack.Push("$p\$c") }
        $k.Close()
        if ($out.Count -ge $Max) { Write-K "  $HiveName : raw dump stopped at $Max rows" Warn; break }
    }
    return , $out.ToArray()
}

$script:KnownFolders = @{
    '20d04fe0-3aea-1069-a2d8-08002b30309d' = 'This PC'
    '59031a47-3f72-44a7-89c5-5595fe6b30ee' = '%USERPROFILE%'
    '450d8fba-ad25-11d0-98a8-0800361b1103' = 'Documents'
    'fdd39ad0-238f-46af-adb4-6c85480369c7' = 'Documents'
    'f42ee2d3-909f-4907-8871-4c22fc0bf756' = 'Documents'
    '374de290-123f-4565-9164-39c4925e467b' = 'Downloads'
    '088e3905-0323-4b02-9826-5d99428e115f' = 'Downloads'
    'b4bfcc3a-db2c-424c-b029-7fe99a87c641' = 'Desktop'
    '208d2c60-3aea-1069-a2d7-08002b30309d' = 'Network'
    'f02c1a0d-be21-4350-88b0-7367fc96ef3c' = 'Network'
    '031e4825-7b94-4dc3-b131-e946b44c8dd5' = 'Libraries'
    '679f85cb-0220-4080-b29b-5540cc05aab6' = 'Quick Access'
    '26ee0668-a00a-44d7-9371-beb064c98683' = 'Control Panel'
    '645ff040-5081-101b-9f08-00aa002f954e' = 'Recycle Bin'
}

function Read-KUniZ {
    param([byte[]]$B, [int]$Off, [int]$End)
    $sb = New-Object Text.StringBuilder
    for ($i = $Off; $i + 1 -lt $End; $i += 2) {
        $c = [BitConverter]::ToUInt16($B, $i)
        if ($c -eq 0) { return @($sb.ToString(), ($i + 2)) }
        if ($c -lt 0x20 -or ($c -ge 0xD800 -and $c -le 0xDFFF) -or $c -eq 0xFFFF) { return $null }
        [void]$sb.Append([char]$c)
    }
    return $null
}

function Get-KBeefName {
    param([byte[]]$B, [int]$Ext)
    $size = [BitConverter]::ToUInt16($B, $Ext); $end = $Ext + $size - 2
    $best = $null
    $known = @{ 3 = 0x14; 7 = 0x26; 8 = 0x2A; 9 = 0x2E }[[int][BitConverter]::ToUInt16($B, $Ext + 2)]
    $offs = @(); if ($known) { $offs += $known }; $offs += 0x2E, 0x2A, 0x26, 0x24, 0x1C, 0x14, 0x12
    foreach ($o in $offs) {
        $r = Read-KUniZ $B ($Ext + $o) $end
        if (-not $r -or $r[0].Length -eq 0) { continue }
        if ($r[1] -eq $end) { return $r[0] }
        $r2 = Read-KUniZ $B $r[1] $end
        if ($r2 -and $r2[1] -eq $end) { return $r[0] }
        if (-not $best) { $best = $r[0] }
    }
    return $best
}

function ConvertFrom-KPidl {
    param([byte[]]$B, [int]$Start = 0, [int]$End = -1)
    if ($End -lt 0) { $End = $B.Length }
    $parts = New-Object System.Collections.Generic.List[string]
    $pos = $Start; $guard = 0; $thisPc = $false
    while ($pos + 2 -le $End -and $guard -lt 64) {
        $guard++
        $sz = [BitConverter]::ToUInt16($B, $pos)
        if ($sz -lt 3 -or $pos + $sz -gt $End) { break }
        $t = $B[$pos + 2]; $name = $null
        $beef = -1
        for ($i = $pos + 4; $i + 8 -le $pos + $sz; $i += 2) { if ([BitConverter]::ToInt32($B, $i + 4) -eq 0xBEEF0004 -and [BitConverter]::ToUInt16($B, $i) -le ($pos + $sz - $i)) { $beef = $i; break } }
        if ($beef -ge 0) { $name = Get-KBeefName $B $beef }
        if (-not $name) {
            if ($t -eq 0x1F -and $sz -ge 20) {
                $g = (New-Object Guid (, [byte[]]$B[($pos + 4)..($pos + 19)])).ToString()
                $name = if ($script:KnownFolders.ContainsKey($g)) { $script:KnownFolders[$g] } else { "{$g}" }
            } elseif (($t -band 0x70) -eq 0x20) {
                $name = (Read-KLnkAnsi $B ($pos + 3)).TrimEnd('\')
            } elseif (($t -band 0x70) -eq 0x30 -and $sz -gt 14) {
                $name = Read-KLnkAnsi $B ($pos + 14)
            }
        }
        if ($name -eq 'This PC') { $thisPc = $true } elseif ($name) { $parts.Add($name) }
        $pos += $sz
    }
    if ($parts.Count -eq 0 -and $thisPc) { return 'This PC' }
    $out = ''
    foreach ($p in $parts) {
        if ($out -eq '') { $out = $p }
        elseif ($p -match '^[A-Za-z]:$') { $out = $p }
        else { $out = $out.TrimEnd('\') + '\' + $p }
    }
    return $out
}

function Get-KMruOrder {
    param($Key)
    $raw = $Key.GetValue('MRUListEx')
    $order = @()
    if ($raw -is [byte[]]) { for ($i = 0; $i + 4 -le $raw.Length; $i += 4) { $v = [BitConverter]::ToInt32($raw, $i); if ($v -lt 0) { break }; $order += "$v" } }
    else { $order = @($Key.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ }) }
    return $order
}

function Get-KRecentFiles {
    foreach ($h in $script:Ctx.UserHives) {
        $exp = "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer"
        $mk = { param($src, $app, $order, $path, $time, $meaning, $detail)
            if ($time) { Add-Timeline $time 'RecentFiles' "$src ($meaning)" $path $h.User $app }
            [pscustomobject]@{ User = $h.User; Source = $src; App = $app; Order = $order; Path = $path; TimeUTC = $time; TimeMeaning = $meaning; Detail = $detail } }

        $rd = Get-Item "$exp\RecentDocs" -ErrorAction SilentlyContinue
        if ($rd) {
            $keys = @($rd) + @(Get-ChildItem $rd.PSPath -ErrorAction SilentlyContinue)
            foreach ($k in $keys) {
                $app = if ($k.PSChildName -eq 'RecentDocs') { '(all)' } else { $k.PSChildName }
                $lw = Format-UTC ((Get-KKeyTime $k)); $i = 0
                foreach ($vn in (Get-KMruOrder $k)) {
                    $b = $k.GetValue($vn); if ($b -isnot [byte[]]) { continue }; $i++
                    $r = Read-KUniZ $b 0 $b.Length; $nm = if ($r) { $r[0] } else { '' }
                    & $mk 'RecentDocs' $app $i $nm $(if ($i -eq 1) { $lw } else { '' }) $(if ($i -eq 1) { 'opened (key LastWrite)' } else { '' }) ''
                }
            }
        }
        Get-ChildItem "$exp\ComDlg32\OpenSavePidlMRU" -ErrorAction SilentlyContinue | ForEach-Object {
            $k = $_; $lw = Format-UTC ((Get-KKeyTime $k)); $i = 0
            foreach ($vn in (Get-KMruOrder $k)) {
                $b = $k.GetValue($vn); if ($b -isnot [byte[]]) { continue }; $i++
                $path = ''; try { $path = ConvertFrom-KPidl $b } catch {}
                & $mk 'OpenSaveMRU' $k.PSChildName $i $path $(if ($i -eq 1) { $lw } else { '' }) $(if ($i -eq 1) { 'opened/saved (key LastWrite)' } else { '' }) ''
            }
        }
        $k = Get-Item "$exp\ComDlg32\LastVisitedPidlMRU" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k)); $i = 0
            foreach ($vn in (Get-KMruOrder $k)) {
                $b = $k.GetValue($vn); if ($b -isnot [byte[]]) { continue }; $i++
                $r = Read-KUniZ $b 0 $b.Length; $exe = ''; $folder = ''
                if ($r) { $exe = $r[0]; try { $folder = ConvertFrom-KPidl $b $r[1] } catch {} }
                & $mk 'LastVisitedMRU' $exe $i $folder $(if ($i -eq 1) { $lw } else { '' }) $(if ($i -eq 1) { 'used (key LastWrite)' } else { '' }) ''
            }
        }
        Get-ChildItem "$($h.Root)\Software\Microsoft\Office" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+\.\d+$' } | ForEach-Object {
            $ver = $_.PSChildName
            Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
                $appKey = $_; $app = "$($appKey.PSChildName) $ver"
                $lists = @()
                foreach ($l in 'File MRU', 'Place MRU') { $lists += , @($l, (Join-Path $appKey.PSPath $l)) }
                Get-ChildItem (Join-Path $appKey.PSPath 'User MRU') -ErrorAction SilentlyContinue | ForEach-Object {
                    foreach ($l in 'File MRU', 'Place MRU') { $lists += , @($l, (Join-Path $_.PSPath $l)) }
                }
                foreach ($l in $lists) {
                    $mk2 = Get-Item $l[1] -ErrorAction SilentlyContinue; if (-not $mk2) { continue }
                    $src = if ($l[0] -eq 'File MRU') { 'OfficeFileMRU' } else { 'OfficePlaceMRU' }
                    foreach ($vn in ($mk2.GetValueNames() | Where-Object { $_ -match '^Item \d+$' } | Sort-Object { [int]($_ -replace '\D', '') })) {
                        $v = "$($mk2.GetValue($vn))"
                        $t = ''; $path = $v
                        if ($v -match '\[T([0-9A-Fa-f]{16})\]') { try { $t = Format-UTC ([Convert]::ToInt64($Matches[1], 16)) } catch {} }
                        if ($v -match '\*(.+)$') { $path = $Matches[1] }
                        & $mk $src $app ([int]($vn -replace '\D', '')) $path $t $(if ($t) { 'last opened' } else { '' }) ''
                    }
                }
            }
        }
    }
}

$script:JumpListApps = @{
    '1b4dd67f29cb1962' = 'Windows Explorer'; '5f7b5f1e01b83767' = 'Windows Explorer (Quick Access)'; 'f01b4d95cf55d32a' = 'Windows Explorer'
    '9b9cdc69c1c24e2b' = 'Notepad (64-bit)'; '918e0ecb43d17e23' = 'Notepad (32-bit)'; '1bc392b8e104a00e' = 'Remote Desktop Connection'
    '12dc1ea8e34b5a6'  = 'Paint'; '7e4dca80246863e3' = 'Control Panel'; '5d696d521de238c3' = 'Google Chrome'
    'fb3b0dbfee58fac8' = 'Microsoft Word'; 'b8ab77100df80ab2' = 'Microsoft Excel'; 'd00655d2aa12ff6d' = 'Microsoft PowerPoint'
}

function Read-KCfb {
    param([byte[]]$B)
    if ($B.Length -lt 512 -or $B[0] -ne 0xD0 -or $B[1] -ne 0xCF -or $B[2] -ne 0x11 -or $B[3] -ne 0xE0) { throw 'Not an OLE compound file' }
    $ss = 1 -shl [BitConverter]::ToUInt16($B, 0x1E); $mss = 1 -shl [BitConverter]::ToUInt16($B, 0x20)
    $dirStart = [BitConverter]::ToInt32($B, 0x30); $cutoff = [BitConverter]::ToUInt32($B, 0x38)
    $mfStart = [BitConverter]::ToInt32($B, 0x3C); $difStart = [BitConverter]::ToInt32($B, 0x44); $nDif = [BitConverter]::ToUInt32($B, 0x48)
    $per = [int]($ss / 4)
    $fatSecs = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt 109; $i++) { $v = [BitConverter]::ToInt32($B, 0x4C + 4 * $i); if ($v -ge 0) { $fatSecs.Add($v) } }
    $d = $difStart; $k = 0
    while ($d -ge 0 -and $k -lt $nDif) { $o = ($d + 1) * $ss; for ($j = 0; $j -lt $per - 1; $j++) { $v = [BitConverter]::ToInt32($B, $o + 4 * $j); if ($v -ge 0) { $fatSecs.Add($v) } }; $d = [BitConverter]::ToInt32($B, $o + $ss - 4); $k++ }
    $fat = New-Object int[] ($fatSecs.Count * $per); $x = 0
    foreach ($fs in $fatSecs) { $o = ($fs + 1) * $ss; for ($j = 0; $j -lt $per; $j++) { if ($o + 4 * $j + 4 -le $B.Length) { $fat[$x] = [BitConverter]::ToInt32($B, $o + 4 * $j) } else { $fat[$x] = -1 }; $x++ } }
    $readChain = {
        param([int]$start, [int[]]$table, [byte[]]$src, [int]$secSize, [int]$base)
        $ms = New-Object IO.MemoryStream; $sct = $start; $n = 0
        while ($sct -ge 0 -and $sct -lt $table.Length -and $n -lt 1000000) {
            $o = $base + $sct * $secSize
            if ($o + $secSize -gt $src.Length) { $len = $src.Length - $o; if ($len -gt 0) { $ms.Write($src, $o, $len) }; break }
            $ms.Write($src, $o, $secSize); $sct = $table[$sct]; $n++
        }
        , $ms.ToArray()
    }
    $dir = & $readChain $dirStart $fat $B $ss $ss
    $entries = @()
    for ($o = 0; $o + 128 -le $dir.Length; $o += 128) {
        $nl = [BitConverter]::ToUInt16($dir, $o + 64); $type = $dir[$o + 66]
        if ($type -eq 0 -or $nl -lt 2) { continue }
        $entries += [pscustomobject]@{ Name = [Text.Encoding]::Unicode.GetString($dir, $o, $nl - 2); Type = $type
            Start = [BitConverter]::ToInt32($dir, $o + 116); Size = [BitConverter]::ToUInt32($dir, $o + 120) }
    }
    $root = $entries | Where-Object Type -eq 5 | Select-Object -First 1
    $mini = [byte[]]@(); $mfat = [int[]]@()
    if ($root -and $root.Start -ge 0) { $mini = & $readChain $root.Start $fat $B $ss $ss }
    if ($mfStart -ge 0) {
        $mfb = & $readChain $mfStart $fat $B $ss $ss
        $mfat = New-Object int[] ([int]($mfb.Length / 4)); for ($j = 0; $j -lt $mfat.Length; $j++) { $mfat[$j] = [BitConverter]::ToInt32($mfb, 4 * $j) }
    }
    $out = @{}
    foreach ($e in ($entries | Where-Object Type -eq 2)) {
        $data = if ($e.Size -lt $cutoff) { & $readChain $e.Start $mfat $mini $mss 0 } else { & $readChain $e.Start $fat $B $ss $ss }
        if ($data.Length -gt $e.Size) { $t = New-Object byte[] $e.Size; [Array]::Copy($data, $t, $e.Size); $data = $t }
        $out[$e.Name] = $data
    }
    return $out
}

function Read-KDestList {
    param([byte[]]$D)
    $res = @{}
    if ($D.Length -lt 32) { return $res }
    $ver = [BitConverter]::ToInt32($D, 0); $count = [BitConverter]::ToInt32($D, 4)
    $hdr = if ($ver -ge 3) { 130 } else { 114 }
    $pos = 32
    for ($i = 0; $i -lt $count -and $pos + $hdr -le $D.Length; $i++) {
        $plen = [BitConverter]::ToUInt16($D, $pos + $hdr - 2)
        if ($plen -gt 2048 -or $pos + $hdr + $plen * 2 -gt $D.Length) { break }
        $entry = [BitConverter]::ToInt32($D, $pos + 88)
        $pin = [BitConverter]::ToInt32($D, $pos + 108)
        $res[$entry] = @{
            Host = ([Text.Encoding]::ASCII.GetString($D, $pos + 72, 16)).Trim([char]0, ' ')
            LastUsed = ConvertFrom-FileTimeBytes $D ($pos + 100)
            Pinned = ($pin -ne -1)
            AccessCount = if ($ver -ge 3) { [BitConverter]::ToInt32($D, $pos + 116) } else { '' }
            Path = [Text.Encoding]::Unicode.GetString($D, $pos + $hdr, $plen * 2)
        }
        $pos += $hdr + $plen * 2 + $(if ($ver -ge 3) { 4 } else { 0 })
    }
    return $res
}

function Convert-KJumpListFile {
    param([IO.FileInfo]$F, [string]$User)
    $appId = ($F.Name -split '\.')[0].ToLower()
    $appName = if ($script:JumpListApps.ContainsKey($appId)) { $script:JumpListApps[$appId] } else { '' }
    $fileMod = Format-UTC $F.LastWriteTime
    $mkRow = { param($type, $entry, $l, $d)
        $tgt = if ($l.TargetPath) { $l.TargetPath } elseif ($d -and $d.Path) { $d.Path } else { '' }
        $last = if ($d) { $d.LastUsed } else { '' }
        if ($last) { Add-Timeline $last 'JumpList' "Opened with $(if ($appName) { $appName } else { $appId })" $tgt $User }
        [pscustomobject]@{ User = $User; AppID = $appId; AppName = $appName; Type = $type; EntryID = $entry
            LastUsedUTC = $last; Pinned = if ($d) { $d.Pinned } else { '' }; AccessCount = if ($d) { $d.AccessCount } else { '' }
            TargetPath = $tgt; Arguments = $l.Arguments; TargetCreatedUTC = $l.TargetCreatedUTC; TargetModifiedUTC = $l.TargetModifiedUTC; TargetAccessedUTC = $l.TargetAccessedUTC
            TargetSize = $l.TargetSize; DriveType = $l.DriveType; VolumeSerial = $l.VolumeSerial; VolumeLabel = $l.VolumeLabel
            MachineID = if ($l.MachineID) { $l.MachineID } elseif ($d) { $d.Host } else { '' }; MAC = $l.MAC
            JumpListFile = $F.Name; JumpListModifiedUTC = $fileMod; ParseError = $l.ParseError } }
    try { $b = [IO.File]::ReadAllBytes($F.FullName) } catch { return }
    if ($F.Name -like '*.automaticDestinations-ms') {
        try { $streams = Read-KCfb $b } catch { & $mkRow 'Automatic' '' @{ ParseError = $_.Exception.Message } $null; return }
        $dest = @{}; if ($streams.ContainsKey('DestList')) { try { $dest = Read-KDestList $streams['DestList'] } catch {} }
        foreach ($name in ($streams.Keys | Where-Object { $_ -match '^[0-9a-fA-F]+$' } | Sort-Object { [Convert]::ToInt64($_, 16) })) {
            $id = [int][Convert]::ToInt64($name, 16)
            $l = ConvertFrom-KLnkBytes $streams[$name]
            & $mkRow 'Automatic' $id $l $dest[$id]
        }
    } else {
        $sig = [byte[]](0x4C, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)
        $starts = @(); $i = [Array]::IndexOf($b, [byte]0x4C)
        while ($i -ge 0 -and $i + 20 -le $b.Length) {
            $ok = $true; for ($j = 1; $j -lt 20; $j++) { if ($b[$i + $j] -ne $sig[$j]) { $ok = $false; break } }
            if ($ok) { $starts += $i }
            $i = [Array]::IndexOf($b, [byte]0x4C, $i + 1)
        }
        for ($k = 0; $k -lt $starts.Count; $k++) {
            $e = if ($k + 1 -lt $starts.Count) { $starts[$k + 1] } else { $b.Length }
            $slice = New-Object byte[] ($e - $starts[$k]); [Array]::Copy($b, $starts[$k], $slice, 0, $slice.Length)
            & $mkRow 'Custom' ($k + 1) (ConvertFrom-KLnkBytes $slice) $null
        }
    }
}

function Get-KJumpLists {
    foreach ($u in Get-UserProfileDirs) {
        $base = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Recent'
        Get-ChildItem -LiteralPath "$base\AutomaticDestinations" -Filter *.automaticDestinations-ms -Force -File -ErrorAction SilentlyContinue | ForEach-Object { Convert-KJumpListFile $_ $u.Name }
        Get-ChildItem -LiteralPath "$base\CustomDestinations" -Filter *.customDestinations-ms -Force -File -ErrorAction SilentlyContinue | ForEach-Object { Convert-KJumpListFile $_ $u.Name }
    }
}

function ConvertFrom-KDosTime {
    param([byte[]]$B, [int]$Off)
    if ($Off + 4 -gt $B.Length) { return '' }
    $d = [BitConverter]::ToUInt16($B, $Off); $t = [BitConverter]::ToUInt16($B, $Off + 2)
    if ($d -eq 0) { return '' }
    try { return (New-Object datetime ((($d -shr 9) -band 0x7F) + 1980), (($d -shr 5) -band 0xF), ($d -band 0x1F), (($t -shr 11) -band 0x1F), (($t -shr 5) -band 0x3F), (($t -band 0x1F) * 2)).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' }
}

function Read-KTextFile {
    param([string]$Path)
    try { $b = [IO.File]::ReadAllBytes($Path) } catch {
        $tmp = Copy-KLockedFile $Path; if (-not $tmp) { return @() }; $b = [IO.File]::ReadAllBytes($tmp)
    }
    if ($b.Length -eq 0) { return @() }
    $enc = [Text.Encoding]::UTF8; $skip = 0
    if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $enc = [Text.Encoding]::Unicode; $skip = 2 }
    elseif ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $skip = 3 }
    elseif ($b.Length -ge 4 -and $b[1] -eq 0 -and $b[3] -eq 0) { $enc = [Text.Encoding]::Unicode }
    return ($enc.GetString($b, $skip, $b.Length - $skip) -split "`r?`n")
}

function Copy-KLockedFile {
    param([string]$Path)
    if (-not $script:TempDir) { $script:TempDir = Join-Path $env:TEMP ('Daleel_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
    $dst = Join-Path $script:TempDir ([guid]::NewGuid().ToString('N').Substring(0, 6) + '_' + (Split-Path $Path -Leaf))
    try { Copy-Item -LiteralPath $Path -Destination $dst -Force -ErrorAction Stop; return $dst } catch {}
    if ($script:Ctx -and $script:Ctx.Mode -eq 'Live') {
        & esentutl.exe /y $Path /vss /d $dst 2>&1 | Out-Null
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $dst) { return $dst }
    }
    return $null
}

function ConvertTo-KUtcFromLocal {
    param([string]$Local)
    if (-not $Local -or $null -eq $script:Ctx.BiasMinutes) { return '' }
    try { return ([datetime]::ParseExact($Local.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', $null)).AddMinutes($script:Ctx.BiasMinutes).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' }
}

function Read-KUleb {
    param([byte[]]$B, [ref]$Pos)
    [uint64]$v = 0; $shift = 0
    while ($Pos.Value -lt $B.Length -and $shift -lt 64) {
        $x = $B[$Pos.Value]; $Pos.Value++
        $v = $v -bor ([uint64]($x -band 0x7F) -shl $shift)
        if (($x -band 0x80) -eq 0) { return $v }
        $shift += 7
    }
    return $v
}

function Get-KShellItemInfo {
    param([byte[]]$B)
    $info = @{ Name = ''; Type = ''; Modified = ''; Created = ''; Accessed = ''; MftEntry = '' }
    if ($B.Length -lt 3) { return $info }
    $t = $B[2]
    try { $info.Name = ConvertFrom-KPidl $B 0 $B.Length } catch {}
    $info.Type = switch ($t) {
        0x1F { 'Root folder' } 0x2E { 'User/Shell folder' } 0x61 { 'URI' } 0x71 { 'Control Panel' } 0x74 { 'Delegate folder' } 0x00 { 'Property/variable' }
        default {
            if (($t -band 0x70) -eq 0x20) { 'Volume' } elseif (($t -band 0x70) -eq 0x30) { if ($t -band 0x01) { 'Directory' } else { 'File' } }
            elseif (($t -band 0x70) -eq 0x40) { 'Network location' } else { ('0x{0:X2}' -f $t) }
        }
    }
    if (($t -band 0x70) -eq 0x30 -and $B.Length -gt 12) { $info.Modified = ConvertFrom-KDosTime $B 8 }
    for ($i = 4; $i + 8 -le $B.Length; $i += 2) {
        if ([BitConverter]::ToInt32($B, $i + 4) -eq 0xBEEF0004) {
            $info.Created = ConvertFrom-KDosTime $B ($i + 8); $info.Accessed = ConvertFrom-KDosTime $B ($i + 12)
            if ([BitConverter]::ToUInt16($B, $i + 2) -ge 7 -and $i + 0x1A -le $B.Length) {
                $info.MftEntry = [BitConverter]::ToUInt32($B, $i + 0x14) + ([uint64][BitConverter]::ToUInt16($B, $i + 0x18) -shl 32)
            }
            break
        }
    }
    return $info
}

function Read-KBagMru {
    param([string]$KeyPath, [string]$ParentPath, [string]$User, [string]$Src, $Out, [int]$Depth)
    if ($Depth -gt 40) { return }
    $k = Get-Item -LiteralPath $KeyPath -ErrorAction SilentlyContinue; if (-not $k) { return }
    $pos = 0
    foreach ($vn in (Get-KMruOrder $k)) {
        $b = $k.GetValue($vn); if ($b -isnot [byte[]]) { continue }
        $pos++
        $info = Get-KShellItemInfo $b
        $name = if ($info.Name) { $info.Name } else { '?' }
        $path = if (-not $ParentPath) { $name } elseif ($name -match '^[A-Za-z]:$') { $name } else { $ParentPath.TrimEnd('\') + '\' + $name }
        $sub = Get-Item -LiteralPath (Join-Path $k.PSPath $vn) -ErrorAction SilentlyContinue
        $lw = ''; $slot = ''
        if ($sub) { $lw = Format-UTC ((Get-KKeyTime $sub)); $slot = "$($sub.GetValue('NodeSlot'))" }
        if ($lw) { Add-Timeline $lw 'ShellBags' 'Folder viewed (key LastWrite)' $path $User }
        $Out.Add([pscustomobject]@{ User = $User; Path = $path; ItemType = $info.Type; KeyLastWriteUTC = $lw
            ModifiedFAT = $info.Modified; CreatedFAT = $info.Created; AccessedFAT = $info.Accessed; MftEntry = $info.MftEntry
            MRUPosition = $pos; NodeSlot = $slot; Source = $Src })
        if ($sub) { Read-KBagMru $sub.PSPath $path $User $Src $Out ($Depth + 1) }
    }
}

function Get-KShellBags {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($h in $script:Ctx.ClassHives) { Read-KBagMru "$($h.Root)\Local Settings\Software\Microsoft\Windows\Shell\BagMRU" '' $h.User 'UsrClass.dat' $out 0 }
    foreach ($h in $script:Ctx.UserHives)  { Read-KBagMru "$($h.Root)\Software\Microsoft\Windows\Shell\BagMRU" '' $h.User 'NTUSER.DAT' $out 0 }
    $out
}

function Convert-KPcaFile {
    param([IO.FileInfo]$F)
    $isDic = $F.Name -like 'PcaAppLaunchDic*'
    foreach ($line in (Read-KTextFile $F.FullName)) {
        if (-not $line.Trim()) { continue }
        $p = $line.Split('|')
        if ($isDic) {
            if ($p.Count -lt 2) { continue }
            $t = $p[$p.Count - 1].Trim(); if ($t.Length -ge 19) { $t = $t.Substring(0, 19) }
            $path = ($p[0..($p.Count - 2)] -join '|').Trim()
            Add-Timeline $t 'PCA' 'Program launched' $path ''
            [pscustomobject]@{ Source = $F.Name; TimeUTC = $t; Path = $path; RunStatus = ''; Description = ''; Vendor = ''; Version = ''; ProgramID = ''; ExitCode = '' }
        } else {
            if ($p.Count -lt 3) { continue }
            $t = $p[0].Trim(); if ($t.Length -ge 19) { $t = $t.Substring(0, 19) }
            Add-Timeline $t 'PCA' 'Program run (GeneralDb)' $p[2] ''
            [pscustomobject]@{ Source = $F.Name; TimeUTC = $t; Path = $p[2]; RunStatus = $p[1]
                Description = $(if ($p.Count -gt 3) { $p[3] } else { '' }); Vendor = $(if ($p.Count -gt 4) { $p[4] } else { '' })
                Version = $(if ($p.Count -gt 5) { $p[5] } else { '' }); ProgramID = $(if ($p.Count -gt 6) { $p[6] } else { '' }); ExitCode = $(if ($p.Count -gt 7) { $p[7] } else { '' }) }
        }
    }
}

function Get-KPCA {
    Get-ChildItem -LiteralPath "$($script:Ctx.WinDir)\appcompat\pca" -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'PcaAppLaunchDic*.txt' -or $_.Name -like 'PcaGeneralDb*.txt' } | ForEach-Object { Convert-KPcaFile $_ }
}

function Convert-KMpLogFile {
    param([IO.FileInfo]$F)
    foreach ($line in (Read-KTextFile $F.FullName)) {
        if ($line -notmatch '^\s*(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})') { continue }
        $t = "$($Matches[1]) $($Matches[2])"
        $cat = $null
        if ($line -match 'Threat|DETECTION|Detected|Quarantin|Remediat|Infected') { $cat = 'Threat' }
        elseif ($line -match 'Exclusion') { $cat = 'Exclusion' }
        elseif ($line -match 'RTP|Real-?time|Tamper|DisableAntiSpyware|Protection.*(off|disabled)') { $cat = 'Protection' }
        elseif ($line -match 'ProcessImageName') { $cat = 'ProcessActivity' }
        elseif ($line -match 'SDN:') { $cat = 'SDN query' }
        elseif ($line -match 'MpCmdRun|Scan (start|stop|complete)') { $cat = 'Scan' }
        if (-not $cat) { continue }
        $proc = ''
        if ($line -match 'ProcessImageName:\s*([^,]+)') { $proc = $Matches[1].Trim() }
        elseif ($line -match '([A-Za-z]:\\[^,"\r\n|]+?\.(exe|dll|ps1|bat|cmd|vbs|js|sys|scr|msi))') { $proc = $Matches[1] }
        if ($cat -ne 'ProcessActivity') { Add-Timeline $t 'DefenderMPLog' $cat $(if ($proc) { $proc } else { $line.Trim() }) '' }
        $l = $line.Trim(); if ($l.Length -gt 600) { $l = $l.Substring(0, 600) + '...' }
        [pscustomobject]@{ TimeUTC = $t; Category = $cat; ProcessOrPath = $proc; Line = $l; LogFile = $F.Name }
    }
}

function Get-KDefenderLogs {
    Get-ChildItem -LiteralPath "$($script:Ctx.Root)\ProgramData\Microsoft\Windows Defender\Support" -Filter 'MPLog-*.log' -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { Convert-KMpLogFile $_ }
}

function Convert-KRdpCacheFile {
    param([IO.FileInfo]$F, [string]$User)
    Add-Timeline (Format-UTC $F.LastWriteTime) 'RDPClient' 'Outgoing RDP bitmap cache written' $F.Name $User
    [pscustomobject]@{ User = $User; Source = 'Bitmap cache'; Host = ''; Username = ''; TimeUTC = (Format-UTC $F.LastWriteTime); TimeMeaning = 'cache file modified'; Detail = "$($F.Name) ($($F.Length) bytes) - view tiles with a bmc parser" }
}

function Convert-KRdpFile {
    param([IO.FileInfo]$F, [string]$User)
    $txt = Read-KTextFile $F.FullName
    $hostv = ($txt | Where-Object { $_ -match '^full address:s:(.*)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
    $usr = ($txt | Where-Object { $_ -match '^username:s:(.*)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
    [pscustomobject]@{ User = $User; Source = $F.Name; Host = "$hostv"; Username = "$usr"; TimeUTC = (Format-UTC $F.LastWriteTime); TimeMeaning = '.rdp file modified'; Detail = $F.FullName }
}

function Get-KRDPClient {
    foreach ($h in $script:Ctx.UserHives) {
        $base = "$($h.Root)\Software\Microsoft\Terminal Server Client"
        $k = Get-Item "$base\Default" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k))
            foreach ($vn in ($k.GetValueNames() | Where-Object { $_ -match '^MRU\d+$' } | Sort-Object { [int]($_ -replace '\D', '') })) {
                $first = $vn -eq 'MRU0'
                if ($first -and $lw) { Add-Timeline $lw 'RDPClient' 'Outgoing RDP (most recent host)' "$($k.GetValue($vn))" $h.User }
                [pscustomobject]@{ User = $h.User; Source = 'Default MRU'; Host = "$($k.GetValue($vn))"; Username = ''; TimeUTC = $(if ($first) { $lw } else { '' }); TimeMeaning = $(if ($first) { 'last connection (key LastWrite)' } else { '' }); Detail = $vn }
            }
            $k.Close()
        }
        Get-ChildItem "$base\Servers" -ErrorAction SilentlyContinue | ForEach-Object {
            $lw = Format-UTC ((Get-KKeyTime $_))
            Add-Timeline $lw 'RDPClient' 'Outgoing RDP server entry updated' $_.PSChildName $h.User
            [pscustomobject]@{ User = $h.User; Source = 'Servers'; Host = $_.PSChildName; Username = "$($_.GetValue('UsernameHint'))"; TimeUTC = $lw; TimeMeaning = 'key LastWrite'; Detail = '' }
        }
    }
    foreach ($u in Get-UserProfileDirs) {
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'Documents') -Filter *.rdp -Force -File -ErrorAction SilentlyContinue | ForEach-Object { Convert-KRdpFile $_ $u.Name }
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\Microsoft\Terminal Server Client\Cache') -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KRdpCacheFile $_ $u.Name }
    }
}

function Get-KMountPoints {
    $vols = @{}
    if ($script:Ctx.System) {
        $md = Get-Item "$($script:Ctx.System)\MountedDevices" -ErrorAction SilentlyContinue
        if ($md) {
            foreach ($n in ($md.GetValueNames() | Where-Object { $_ -match 'Volume\{([0-9a-fA-F-]+)\}' })) {
                $g = ($n -replace '.*Volume(\{[0-9a-fA-F-]+\}).*', '$1').ToLower()
                $b = $md.GetValue($n)
                $desc = ''
                if ($b -is [byte[]]) {
                    if ($b.Length -eq 12) { $desc = 'Fixed disk, signature {0:X8}' -f [BitConverter]::ToUInt32($b, 0) }
                    elseif ($b.Length -gt 16 -and $b[1] -eq 0) { $desc = [Text.Encoding]::Unicode.GetString($b).Trim([char]0) }
                    elseif ($b.Length -ge 8 -and [Text.Encoding]::ASCII.GetString($b, 0, 8) -eq 'DMIO:ID:') { $desc = 'Dynamic disk / GPT' }
                    else { $desc = 'GPT partition' }
                }
                $vols[$g] = $desc
            }
            $md.Close()
        }
    }
    foreach ($h in $script:Ctx.UserHives) {
        Get-ChildItem "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2" -ErrorAction SilentlyContinue | ForEach-Object {
            $nm = $_.PSChildName; $lw = Format-UTC ((Get-KKeyTime $_))
            $type = if ($nm -like '{*}') { 'Volume' } elseif ($nm -like '##*') { 'Network share' } else { 'Drive letter' }
            $mp = if ($type -eq 'Network share') { $nm -replace '#', '\' } else { $nm }
            $dev = if ($type -eq 'Volume') { $vols[$nm.ToLower()] } else { '' }
            $serial = ''; if ($dev -match 'USBSTOR#[^#]+#([^#&]+)') { $serial = $Matches[1] }
            Add-Timeline $lw 'MountPoints2' "$type mounted by user (key LastWrite)" $(if ($dev) { "$mp $dev" } else { $mp }) $h.User
            [pscustomobject]@{ User = $h.User; Type = $type; MountPoint = $mp; Device = $dev; USBSerial = $serial; RemotePath = ''; Username = ''; KeyLastWriteUTC = $lw }
        }
        Get-ChildItem "$($h.Root)\Network" -ErrorAction SilentlyContinue | ForEach-Object {
            $lw = Format-UTC ((Get-KKeyTime $_))
            Add-Timeline $lw 'MountPoints2' 'Mapped network drive' "$($_.PSChildName): $($_.GetValue('RemotePath'))" $h.User
            [pscustomobject]@{ User = $h.User; Type = 'Mapped drive'; MountPoint = "$($_.PSChildName):"; Device = ''; USBSerial = ''; RemotePath = "$($_.GetValue('RemotePath'))"; Username = "$($_.GetValue('UserName'))"; KeyLastWriteUTC = $lw }
        }
        $k = Get-Item "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU" -ErrorAction SilentlyContinue
        if ($k) {
            $lw = Format-UTC ((Get-KKeyTime $k)); $i = 0
            foreach ($c in "$($k.GetValue('MRUList'))".ToCharArray()) { $i++
                [pscustomobject]@{ User = $h.User; Type = 'Map drive MRU'; MountPoint = ''; Device = ''; USBSerial = ''; RemotePath = "$($k.GetValue("$c"))"; Username = ''; KeyLastWriteUTC = $(if ($i -eq 1) { $lw } else { '' }) }
            }
            $k.Close()
        }
    }
}

function Convert-KSetupApiFile {
    param([IO.FileInfo]$F)
    $dev = $null; $kind = ''
    foreach ($line in (Read-KTextFile $F.FullName)) {
        if ($line -match '^>>>\s+\[(.+?)\s+-\s+(.+)\]\s*$') { $kind = $Matches[1]; $dev = $Matches[2]; continue }
        if ($dev -and $line -match '^>>>\s+Section start (\d{4})/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2})') {
            $local = "$($Matches[1])-$($Matches[2])-$($Matches[3]) $($Matches[4])"
            $cat = if ($dev -match 'USBSTOR') { 'USB storage' } elseif ($dev -match 'WPDBUSENUM|SWD\\WPDBUSENUM') { 'Portable device (MTP)' } elseif ($dev -match '^USB\\') { 'USB device' } elseif ($dev -match 'STORAGE\\VOLUME') { 'Volume' } else { 'Other' }
            $serial = ''; if ($dev -match 'USBSTOR\\[^\\]+\\([^\\&]+)') { $serial = $Matches[1] }
            $utc = ConvertTo-KUtcFromLocal $local
            if ($cat -ne 'Other') { Add-Timeline $(if ($utc) { $utc } else { $local }) 'SetupAPI' "First install: $cat" $dev '' $(if ($utc) { '' } else { 'local time' }) }
            [pscustomobject]@{ SectionStartLocal = $local; SectionStartUTC = $utc; Category = $cat; Device = $dev; Serial = $serial; SectionType = $kind; LogFile = $F.Name }
            $dev = $null
        }
    }
}

function Get-KSetupAPI {
    Get-ChildItem -LiteralPath "$($script:Ctx.WinDir)\INF" -Filter 'setupapi.dev*.log' -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KSetupApiFile $_ }
}

function Convert-KRemoteFile {
    param([IO.FileInfo]$F, [string]$User)
    $n = $F.Name.ToLower()
    $tool = if ($F.FullName -match 'AnyDesk' -or $n -like 'ad*.trace' -or $n -eq 'connection_trace.txt') { 'AnyDesk' } elseif ($F.FullName -match 'TeamViewer' -or $n -like 'connections*.txt') { 'TeamViewer' } else { 'Unknown' }
    $ipRx = '\b(?:\d{1,3}\.){3}\d{1,3}\b'
    foreach ($line in (Read-KTextFile $F.FullName)) {
        $l = $line.Trim(); if (-not $l) { continue }
        $time = ''; $dir = ''; $remote = ''; $detail = ''
        if ($n -eq 'connection_trace.txt') {
            if ($l -match '^(Incoming|Outgoing)') { $dir = $Matches[1] } else { continue }
            if ($l -match '(\d{4}-\d{2}-\d{2}),?\s+(\d{2}:\d{2}(:\d{2})?)') { $time = "$($Matches[1]) $($Matches[2])" }
            $ids = [regex]::Matches($l, '\b\d{9,10}\b') | ForEach-Object { $_.Value }
            $remote = ($ids | Select-Object -Unique) -join ', '
            $detail = ($l -split '\t+' | Where-Object { $_ -in 'User', 'Passwd', 'Token', 'REJECTED' }) -join ' '
        } elseif ($n -like 'connections_incoming.txt' -or $n -eq 'connections.txt') {
            $p = $l -split "`t"
            if ($p.Count -lt 3) { continue }
            $dir = if ($n -like '*incoming*') { 'Incoming' } else { 'Outgoing' }
            $remote = "$($p[0]) $(if ($p.Count -gt 1) { $p[1] })".Trim(); $time = $p[2]
            $detail = "End=$(if ($p.Count -gt 3) { $p[3] }) LocalUser=$(if ($p.Count -gt 4) { $p[4] }) Type=$(if ($p.Count -gt 5) { $p[5] })"
        } else {
            if ($l -notmatch 'Logged in from|Incoming session|Accept request|Accepting from|Remote OS|Client-ID|Connecting to|file.?transfer|Preparing files|Download|Upload|External address|Authenticat|Session stopped|AddParticipant|incoming|Connection established|CloseConnection|Remote control') { continue }
            if ($l -match '(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}:\d{2}:\d{2})') { $time = "$($Matches[1])-$($Matches[2])-$($Matches[3]) $($Matches[4])" }
            $dir = if ($l -match 'incoming|Logged in from|Accept') { 'Incoming' } elseif ($l -match 'Connecting to|outgoing') { 'Outgoing' } else { '' }
            $remote = (([regex]::Matches($l, $ipRx) | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ', '
            $detail = if ($l.Length -gt 500) { $l.Substring(0, 500) + '...' } else { $l }
        }
        if ($time -and $dir) { Add-Timeline $time "RemoteAccess:$tool" "$dir connection" $remote $User 'time as written in the log' }
        [pscustomobject]@{ Tool = $tool; User = $User; TimeRaw = $time; Direction = $dir; RemoteIdOrIP = $remote; Detail = $detail; LogFile = $F.FullName }
    }
}

function Get-KRemoteAccess {
    $r = $script:Ctx.Root
    $sys = @("$r\ProgramData\AnyDesk", "$r\Program Files\TeamViewer", "$r\Program Files (x86)\TeamViewer", "$r\Program Files (x86)\AnyDesk", "$r\Program Files\AnyDesk")
    $pat = 'connection_trace.txt', 'ad.trace', 'ad_svc.trace', 'Connections_incoming.txt', 'Connections.txt', 'TeamViewer*_Logfile*.log'
    foreach ($d in $sys) { foreach ($p in $pat) { Get-ChildItem -LiteralPath $d -Filter $p -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KRemoteFile $_ 'SYSTEM' } } }
    foreach ($u in Get-UserProfileDirs) {
        foreach ($d in "AppData\Roaming\AnyDesk", "AppData\Roaming\TeamViewer") {
            foreach ($p in $pat) { Get-ChildItem -LiteralPath (Join-Path $u.FullName $d) -Filter $p -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KRemoteFile $_ $u.Name } }
        }
    }
    $fb = @{}
    if ($script:Ctx.Mode -eq 'Live') { $fb.LogName = 'Application' } else {
        $f = "$($script:Ctx.WinDir)\System32\winevt\Logs\Application.evtx"; if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f)) { return }; $fb.Path = $f
    }
    Convert-KScreenConnect $fb
}

function Convert-KScreenConnect {
    param([hashtable]$fb)
    try {
        Get-WinEvent -FilterHashtable $fb -MaxEvents ([Math]::Max($MaxEvents, 20000)) -ErrorAction Stop | Where-Object { $_.ProviderName -like 'ScreenConnect*' } | ForEach-Object {
            $msg = ''; try { $msg = ("$($_.Message)" -replace '\s+', ' ').Trim() } catch {}
            if (-not $msg) { try { $msg = (([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { "$_" }) -join ' | ' } catch {} }
            $t = Format-UTC $_.TimeCreated
            Add-Timeline $t 'RemoteAccess:ScreenConnect' "Event $($_.Id)" $msg ''
            [pscustomobject]@{ Tool = 'ScreenConnect'; User = ''; TimeRaw = $t; Direction = ''; RemoteIdOrIP = (([regex]::Matches($msg, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ', '; Detail = $(if ($msg.Length -gt 500) { $msg.Substring(0, 500) + '...' } else { $msg }); LogFile = "Application.evtx ($($_.ProviderName))" }
        }
    } catch {}
}

function Get-KSAM {
    $sam = $script:Ctx.Sam
    if (-not $sam) { Write-K 'SAM hive not available' Warn; return }
    $base = "$sam\SAM\Domains\Account\Users"
    $created = @{}
    Get-ChildItem "$base\Names" -ErrorAction SilentlyContinue | ForEach-Object { $created[$_.PSChildName.ToLower()] = Format-UTC ((Get-KKeyTime $_)) }
    Get-ChildItem $base -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^[0-9A-Fa-f]{8}$' } | ForEach-Object {
        $f = $_.GetValue('F'); $v = $_.GetValue('V')
        if ($f -isnot [byte[]] -or $f.Length -lt 0x44) { return }
        $str = { param($i) if ($v -isnot [byte[]] -or $v.Length -lt 0xCC) { return '' }; $o = [BitConverter]::ToUInt32($v, 12 * $i) + 0xCC; $l = [BitConverter]::ToUInt32($v, 12 * $i + 4); if ($l -eq 0 -or $o + $l -gt $v.Length) { return '' }; [Text.Encoding]::Unicode.GetString($v, $o, $l) }
        $name = & $str 1; $full = & $str 2; $comment = & $str 3
        $acb = [BitConverter]::ToUInt16($f, 0x38)
        $exp = [BitConverter]::ToInt64($f, 0x20)
        $row = [pscustomobject]@{
            User = $name; RID = [Convert]::ToInt32($_.PSChildName, 16); FullName = $full; Comment = $comment
            CreatedUTC = $created["$name".ToLower()]; LastLogonUTC = ConvertFrom-FileTimeBytes $f 8; PasswordLastSetUTC = ConvertFrom-FileTimeBytes $f 0x18
            LastFailedLogonUTC = ConvertFrom-FileTimeBytes $f 0x28; AccountExpiresUTC = $(if ($exp -eq [long]::MaxValue -or $exp -eq 0) { 'never' } else { ConvertFrom-FileTimeBytes $f 0x20 })
            LogonCount = [BitConverter]::ToUInt16($f, 0x42); FailedLogonCount = [BitConverter]::ToUInt16($f, 0x40)
            Disabled = [bool]($acb -band 0x0001); PasswordNotRequired = [bool]($acb -band 0x0004); PasswordNeverExpires = [bool]($acb -band 0x0200); Locked = [bool]($acb -band 0x0400)
        }
        Add-Timeline $row.CreatedUTC 'SAM' 'Account created (Names key LastWrite)' $name $name
        Add-Timeline $row.LastLogonUTC 'SAM' 'Last logon' $name $name
        Add-Timeline $row.LastFailedLogonUTC 'SAM' 'Last failed logon' $name $name
        Add-Timeline $row.PasswordLastSetUTC 'SAM' 'Password set' $name $name
        $row
    }
}

function Convert-KNotepadTab {
    param([IO.FileInfo]$F, [string]$User)
    $row = [ordered]@{ User = $User; TabFile = $F.Name; Saved = ''; FilePath = ''; FileSavedUTC = ''; ContentLength = ''; Content = ''; ParseMethod = ''; TabFileModifiedUTC = (Format-UTC $F.LastWriteTime) }
    try { $b = [IO.File]::ReadAllBytes($F.FullName) } catch { return }
    if ($b.Length -lt 4 -or $b[0] -ne 0x4E -or $b[1] -ne 0x50) { return }
    $ok = $false
    try {
        $pos = 2; $p = [ref]$pos
        [void](Read-KUleb $b $p)
        $saved = $b[$p.Value]; $p.Value++
        if ($saved -eq 1) {
            $plen = [int](Read-KUleb $b $p)
            $row.FilePath = [Text.Encoding]::Unicode.GetString($b, $p.Value, $plen * 2); $p.Value += $plen * 2
            [void](Read-KUleb $b $p)
            $p.Value += 2
            $ft = Read-KUleb $b $p
            if ($ft -gt 0 -and $ft -lt [uint64]([datetime]::MaxValue.ToFileTimeUtc())) { $row.FileSavedUTC = Format-UTC ([long]$ft) }
            $p.Value += 32 + 2
        } else { $p.Value += 1 }
        [void](Read-KUleb $b $p); [void](Read-KUleb $b $p)
        $p.Value += 4
        $clen = [int](Read-KUleb $b $p)
        if ($clen -ge 0 -and $p.Value + $clen * 2 -le $b.Length -and ($saved -eq 0 -or $row.FilePath -match '^([A-Za-z]:|\\\\)')) {
            $row.Content = [Text.Encoding]::Unicode.GetString($b, $p.Value, $clen * 2)
            $row.ContentLength = $clen; $row.Saved = [bool]($saved -eq 1); $row.ParseMethod = 'structured'; $ok = $true
        }
    } catch {}
    if (-not $ok) {
        $best = ''; $sb = New-Object Text.StringBuilder
        foreach ($start in 0, 1) {
            [void]$sb.Clear()
            for ($i = $start; $i + 1 -lt $b.Length; $i += 2) {
                $c = [BitConverter]::ToUInt16($b, $i)
                if (($c -ge 0x20 -and $c -lt 0xD800) -or $c -in 9, 10, 13) { [void]$sb.Append([char]$c) } else { if ($sb.Length -gt $best.Length) { $best = $sb.ToString() }; [void]$sb.Clear() }
            }
            if ($sb.Length -gt $best.Length) { $best = $sb.ToString() }
        }
        $row.Content = $best; $row.ContentLength = $best.Length; $row.ParseMethod = 'heuristic'
        $m = [regex]::Match($best, '[A-Za-z]:\\[^\r\n]+?\.\w{1,5}'); if ($m.Success) { $row.FilePath = $m.Value }
    }
    if ($row.FileSavedUTC) { Add-Timeline $row.FileSavedUTC 'NotepadTab' 'File saved (tab state)' $row.FilePath $User }
    Add-Timeline $row.TabFileModifiedUTC 'NotepadTab' 'Tab state written' $(if ($row.FilePath) { $row.FilePath } else { '(unsaved tab)' }) $User
    [pscustomobject]$row
}

function Get-KNotepadTabs {
    foreach ($u in Get-UserProfileDirs) {
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState') -Filter *.bin -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch '\.\d+\.bin$' } | ForEach-Object { Convert-KNotepadTab $_ $u.Name }
    }
}

$script:CsError = ''
$script:CsSource = @{
    Ntfs = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Daleel
{
    public class MftRecord
    {
        public long Entry { get; set; }
        public int Sequence { get; set; }
        public bool InUse { get; set; }
        public bool IsDirectory { get; set; }
        public long ParentEntry { get; set; }
        public string FullPath { get; set; }
        public string FileName { get; set; }
        public string Extension { get; set; }
        public long Size { get; set; }
        public string SI_Created { get; set; }
        public string SI_Modified { get; set; }
        public string SI_MFTModified { get; set; }
        public string SI_Accessed { get; set; }
        public string FN_Created { get; set; }
        public string FN_Modified { get; set; }
        public string FN_MFTModified { get; set; }
        public string FN_Accessed { get; set; }
        public string TimestompHint { get; set; }
        public int FileNameCount { get; set; }
        internal long siC, siM, fnC, fnM;
    }

    public class UsnRecord
    {
        public string TimeUTC { get; set; }
        public long Usn { get; set; }
        public string FileName { get; set; }
        public string Reasons { get; set; }
        public string FullPath { get; set; }
        public long FileEntry { get; set; }
        public int FileSequence { get; set; }
        public long ParentEntry { get; set; }
        public string Attributes { get; set; }
        public int Version { get; set; }
    }

    public static class Ntfs
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr ov);

        public static Dictionary<long, string> LastPaths = new Dictionary<long, string>();
        public static string LastError = "";

        static string T(long ft)
        {
            if (ft <= 0) return "";
            try { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd HH:mm:ss.fffffff"); } catch { return ""; }
        }

        public static SafeFileHandle OpenVolume(string letter)
        {
            SafeFileHandle h = CreateFile("\\\\.\\" + letter.TrimEnd(':', '\\') + ":", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h.IsInvalid) throw new IOException("Cannot open volume " + letter + " (Win32 error " + Marshal.GetLastWin32Error() + "). Run as Administrator.");
            return h;
        }

        static byte[] ReadAt(Stream s, long off, int len)
        {
            long a = off - (off % 512);
            int pre = (int)(off - a);
            int total = pre + len; if (total % 512 != 0) total += 512 - (total % 512);
            byte[] buf = new byte[total];
            s.Position = a;
            int got = 0;
            while (got < total) { int n = s.Read(buf, got, total - got); if (n <= 0) break; got += n; }
            byte[] res = new byte[len];
            Buffer.BlockCopy(buf, pre, res, 0, Math.Min(len, Math.Max(0, got - pre)));
            return res;
        }

        static bool Fixup(byte[] b, int off, int size)
        {
            if (off + 48 > b.Length) return false;
            int usaOff = BitConverter.ToUInt16(b, off + 4), usaCnt = BitConverter.ToUInt16(b, off + 6);
            if (usaOff + usaCnt * 2 > size || usaCnt < 2) return false;
            for (int i = 1; i < usaCnt; i++)
            {
                int end = off + i * 512 - 2;
                if (end + 2 > off + size) break;
                if (b[end] != b[off + usaOff] || b[end + 1] != b[off + usaOff + 1]) return false;
                b[end] = b[off + usaOff + i * 2]; b[end + 1] = b[off + usaOff + i * 2 + 1];
            }
            return true;
        }

        static List<long[]> RunList(byte[] b, int pos, int end)
        {
            List<long[]> runs = new List<long[]>();
            long lcn = 0;
            while (pos < end && b[pos] != 0)
            {
                int h = b[pos++]; int lenB = h & 0xF, offB = (h >> 4) & 0xF;
                if (lenB == 0 || pos + lenB + offB > end) break;
                long len = 0; for (int i = 0; i < lenB; i++) len |= (long)b[pos + i] << (8 * i);
                pos += lenB;
                if (offB == 0) { runs.Add(new long[] { -1, len }); continue; }
                long d = 0; for (int i = 0; i < offB; i++) d |= (long)b[pos + i] << (8 * i);
                if (offB < 8 && (b[pos + offB - 1] & 0x80) != 0) d |= -1L << (8 * offB);
                pos += offB;
                lcn += d;
                runs.Add(new long[] { lcn, len });
            }
            return runs;
        }

        static MftRecord ParseRecord(byte[] b, int off, int size, long index)
        {
            if (off + size > b.Length) return null;
            if (b[off] != 'F' || b[off + 1] != 'I' || b[off + 2] != 'L' || b[off + 3] != 'E') return null;
            if (!Fixup(b, off, size)) return null;
            if (BitConverter.ToInt64(b, off + 32) != 0) return null;
            int flags = BitConverter.ToUInt16(b, off + 22);
            MftRecord r = new MftRecord();
            r.Entry = index; r.Sequence = BitConverter.ToUInt16(b, off + 16);
            r.InUse = (flags & 1) != 0; r.IsDirectory = (flags & 2) != 0;
            int ap = off + BitConverter.ToUInt16(b, off + 20);
            int bestNs = -1; long bestFnC = 0, bestFnM = 0, bestFnX = 0, bestFnA = 0;
            while (ap + 16 <= off + size)
            {
                uint type = BitConverter.ToUInt32(b, ap);
                if (type == 0xFFFFFFFF || type == 0) break;
                int alen = BitConverter.ToInt32(b, ap + 4);
                if (alen <= 0 || ap + alen > off + size) break;
                bool nonRes = b[ap + 8] != 0; int nameLen = b[ap + 9];
                if (!nonRes)
                {
                    int vlen = BitConverter.ToInt32(b, ap + 16); int vo = ap + BitConverter.ToUInt16(b, ap + 20);
                    if (type == 0x10 && vlen >= 32)
                    {
                        r.siC = BitConverter.ToInt64(b, vo); r.siM = BitConverter.ToInt64(b, vo + 8);
                        r.SI_Created = T(r.siC); r.SI_Modified = T(r.siM); r.SI_MFTModified = T(BitConverter.ToInt64(b, vo + 16)); r.SI_Accessed = T(BitConverter.ToInt64(b, vo + 24));
                    }
                    else if (type == 0x30 && vlen >= 66)
                    {
                        r.FileNameCount++;
                        int ns = b[vo + 65]; int nl = b[vo + 64];
                        int rank = ns == 1 || ns == 3 ? 3 : (ns == 0 ? 2 : 1);
                        if (rank > bestNs && vo + 66 + nl * 2 <= off + size)
                        {
                            bestNs = rank;
                            r.FileName = Encoding.Unicode.GetString(b, vo + 66, nl * 2);
                            r.ParentEntry = BitConverter.ToInt64(b, vo) & 0xFFFFFFFFFFFFL;
                            bestFnC = BitConverter.ToInt64(b, vo + 8); bestFnM = BitConverter.ToInt64(b, vo + 16);
                            bestFnX = BitConverter.ToInt64(b, vo + 24); bestFnA = BitConverter.ToInt64(b, vo + 32);
                        }
                    }
                    else if (type == 0x80 && nameLen == 0) r.Size = vlen;
                }
                else if (type == 0x80 && nameLen == 0) r.Size = BitConverter.ToInt64(b, ap + 48);
                ap += alen;
            }
            if (r.FileName == null) return r.InUse ? r : null;
            r.fnC = bestFnC; r.fnM = bestFnM;
            r.FN_Created = T(bestFnC); r.FN_Modified = T(bestFnM); r.FN_MFTModified = T(bestFnX); r.FN_Accessed = T(bestFnA);
            int dot = r.FileName.LastIndexOf('.');
            r.Extension = (dot > 0 && !r.IsDirectory) ? r.FileName.Substring(dot + 1).ToLowerInvariant() : "";
            List<string> hints = new List<string>();
            if (r.siC > 0 && r.fnC > 0 && r.siC < r.fnC) hints.Add("SI_Created<FN_Created");
            if (r.siM > 0 && r.fnM > 0 && r.siM < r.fnM) hints.Add("SI_Modified<FN_Modified");
            if (r.siC > 0 && r.siC % 10000000 == 0) hints.Add("SI_Created has no sub-seconds");
            r.TimestompHint = string.Join("; ", hints.ToArray());
            return r;
        }

        static void ParseChunk(byte[] buf, int len, int recSize, long firstIndex, Dictionary<long, MftRecord> map)
        {
            for (int o = 0; o + recSize <= len; o += recSize)
            {
                MftRecord r = ParseRecord(buf, o, recSize, firstIndex + o / recSize);
                if (r != null) map[r.Entry] = r;
            }
        }

        static List<MftRecord> Finish(Dictionary<long, MftRecord> map, string prefix)
        {
            Dictionary<long, string> memo = new Dictionary<long, string>();
            List<MftRecord> list = new List<MftRecord>(map.Count);
            foreach (MftRecord r in map.Values)
            {
                if (r.FileName == null) continue;
                r.FullPath = Resolve(r.Entry, map, memo, prefix, 0);
                list.Add(r);
            }
            Dictionary<long, string> dirs = new Dictionary<long, string>();
            foreach (MftRecord r in list) if (r.IsDirectory) dirs[r.Entry] = r.FullPath;
            LastPaths = dirs;
            list.Sort(delegate (MftRecord a, MftRecord c) { return a.Entry.CompareTo(c.Entry); });
            return list;
        }

        static string Resolve(long e, Dictionary<long, MftRecord> map, Dictionary<long, string> memo, string prefix, int depth)
        {
            string s;
            if (memo.TryGetValue(e, out s)) return s;
            if (e == 5) { memo[e] = prefix; return prefix; }
            MftRecord r;
            if (depth > 255 || !map.TryGetValue(e, out r) || r.FileName == null) return prefix + "\\$OrphanFiles";
            string parent = (r.ParentEntry == e) ? prefix : Resolve(r.ParentEntry, map, memo, prefix, depth + 1);
            s = parent + "\\" + r.FileName;
            memo[e] = s;
            return s;
        }

        public static List<MftRecord> ParseMftFile(string path, string prefix)
        {
            Dictionary<long, MftRecord> map = new Dictionary<long, MftRecord>();
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                byte[] head = new byte[1024];
                fs.Read(head, 0, head.Length);
                int recSize = BitConverter.ToInt32(head, 28);
                if (recSize != 1024 && recSize != 4096) recSize = 1024;
                fs.Position = 0;
                int chunk = recSize * 4096; byte[] buf = new byte[chunk]; long index = 0;
                while (true)
                {
                    int got = 0; while (got < chunk) { int n = fs.Read(buf, got, chunk - got); if (n <= 0) break; got += n; }
                    if (got < recSize) break;
                    ParseChunk(buf, got, recSize, index, map);
                    index += got / recSize;
                    if (got < chunk) break;
                }
            }
            return Finish(map, prefix);
        }

        public static List<MftRecord> ParseMftStream(Stream s, string prefix)
        {
            byte[] boot = ReadAt(s, 0, 512);
            if (Encoding.ASCII.GetString(boot, 3, 4) != "NTFS") throw new IOException("Not an NTFS volume");
            int bps = BitConverter.ToUInt16(boot, 0x0B); int spc = boot[0x0D];
            long cluster = (long)bps * spc;
            long mftLcn = BitConverter.ToInt64(boot, 0x30);
            sbyte cpr = (sbyte)boot[0x40];
            int recSize = cpr > 0 ? (int)(cpr * cluster) : 1 << (-cpr);
            byte[] r0 = ReadAt(s, mftLcn * cluster, recSize);
            if (!Fixup(r0, 0, recSize)) throw new IOException("Bad $MFT record 0");
            List<long[]> runs = null;
            int ap = BitConverter.ToUInt16(r0, 20);
            while (ap + 16 <= recSize)
            {
                uint type = BitConverter.ToUInt32(r0, ap); if (type == 0xFFFFFFFF) break;
                int alen = BitConverter.ToInt32(r0, ap + 4); if (alen <= 0) break;
                if (type == 0x80 && r0[ap + 8] != 0 && r0[ap + 9] == 0) { runs = RunList(r0, ap + BitConverter.ToUInt16(r0, ap + 32), ap + alen); break; }
                ap += alen;
            }
            if (runs == null) throw new IOException("$MFT data runs not found");
            Dictionary<long, MftRecord> map = new Dictionary<long, MftRecord>();
            long index = 0;
            int maxChunk = 16 * 1024 * 1024; maxChunk -= maxChunk % recSize;
            foreach (long[] run in runs)
            {
                long bytes = run[1] * cluster;
                if (run[0] < 0) { index += bytes / recSize; continue; }
                long done = 0;
                while (done < bytes)
                {
                    int len = (int)Math.Min(maxChunk, bytes - done);
                    byte[] buf = ReadAt(s, run[0] * cluster + done, len);
                    ParseChunk(buf, len, recSize, index, map);
                    index += len / recSize; done += len;
                }
            }
            return Finish(map, prefix);
        }

        public static List<MftRecord> ParseMftVolume(string letter)
        {
            using (SafeFileHandle h = OpenVolume(letter))
            using (FileStream fs = new FileStream(h, FileAccess.Read, 1))
                return ParseMftStream(fs, letter.TrimEnd(':', '\\') + ":");
        }

        static readonly string[] ReasonNames = {
            "DataOverwrite","DataExtend","DataTruncation","","NamedDataOverwrite","NamedDataExtend","NamedDataTruncation","",
            "FileCreate","FileDelete","EAChange","SecurityChange","RenameOldName","RenameNewName","IndexableChange","BasicInfoChange",
            "HardLinkChange","CompressionChange","EncryptionChange","ObjectIdChange","ReparsePointChange","StreamChange","TransactedChange","IntegrityChange",
            "","","","","","","","Close" };

        static string Reasons(uint r)
        {
            List<string> l = new List<string>();
            for (int i = 0; i < 32; i++) if ((r & (1u << i)) != 0 && ReasonNames[i].Length > 0) l.Add(ReasonNames[i]);
            return string.Join("|", l.ToArray());
        }

        static int ParseUsn(byte[] b, int start, int end, List<UsnRecord> outList)
        {
            int p = start;
            while (p + 8 <= end)
            {
                int len = BitConverter.ToInt32(b, p);
                if (len == 0) { p += 8; continue; }
                int major = BitConverter.ToUInt16(b, p + 4);
                if (len < 0x3C || len > 0x10000 || (len & 7) != 0 || (major != 2 && major != 3)) { p += 8; continue; }
                if (p + len > end) break;
                UsnRecord u = new UsnRecord(); u.Version = major;
                int q;
                if (major == 2)
                {
                    long frn = BitConverter.ToInt64(b, p + 8), par = BitConverter.ToInt64(b, p + 16);
                    u.FileEntry = frn & 0xFFFFFFFFFFFFL; u.FileSequence = (int)((ulong)frn >> 48); u.ParentEntry = par & 0xFFFFFFFFFFFFL;
                    q = p + 24;
                }
                else
                {
                    u.FileEntry = BitConverter.ToInt64(b, p + 8) & 0xFFFFFFFFFFFFL; u.FileSequence = BitConverter.ToUInt16(b, p + 14);
                    u.ParentEntry = BitConverter.ToInt64(b, p + 24) & 0xFFFFFFFFFFFFL;
                    q = p + 40;
                }
                u.Usn = BitConverter.ToInt64(b, q); u.TimeUTC = T(BitConverter.ToInt64(b, q + 8));
                u.Reasons = Reasons(BitConverter.ToUInt32(b, q + 16));
                uint attr = BitConverter.ToUInt32(b, q + 28);
                u.Attributes = ((attr & 0x10) != 0 ? "Directory" : "File") + ((attr & 0x2) != 0 ? "|Hidden" : "") + ((attr & 0x4) != 0 ? "|System" : "");
                int nlen = BitConverter.ToUInt16(b, q + 32), noff = BitConverter.ToUInt16(b, q + 34);
                if (p + noff + nlen <= p + len) u.FileName = Encoding.Unicode.GetString(b, p + noff, nlen);
                outList.Add(u);
                p += len;
            }
            return p;
        }

        public static List<UsnRecord> ParseUsnFile(string path)
        {
            List<UsnRecord> list = new List<UsnRecord>();
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                int chunk = 16 * 1024 * 1024; byte[] buf = new byte[chunk + 0x10000]; int carry = 0;
                while (true)
                {
                    int got = 0; while (got < chunk) { int n = fs.Read(buf, carry + got, chunk - got); if (n <= 0) break; got += n; }
                    int end = carry + got;
                    if (end == 0) break;
                    bool last = got < chunk;
                    int stop = ParseUsn(buf, 0, end, list);
                    if (last) break;
                    carry = end - stop; if (carry > 0x10000) carry = 0;
                    if (carry > 0) Buffer.BlockCopy(buf, stop, buf, 0, carry);
                }
            }
            return list;
        }

        public static List<UsnRecord> ParseUsnVolume(string letter)
        {
            List<UsnRecord> list = new List<UsnRecord>();
            using (SafeFileHandle h = OpenVolume(letter))
            {
                byte[] jd = new byte[80]; int ret;
                if (!DeviceIoControl(h, 0x000900f4, null, 0, jd, jd.Length, out ret, IntPtr.Zero))
                    throw new IOException("FSCTL_QUERY_USN_JOURNAL failed (Win32 error " + Marshal.GetLastWin32Error() + ") - journal may be disabled");
                long journalId = BitConverter.ToInt64(jd, 0), first = BitConverter.ToInt64(jd, 8);
                byte[] input = new byte[40]; byte[] output = new byte[1024 * 1024];
                long next = first; int guard = 0;
                while (guard++ < 1000000)
                {
                    Buffer.BlockCopy(BitConverter.GetBytes(next), 0, input, 0, 8);
                    Buffer.BlockCopy(BitConverter.GetBytes(0xFFFFFFFFu), 0, input, 8, 4);
                    Buffer.BlockCopy(BitConverter.GetBytes(journalId), 0, input, 32, 8);
                    if (!DeviceIoControl(h, 0x000900bb, input, input.Length, output, output.Length, out ret, IntPtr.Zero)) break;
                    if (ret <= 8) break;
                    long nn = BitConverter.ToInt64(output, 0);
                    ParseUsn(output, 8, ret, list);
                    if (nn == next) break;
                    next = nn;
                }
            }
            return list;
        }

        public static void ResolveUsnPaths(List<UsnRecord> list, string prefix)
        {
            foreach (UsnRecord u in list)
            {
                string p;
                string parent = LastPaths.TryGetValue(u.ParentEntry, out p) ? p : (u.ParentEntry == 5 ? prefix : prefix + "\\[entry " + u.ParentEntry + "]");
                u.FullPath = parent + "\\" + u.FileName;
            }
        }
    }

    public static class Fast
    {
        public static object[] Search(object[] rows, string text)
        {
            if (rows == null || rows.Length == 0 || string.IsNullOrEmpty(text)) return rows;
            System.Reflection.PropertyInfo[] props = rows[0].GetType().GetProperties();
            List<object> res = new List<object>();
            foreach (object r in rows)
            {
                foreach (System.Reflection.PropertyInfo p in props)
                {
                    object v = p.GetValue(r, null);
                    if (v != null && v.ToString().IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0) { res.Add(r); break; }
                }
            }
            return res.ToArray();
        }

        static string Q(string v, char delim)
        {
            if (v == null) v = "";
            v = v.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
            if (v.Length > 0 && (v[0] == '=' || v[0] == '+' || v[0] == '@' || (v[0] == '-' && v.Length > 1 && !char.IsDigit(v[1])))) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }

        public static void WriteCsv(object[] rows, string path, char delim)
        {
            if (rows == null || rows.Length == 0) return;
            System.Reflection.PropertyInfo[] props = rows[0].GetType().GetProperties();
            using (StreamWriter w = new StreamWriter(path, false, new UTF8Encoding(true)))
            {
                string[] h = new string[props.Length];
                for (int i = 0; i < props.Length; i++) h[i] = Q(props[i].Name, delim);
                w.WriteLine(string.Join(delim.ToString(), h));
                string[] cells = new string[props.Length];
                foreach (object r in rows)
                {
                    for (int i = 0; i < props.Length; i++) { object v = props[i].GetValue(r, null); cells[i] = Q(v == null ? "" : v.ToString(), delim); }
                    w.WriteLine(string.Join(delim.ToString(), cells));
                }
            }
        }
    }
}
'@
    Sqlite = @'
using System;
using System.Collections.Generic;
using System.Text;

namespace Daleel
{
    public class SqliteDb
    {
        byte[] db; int pageSize; int usable; int textEnc = 1;
        Dictionary<long, byte[]> wal = new Dictionary<long, byte[]>();
        public List<Dictionary<string, object>> Master = new List<Dictionary<string, object>>();
        public bool WalApplied = false;

        public SqliteDb(byte[] dbBytes, byte[] walBytes)
        {
            db = dbBytes;
            if (db.Length < 100 || Encoding.ASCII.GetString(db, 0, 15) != "SQLite format 3") throw new Exception("Not a SQLite database");
            pageSize = (db[16] << 8) | db[17]; if (pageSize == 1) pageSize = 65536;
            usable = pageSize - db[20];
            textEnc = (int)BE32(db, 56); if (textEnc < 1 || textEnc > 3) textEnc = 1;
            if (walBytes != null && walBytes.Length > 32) LoadWal(walBytes);
            List<object[]> rows = new List<object[]>(); List<long> ids = new List<long>();
            Walk(1, rows, ids, 0);
            foreach (object[] r in rows)
            {
                if (r.Length < 5) continue;
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["type"] = r[0]; m["name"] = r[1]; m["tbl_name"] = r[2]; m["rootpage"] = r[3]; m["sql"] = r[4];
                Master.Add(m);
            }
        }

        static uint BE32(byte[] b, int o) { return (uint)((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]); }
        static int BE16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }

        void LoadWal(byte[] w)
        {
            uint magic = BE32(w, 0);
            if (magic != 0x377f0682 && magic != 0x377f0683) return;
            int wps = (int)BE32(w, 8); if (wps != pageSize) return;
            uint s1 = BE32(w, 16), s2 = BE32(w, 20);
            Dictionary<long, byte[]> pending = new Dictionary<long, byte[]>();
            int fsz = 24 + wps;
            for (int o = 32; o + fsz <= w.Length; o += fsz)
            {
                if (BE32(w, o + 8) != s1 || BE32(w, o + 12) != s2) break;
                long pg = BE32(w, o);
                byte[] data = new byte[wps]; Buffer.BlockCopy(w, o + 24, data, 0, wps);
                pending[pg] = data;
                if (BE32(w, o + 4) != 0) { foreach (KeyValuePair<long, byte[]> kv in pending) wal[kv.Key] = kv.Value; pending.Clear(); WalApplied = true; }
            }
        }

        byte[] Page(long n)
        {
            byte[] p;
            if (wal.TryGetValue(n, out p)) return p;
            long off = (n - 1) * pageSize;
            if (n < 1 || off + pageSize > db.Length) return null;
            p = new byte[pageSize]; Buffer.BlockCopy(db, (int)off, p, 0, pageSize);
            return p;
        }

        static long Varint(byte[] b, ref int pos)
        {
            long v = 0;
            for (int i = 0; i < 9; i++)
            {
                byte x = b[pos++];
                if (i == 8) { v = (v << 8) | x; break; }
                v = (v << 7) | (long)(x & 0x7F);
                if ((x & 0x80) == 0) break;
            }
            return v;
        }

        void Walk(long pageNo, List<object[]> rows, List<long> ids, int depth)
        {
            if (depth > 60) return;
            byte[] p = Page(pageNo); if (p == null) return;
            int h = pageNo == 1 ? 100 : 0;
            int type = p[h]; int n = BE16(p, h + 3);
            if (type == 0x0D)
            {
                for (int i = 0; i < n; i++)
                {
                    int cp = BE16(p, h + 8 + 2 * i);
                    try { long rowid; object[] rec = LeafCell(p, cp, out rowid); if (rec != null) { rows.Add(rec); ids.Add(rowid); } } catch { }
                }
            }
            else if (type == 0x05)
            {
                for (int i = 0; i < n; i++) { int cp = BE16(p, h + 12 + 2 * i); Walk(BE32(p, cp), rows, ids, depth + 1); }
                Walk(BE32(p, h + 8), rows, ids, depth + 1);
            }
        }

        object[] LeafCell(byte[] p, int cp, out long rowid)
        {
            int pos = cp;
            long P = Varint(p, ref pos); rowid = Varint(p, ref pos);
            if (P < 0 || P > 100000000) return null;
            int U = usable, X = U - 35, local;
            if (P <= X) local = (int)P;
            else { int M = ((U - 12) * 32 / 255) - 23; int K = M + (int)((P - M) % (U - 4)); local = K <= X ? K : M; }
            byte[] data = new byte[P];
            Buffer.BlockCopy(p, pos, data, 0, Math.Min(local, p.Length - pos));
            if (local < P)
            {
                long ovf = BE32(p, pos + local); int copied = local; int guard = 0;
                while (ovf != 0 && copied < P && guard++ < 100000)
                {
                    byte[] op = Page(ovf); if (op == null) break;
                    int nb = (int)Math.Min(U - 4, P - copied);
                    Buffer.BlockCopy(op, 4, data, copied, nb); copied += nb;
                    ovf = BE32(op, 0);
                }
            }
            return Record(data);
        }

        object[] Record(byte[] d)
        {
            int pos = 0; long hs = Varint(d, ref pos);
            List<long> types = new List<long>();
            while (pos < hs) types.Add(Varint(d, ref pos));
            int vp = (int)hs; object[] vals = new object[types.Count];
            for (int i = 0; i < types.Count; i++)
            {
                long t = types[i];
                if (t == 0) vals[i] = null;
                else if (t >= 1 && t <= 6)
                {
                    int len = t == 5 ? 6 : (t == 6 ? 8 : (int)t);
                    long v = (d[vp] & 0x80) != 0 ? -1 : 0;
                    for (int k = 0; k < len; k++) v = (v << 8) | d[vp + k];
                    vals[i] = v; vp += len;
                }
                else if (t == 7)
                {
                    byte[] f = new byte[8]; for (int k = 0; k < 8; k++) f[k] = d[vp + 7 - k];
                    vals[i] = BitConverter.ToDouble(f, 0); vp += 8;
                }
                else if (t == 8) vals[i] = 0L;
                else if (t == 9) vals[i] = 1L;
                else if (t >= 12 && t % 2 == 0) { int len = (int)((t - 12) / 2); byte[] bl = new byte[len]; Buffer.BlockCopy(d, vp, bl, 0, len); vals[i] = bl; vp += len; }
                else if (t >= 13)
                {
                    int len = (int)((t - 13) / 2);
                    Encoding e = textEnc == 2 ? Encoding.Unicode : (textEnc == 3 ? Encoding.BigEndianUnicode : Encoding.UTF8);
                    vals[i] = e.GetString(d, vp, len); vp += len;
                }
            }
            return vals;
        }

        static List<string> Columns(string sql, out int rowidAlias)
        {
            rowidAlias = -1;
            List<string> cols = new List<string>();
            int a = sql.IndexOf('('), b = sql.LastIndexOf(')');
            if (a < 0 || b <= a) return cols;
            string body = sql.Substring(a + 1, b - a - 1);
            List<string> parts = new List<string>(); int depth = 0, start = 0;
            for (int i = 0; i < body.Length; i++)
            {
                char c = body[i];
                if (c == '(') depth++; else if (c == ')') depth--;
                else if (c == ',' && depth == 0) { parts.Add(body.Substring(start, i - start)); start = i + 1; }
            }
            parts.Add(body.Substring(start));
            foreach (string raw in parts)
            {
                string pt = raw.Trim(); if (pt.Length == 0) continue;
                string up = pt.ToUpperInvariant();
                if (up.StartsWith("CONSTRAINT") || up.StartsWith("PRIMARY KEY") || up.StartsWith("UNIQUE") || up.StartsWith("CHECK") || up.StartsWith("FOREIGN")) continue;
                string name;
                if (pt[0] == '"' || pt[0] == '`' || pt[0] == '[')
                {
                    char close = pt[0] == '[' ? ']' : pt[0]; int e = pt.IndexOf(close, 1);
                    name = e > 0 ? pt.Substring(1, e - 1) : pt.Substring(1);
                }
                else { int sp = pt.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' }); name = sp > 0 ? pt.Substring(0, sp) : pt; }
                if (up.Contains("INTEGER") && up.Contains("PRIMARY KEY")) rowidAlias = cols.Count;
                cols.Add(name);
            }
            return cols;
        }

        public string[] Tables()
        {
            List<string> t = new List<string>();
            foreach (Dictionary<string, object> m in Master) if ((m["type"] as string) == "table") t.Add(m["name"] as string);
            return t.ToArray();
        }

        public List<Dictionary<string, object>> Query(string table)
        {
            List<Dictionary<string, object>> res = new List<Dictionary<string, object>>();
            foreach (Dictionary<string, object> m in Master)
            {
                if ((m["type"] as string) != "table" || !string.Equals(m["name"] as string, table, StringComparison.OrdinalIgnoreCase)) continue;
                int alias; List<string> cols = Columns((m["sql"] as string) ?? "", out alias);
                List<object[]> rows = new List<object[]>(); List<long> ids = new List<long>();
                Walk(Convert.ToInt64(m["rootpage"]), rows, ids, 0);
                for (int r = 0; r < rows.Count; r++)
                {
                    Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    for (int c = 0; c < cols.Count; c++) d[cols[c]] = c < rows[r].Length ? rows[r][c] : null;
                    if (alias >= 0 && d[cols[alias]] == null) d[cols[alias]] = ids[r];
                    d["_rowid"] = ids[r];
                    res.Add(d);
                }
                break;
            }
            return res;
        }
    }
}
'@
    LevelDb = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace Daleel
{
    public class V8Value
    {
        readonly byte[] b; int p; readonly List<object> refs = new List<object>(); bool ended; int depth;
        static readonly object End = new object(), Hole = new object();
        V8Value(byte[] data, int start) { b = data; p = start; }

        public static object Read(byte[] data, int start, out bool whole)
        {
            V8Value v = new V8Value(data, start); object root = null; whole = false;
            try
            {
                while (v.p < data.Length)
                {
                    if (data[v.p] == 0xFF) { v.p++; v.VarU(); }
                    else if (data[v.p] == 0xFE) v.p += 13;
                    else if (data[v.p] == 0) v.p++;
                    else break;
                }
                root = v.Value(); whole = !v.ended && !ReferenceEquals(root, End);
            }
            catch (IndexOutOfRangeException) { }
            catch (ArgumentException) { }
            catch (InvalidDataException) { }
            if (root == null && v.refs.Count > 0) root = v.refs[0];
            return ReferenceEquals(root, End) ? null : root;
        }

        ulong VarU() { ulong r = 0; int s = 0; while (true) { byte x = b[p++]; if (s < 64) r |= (ulong)(x & 0x7F) << s; s += 7; if ((x & 0x80) == 0) return r; if (s > 70) throw new InvalidDataException(); } }
        int Len() { ulong n = VarU(); if (n > (ulong)(b.Length - p)) throw new InvalidDataException(); return (int)n; }
        double Dbl() { double d = BitConverter.ToDouble(b, p); p += 8; return d; }
        string Latin() { int n = Len(); string s = LevelDb.Latin1.GetString(b, p, n); p += n; return s; }

        object Value()
        {
            if (++depth > 200) throw new InvalidDataException();
            try
            {
                while (b[p] == 0) p++;
                byte t = b[p++];
                switch ((char)t)
                {
                    case '_': case '0': return null;
                    case '-': return Hole;
                    case 'T': return true;
                    case 'F': return false;
                    case 'I': { ulong u = VarU(); return (double)((long)(u >> 1) ^ -(long)(u & 1)); }
                    case 'U': return (double)VarU();
                    case 'N': return Dbl();
                    case 'Z': { ulong m = VarU() >> 1; if (m > (ulong)(b.Length - p)) throw new InvalidDataException(); int n = (int)m; ulong u = 0; for (int i = 0; i < n && i < 8; i++) u |= (ulong)b[p + i] << (8 * i); p += n; return (double)u; }
                    case '"': return Latin();
                    case 'S': { int n = Len(); string s = Encoding.UTF8.GetString(b, p, n); p += n; return s; }
                    case 'c': { int n = Len(); string s = Encoding.Unicode.GetString(b, p, n); p += n; return s; }
                    case 'D': { double d = Dbl(); refs.Add(d); return d; }
                    case 'y': refs.Add(true); return true;
                    case 'x': refs.Add(false); return false;
                    case 'n': { double d = Dbl(); refs.Add(d); return d; }
                    case 'z': { int at = refs.Count; refs.Add(null); ulong m = VarU() >> 1; if (m > (ulong)(b.Length - p)) throw new InvalidDataException(); int n = (int)m; p += n; return refs[at]; }
                    case 's': { int at = refs.Count; refs.Add(null); object s = Value(); refs[at] = s; return s; }
                    case 'R': { int at = refs.Count; refs.Add(null); object s = Value(); VarU(); refs[at] = s; return s; }
                    case '^': { int i = (int)VarU(); return i >= 0 && i < refs.Count ? refs[i] : null; }
                    case '?': VarU(); return Value();
                    case 'o': { Dictionary<string, object> d = new Dictionary<string, object>(); refs.Add(d); Props(d, '{'); VarU(); return d; }
                    case 'A':
                    {
                        List<object> l = new List<object>(); refs.Add(l); int n = Len();
                        for (int i = 0; i < n; i++) { object x = Value(); if (ended) return l; l.Add(ReferenceEquals(x, Hole) ? null : x); }
                        Props(new Dictionary<string, object>(), '$'); VarU(); VarU(); return l;
                    }
                    case 'a':
                    {
                        List<object> l = new List<object>(); refs.Add(l); VarU();
                        Dictionary<string, object> d = new Dictionary<string, object>(); Props(d, '@'); VarU(); VarU();
                        foreach (object x in d.Values) l.Add(x);
                        return l;
                    }
                    case ';':
                    {
                        Dictionary<string, object> d = new Dictionary<string, object>(); refs.Add(d);
                        while (true) { while (b[p] == 0) p++; if (b[p] == ':') { p++; VarU(); return d; } object k = Value(); if (ended) return d; object x = Value(); d[Name(k)] = x; if (ended) return d; }
                    }
                    case '\'':
                    {
                        List<object> l = new List<object>(); refs.Add(l);
                        while (true) { while (b[p] == 0) p++; if (b[p] == ',') { p++; VarU(); return l; } object x = Value(); if (ended) return l; l.Add(x); }
                    }
                    case 'B': { refs.Add(null); int n = Len(); p += n; if (p < b.Length && b[p] == 'V') { p++; VarU(); VarU(); VarU(); VarU(); refs.Add(null); } return null; }
                    default: ended = true; return End;
                }
            }
            finally { depth--; }
        }

        void Props(Dictionary<string, object> d, char close)
        {
            while (true)
            {
                while (b[p] == 0) p++;
                if (b[p] == close) { p++; return; }
                object k = Value(); if (ended) throw new InvalidDataException();
                object v = Value(); if (ended) throw new InvalidDataException();
                d[Name(k)] = v;
            }
        }

        static string Name(object k) { return k is Dictionary<string, object> || k is List<object> ? "(object)" : Text(k); }

        public static string Text(object o)
        {
            if (o == null) return "";
            if (o is double) return ((double)o).ToString("0.################", CultureInfo.InvariantCulture);
            if (o is bool) return (bool)o ? "true" : "false";
            string s = o as string; if (s != null) return s;
            if (!(o is Dictionary<string, object>) && !(o is List<object>)) return "";
            StringBuilder j = new StringBuilder(); Json(o, j, 0); return j.ToString();
        }

        const int MaxText = 1000000;
        static void Json(object o, StringBuilder j, int level)
        {
            if (level > 20 || o == null || j.Length > MaxText) { j.Append("null"); return; }
            Dictionary<string, object> d = o as Dictionary<string, object>; List<object> l = o as List<object>; string s = o as string;
            if (d != null) { j.Append('{'); int n = 0; foreach (KeyValuePair<string, object> k in d) { if (j.Length > MaxText) break; if (n++ > 0) j.Append(','); Json(k.Key, j, level); j.Append(':'); Json(k.Value, j, level + 1); } j.Append('}'); }
            else if (l != null) { j.Append('['); for (int i = 0; i < l.Count && j.Length <= MaxText; i++) { if (i > 0) j.Append(','); Json(l[i], j, level + 1); } j.Append(']'); }
            else if (s != null)
            {
                j.Append('"');
                foreach (char c in s) { if (j.Length > MaxText) break; if (c == '"' || c == '\\') j.Append('\\').Append(c); else if (c < 32) j.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); else j.Append(c); }
                j.Append('"');
            }
            else if (o is double || o is bool) j.Append(Text(o));
            else j.Append("null");
        }
    }

    public class LevelDb
    {
        public static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
        public class Entry { public byte[] Key, Value; public long Seq; public bool Delete; public string File; }
        public Dictionary<string, List<Entry>> Entries = new Dictionary<string, List<Entry>>();
        public List<string> Problems = new List<string>();

        public void AddFile(string name, byte[] d)
        {
            try { if (name.EndsWith(".log", StringComparison.OrdinalIgnoreCase)) Log(name, d); else Table(name, d); }
            catch (InvalidDataException ex) { Problems.Add(name + ": " + ex.Message); }
            catch (IndexOutOfRangeException) { Problems.Add(name + ": damaged or cut short"); }
            catch (ArgumentException) { Problems.Add(name + ": damaged or cut short"); }
        }

        void Add(byte[] key, long seq, bool del, byte[] value, string file)
        {
            string k = Latin1.GetString(key); List<Entry> l;
            if (!Entries.TryGetValue(k, out l)) Entries[k] = l = new List<Entry>();
            foreach (Entry e in l) if (e.Seq == seq) return;
            l.Add(new Entry { Key = key, Seq = seq, Delete = del, Value = value, File = file });
        }

        public static ulong Var(byte[] b, ref int p) { ulong r = 0; int s = 0; while (true) { byte x = b[p++]; if (s < 64) r |= (ulong)(x & 0x7F) << s; s += 7; if ((x & 0x80) == 0) return r; if (s > 70) throw new InvalidDataException("bad number"); } }
        static byte[] Cut(byte[] b, int at, long n) { if (at < 0 || n < 0 || at + n > b.Length) throw new InvalidDataException("damaged or cut short"); byte[] r = new byte[n]; Buffer.BlockCopy(b, at, r, 0, (int)n); return r; }

        void Table(string name, byte[] d)
        {
            if (d.Length < 48 || BitConverter.ToUInt64(d, d.Length - 8) != 0xdb4775248b80fb57UL) throw new InvalidDataException("not a complete LevelDB table");
            int p = d.Length - 48; Var(d, ref p); Var(d, ref p);
            ulong off = Var(d, ref p), len = Var(d, ref p);
            foreach (KeyValuePair<byte[], byte[]> i in Block(d, off, len))
            {
                int q = 0;
                try
                {
                    ulong o = Var(i.Value, ref q), n = Var(i.Value, ref q);
                    foreach (KeyValuePair<byte[], byte[]> e in Block(d, o, n))
                    {
                        if (e.Key.Length < 8) continue;
                        ulong tag = BitConverter.ToUInt64(e.Key, e.Key.Length - 8);
                        Add(Cut(e.Key, 0, e.Key.Length - 8), (long)(tag >> 8), (tag & 0xFF) == 0, e.Value, name);
                    }
                }
                catch (InvalidDataException ex) { Problems.Add(name + ": one block skipped, " + ex.Message); }
                catch (IndexOutOfRangeException) { Problems.Add(name + ": one block skipped, damaged"); }
            }
        }

        static List<KeyValuePair<byte[], byte[]>> Block(byte[] d, ulong off, ulong len)
        {
            if (off > (ulong)d.Length || len > (ulong)d.Length || off + len + 5 > (ulong)d.Length) throw new InvalidDataException("block outside the file");
            byte type = d[(int)(off + len)]; byte[] b = Cut(d, (int)off, (long)len);
            if (type == 1) b = Snappy(b, 0); else if (type != 0) throw new InvalidDataException("unknown compression " + type);
            List<KeyValuePair<byte[], byte[]>> r = new List<KeyValuePair<byte[], byte[]>>();
            if (b.Length < 4) return r;
            long restarts = BitConverter.ToUInt32(b, b.Length - 4), end = b.Length - 4 - 4 * restarts;
            if (end < 0) throw new InvalidDataException("bad block");
            byte[] key = new byte[0]; int p = 0;
            while (p < end)
            {
                ulong shared = Var(b, ref p), extra = Var(b, ref p), vl = Var(b, ref p);
                if (shared > (ulong)key.Length || extra > (ulong)b.Length || vl > (ulong)b.Length) throw new InvalidDataException("bad entry");
                byte[] k = new byte[shared + extra]; Buffer.BlockCopy(key, 0, k, 0, (int)shared); Buffer.BlockCopy(Cut(b, p, (long)extra), 0, k, (int)shared, (int)extra); p += (int)extra;
                r.Add(new KeyValuePair<byte[], byte[]>(k, Cut(b, p, (long)vl))); p += (int)vl; key = k;
            }
            return r;
        }

        public static byte[] Snappy(byte[] s, int p)
        {
            ulong n = Var(s, ref p); if (n > (1UL << 28) || n > (ulong)s.Length * 64 + 64) throw new InvalidDataException("bad compressed size");
            byte[] o = new byte[n]; int w = 0;
            while (p < s.Length)
            {
                int t = s[p++], len, back;
                if ((t & 3) == 0)
                {
                    len = t >> 2;
                    if (len >= 60) { int k = len - 59; len = 0; for (int i = 0; i < k; i++) len |= s[p++] << (8 * i); }
                    len++;
                    if (len < 0 || len > s.Length - p || len > o.Length - w) throw new InvalidDataException("bad compressed data");
                    Buffer.BlockCopy(s, p, o, w, len); p += len; w += len; continue;
                }
                if ((t & 3) == 1) { len = ((t >> 2) & 7) + 4; back = ((t >> 5) << 8) | s[p++]; }
                else if ((t & 3) == 2) { len = (t >> 2) + 1; back = s[p] | (s[p + 1] << 8); p += 2; }
                else { len = (t >> 2) + 1; back = BitConverter.ToInt32(s, p); p += 4; }
                if (back <= 0 || back > w || len > o.Length - w) throw new InvalidDataException("bad compressed data");
                for (int i = 0; i < len; i++, w++) o[w] = o[w - back];
            }
            if (w != o.Length) throw new InvalidDataException("compressed data cut short");
            return o;
        }

        void Log(string name, byte[] d)
        {
            MemoryStream cur = null; int p = 0;
            while (p + 7 <= d.Length)
            {
                int left = 32768 - p % 32768; if (left < 7) { p += left; continue; }
                int len = d[p + 4] | (d[p + 5] << 8), type = d[p + 6];
                if (type == 0 && len == 0) { p += left; continue; }
                if (type < 1 || type > 4 || len > left - 7 || p + 7 + len > d.Length) { cur = null; p += left; continue; }
                if (type == 1 || type == 2) cur = new MemoryStream();
                if (cur != null) cur.Write(d, p + 7, len);
                p += 7 + len;
                if (cur != null && (type == 1 || type == 4)) { try { Batch(name, cur.ToArray()); } catch (InvalidDataException) { Problems.Add(name + ": one record skipped, damaged"); } catch (IndexOutOfRangeException) { Problems.Add(name + ": one record skipped, damaged"); } cur = null; }
            }
        }

        void Batch(string name, byte[] b)
        {
            if (b.Length < 12) return;
            long seq = BitConverter.ToInt64(b, 0); uint n = BitConverter.ToUInt32(b, 8); int p = 12;
            for (uint i = 0; i < n && p < b.Length; i++, seq++)
            {
                byte t = b[p++]; if (t > 1) throw new InvalidDataException("bad record");
                ulong kl = Var(b, ref p); if (kl > (ulong)b.Length) throw new InvalidDataException("bad record");
                byte[] k = Cut(b, p, (long)kl), v = null; p += k.Length;
                if (t == 1) { ulong vl = Var(b, ref p); if (vl > (ulong)b.Length) throw new InvalidDataException("bad record"); v = Cut(b, p, (long)vl); p += v.Length; }
                Add(k, seq, t == 0, v, name);
            }
        }
    }

    public class TeamsDb
    {
        public class Item { public string Type = "", MessageType = "", Time = "", Edited = "", Deleted = "", FromMe = "", Sender = "", SenderId = "", Conversation = "", Text = "", Extra = "", Files = "", State = "", Store = "", File = "", Id = "", Email = "", Version = ""; }
        public List<Item> Items = new List<Item>();
        public Dictionary<string, string> Names = new Dictionary<string, string>(), Topics = new Dictionary<string, string>();
        public List<string> Problems;
        public int Records, OutsideFile, Partial;
        readonly Dictionary<string, bool> seen = new Dictionary<string, bool>(), ids = new Dictionary<string, bool>();

        public TeamsDb(string folder, string[] paths, string[] names)
        {
            LevelDb db = new LevelDb();
            for (int i = 0; i < paths.Length; i++) db.AddFile(names[i], File.ReadAllBytes(paths[i]));
            Problems = db.Problems;
            Dictionary<string, string> stores = new Dictionary<string, string>();
            List<KeyValuePair<string, LevelDb.Entry>> now = new List<KeyValuePair<string, LevelDb.Entry>>(), old = new List<KeyValuePair<string, LevelDb.Entry>>();
            Dictionary<LevelDb.Entry, string> state = new Dictionary<LevelDb.Entry, string>();
            foreach (List<LevelDb.Entry> l in db.Entries.Values)
            {
                l.Sort((x, y) => y.Seq.CompareTo(x.Seq));
                try
                {
                    byte[] k = l[0].Key; int p = 0; long d, s, ix; if (!Prefix(k, ref p, out d, out s, out ix)) continue;
                    if (d > 0 && s == 0 && ix == 0 && p < k.Length && k[p] == 50)
                    {
                        p++; ulong id = LevelDb.Var(k, ref p);
                        if (p < k.Length && k[p] == 0) foreach (LevelDb.Entry e in l) if (!e.Delete) { stores[d + "/" + id] = Encoding.BigEndianUnicode.GetString(e.Value); break; }
                    }
                    else if (d > 0 && s > 0 && ix == 1)
                        for (int i = 0; i < l.Count; i++)
                            if (!l[i].Delete) { state[l[i]] = i == 0 ? "Current" : l[0].Delete ? "Removed" : "Older version"; (i == 0 ? now : old).Add(new KeyValuePair<string, LevelDb.Entry>(d + "/" + s, l[i])); }
                }
                catch (IndexOutOfRangeException) { }
                catch (InvalidDataException) { }
            }
            foreach (List<KeyValuePair<string, LevelDb.Entry>> part in new List<KeyValuePair<string, LevelDb.Entry>>[] { now, old })
                foreach (KeyValuePair<string, LevelDb.Entry> r in part)
                {
                    string store; if (!stores.TryGetValue(r.Key, out store)) store = "store " + r.Key;
                    Records++;
                    object v; try { v = Decode(r.Value.Value); } catch (InvalidDataException) { Partial++; continue; } catch (IndexOutOfRangeException) { Partial++; continue; }
                    Dictionary<string, object> o = v as Dictionary<string, object>; if (o == null) continue;
                    Take(o, store, state[r.Value], r.Value.File);
                }
        }

        static bool Prefix(byte[] k, ref int p, out long d, out long s, out long ix)
        {
            d = s = ix = 0; if (k.Length < 4) return false;
            byte f = k[p++]; int a = (f >> 5) + 1, b = ((f >> 2) & 7) + 1, c = (f & 3) + 1;
            if (k.Length < 1 + a + b + c) return false;
            d = Int(k, ref p, a); s = Int(k, ref p, b); ix = Int(k, ref p, c); return true;
        }
        static long Int(byte[] k, ref int p, int n) { long v = 0; for (int i = 0; i < n; i++) v |= (long)k[p++] << (8 * i); return v; }

        object Decode(byte[] v)
        {
            int p = 0; LevelDb.Var(v, ref p);
            if (p + 2 < v.Length && v[p] == 0xFF && v[p + 1] == 0x11)
            {
                if (v[p + 2] == 1) { OutsideFile++; return null; }
                if (v[p + 2] == 2) { v = LevelDb.Snappy(v, p + 3); p = 0; }
            }
            bool whole; object o = V8Value.Read(v, p, out whole); if (!whole) Partial++;
            return o;
        }

        static object Get(Dictionary<string, object> d, params string[] names)
        {
            foreach (string n in names) { object x; if (d.TryGetValue(n, out x) && x != null && !(x is string && (string)x == "")) return x; }
            foreach (string n in names) foreach (KeyValuePair<string, object> k in d) if (k.Value != null && string.Equals(k.Key, n, StringComparison.OrdinalIgnoreCase)) return k.Value;
            return null;
        }
        static string Str(Dictionary<string, object> d, params string[] names) { return V8Value.Text(Get(d, names)); }

        public static string Time(object o)
        {
            string s = V8Value.Text(o); double ms; DateTime t;
            if (s == "") return "";
            if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out ms)) return ms > 1e11 && ms < 1e14 ? new DateTime(1970, 1, 1).AddMilliseconds(ms).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : "";
            return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t) && t.Year > 1990 ? t.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : "";
        }

        public static string Plain(string html)
        {
            if (html.IndexOf('<') < 0 && html.IndexOf('&') < 0) return html.Trim();
            string s = Regex.Replace(html, "<(br|/p|/div|/li|/tr)[^>]*>", "\n", RegexOptions.IgnoreCase);
            s = Regex.Replace(s, "<img[^>]*?alt=\"([^\"]*)\"[^>]*>", "$1", RegexOptions.IgnoreCase);
            s = System.Net.WebUtility.HtmlDecode(Regex.Replace(s, "<[^>]+>", ""));
            return Regex.Replace(Regex.Replace(s, "[ \\t\\u00A0]+", " "), "\\s*\\n\\s*", "\n").Trim();
        }

        void Take(Dictionary<string, object> o, string store, string state, string file)
        {
            string conv = Str(o, "conversationId"); object props;
            Dictionary<string, object> many = (Get(o, "messages") ?? Get(o, "messageMap")) as Dictionary<string, object>;
            if (many != null) { foreach (object m in many.Values) Message(m as Dictionary<string, object>, conv, store, state, file); return; }
            if (o.ContainsKey("content") && (Get(o, "messagetype", "messageType") != null)) { Message(o, conv, store, state, file); return; }
            string mri = Str(o, "mri");
            if (mri != "") { Person(o, store, state, file); return; }
            List<object> buddies = Get(o, "buddies") as List<object>;
            if (buddies != null) { foreach (object x in buddies) { Dictionary<string, object> q = x as Dictionary<string, object>; if (q != null && Str(q, "mri") != "") Person(q, store, state, file); } return; }
            Dictionary<string, object> tp = Get(o, "threadProperties") as Dictionary<string, object>;
            if (tp == null) return;
            string id = Str(o, "id"), topic = Str(tp, "topic", "topicThreadTopic", "spaceThreadTopic");
            if (topic != "" && !Topics.ContainsKey(id)) Topics[id] = Plain(topic);
            props = Get(tp, "meeting"); if (props == null) return;
            Put(new Item { Type = "Meeting", Id = id, Conversation = id, SenderId = Str(tp, "creator"), Time = Time(Get(tp, "createdat")), Text = Plain(topic), Extra = V8Value.Text(props), Store = store, State = state, File = file });
        }

        void Person(Dictionary<string, object> o, string store, string state, string file)
        {
            string mri = Str(o, "mri"), name = Str(o, "displayName"); if (name != "" && !Names.ContainsKey(mri)) Names[mri] = name;
            Put(new Item { Type = "Contact", Id = mri, SenderId = mri, Sender = name, Email = Str(o, "email", "userPrincipalName"), Text = Str(o, "jobTitle"), Store = store, State = state, File = file });
        }

        void Message(Dictionary<string, object> m, string conv, string store, string state, string file)
        {
            if (m == null) return;
            string mt = Str(m, "messagetype", "messageType"); if (mt == "" && Get(m, "content") == null) return;
            Dictionary<string, object> pr = Get(m, "properties") as Dictionary<string, object> ?? new Dictionary<string, object>();
            Item i = new Item { Type = "Message", MessageType = mt, Conversation = Str(m, "conversationId"), SenderId = Str(m, "creator"), Sender = Str(m, "imdisplayname", "imDisplayName", "fromDisplayNameInToken"), Store = store, State = state, File = file };
            int cut = i.SenderId.LastIndexOf('/'); if (cut > 0) i.SenderId = i.SenderId.Substring(cut + 1);
            if (i.Conversation == "") i.Conversation = conv;
            i.Id = Str(m, "id", "clientmessageid", "clientMessageId", "cachedDeduplicationKey", "dedupeKey"); i.Version = Str(m, "version");
            i.Time = Time(Get(m, "originalarrivaltime", "originalArrivalTime")); if (i.Time == "") i.Time = Time(Get(m, "composetime", "composeTime")); if (i.Time == "") i.Time = Time(Get(m, "clientArrivalTime"));
            object me = Get(m, "isFromMe", "isSentByCurrentUser"); if (me is bool) i.FromMe = (bool)me ? "Yes" : "No";
            string c = Str(m, "content"); i.Text = Plain(c);
            i.Edited = Time(Get(pr, "edittime")); i.Deleted = Time(Get(pr, "deletetime", "hardDeleteTime")); i.Files = Str(pr, "files");
            object call = Get(pr, "call-log"), act = Get(pr, "activity");
            if (call != null) { i.Type = "Call"; i.Extra = V8Value.Text(call); }
            else if (act != null) { i.Type = "Notification"; i.Extra = V8Value.Text(act); }
            else if (mt.StartsWith("ThreadActivity", StringComparison.OrdinalIgnoreCase) || mt.StartsWith("Event", StringComparison.OrdinalIgnoreCase) || mt.StartsWith("Control", StringComparison.OrdinalIgnoreCase)) { i.Type = "System event"; i.Text = Regex.Replace(System.Net.WebUtility.HtmlDecode(Regex.Replace(c, "<[^>]+>", " ")), "\\s+", " ").Trim(); }
            if (i.SenderId != "" && i.Sender != "" && !Names.ContainsKey(i.SenderId)) Names[i.SenderId] = i.Sender;
            Put(i);
        }

        void Put(Item i)
        {
            string who = i.Type + "\u0001" + i.Conversation + "\u0001" + i.SenderId + "\u0001" + i.Id, all = who + "\u0001" + i.Text + "\u0001" + i.Edited + "\u0001" + i.Deleted + "\u0001" + i.Email;
            if (seen.ContainsKey(all)) return; seen[all] = true;
            if (i.State == "Current") ids[who] = true;
            else if (ids.ContainsKey(who)) { if (i.Type != "Message" || i.Text == "") return; i.State = "Older version"; }
            else i.State = "Removed";
            Items.Add(i);
        }
    }
}
'@
    Esent = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Daleel
{
    public static class Esent
    {
        [StructLayout(LayoutKind.Sequential)]
        struct JET_COLUMNDEF { public uint cbStruct; public uint columnid; public uint coltyp; public ushort wCountry; public ushort langid; public ushort cp; public ushort wCollate; public uint cbMax; public uint grbit; }

        [DllImport("esent.dll", EntryPoint = "JetCreateInstanceA", CharSet = CharSet.Ansi)] static extern int JetCreateInstance(out IntPtr instance, string name);
        [DllImport("esent.dll", EntryPoint = "JetSetSystemParameterA", CharSet = CharSet.Ansi)] static extern int JetSetSystemParameter(ref IntPtr instance, IntPtr sesid, uint paramid, IntPtr lParam, string szParam);
        [DllImport("esent.dll")] static extern int JetInit(ref IntPtr instance);
        [DllImport("esent.dll", EntryPoint = "JetBeginSessionA", CharSet = CharSet.Ansi)] static extern int JetBeginSession(IntPtr instance, out IntPtr sesid, string user, string pass);
        [DllImport("esent.dll", EntryPoint = "JetAttachDatabaseA", CharSet = CharSet.Ansi)] static extern int JetAttachDatabase(IntPtr sesid, string file, uint grbit);
        [DllImport("esent.dll", EntryPoint = "JetOpenDatabaseA", CharSet = CharSet.Ansi)] static extern int JetOpenDatabase(IntPtr sesid, string file, string connect, out uint dbid, uint grbit);
        [DllImport("esent.dll", EntryPoint = "JetOpenTableA", CharSet = CharSet.Ansi)] static extern int JetOpenTable(IntPtr sesid, uint dbid, string table, IntPtr param, uint cbParam, uint grbit, out IntPtr tableid);
        [DllImport("esent.dll", EntryPoint = "JetGetColumnInfoA", CharSet = CharSet.Ansi)] static extern int JetGetColumnInfo(IntPtr sesid, uint dbid, string table, string column, ref JET_COLUMNDEF def, uint cbMax, uint infoLevel);
        [DllImport("esent.dll")] static extern int JetMove(IntPtr sesid, IntPtr tableid, int cRow, uint grbit);
        [DllImport("esent.dll")] static extern int JetRetrieveColumn(IntPtr sesid, IntPtr tableid, uint columnid, byte[] data, uint cbData, out uint cbActual, uint grbit, IntPtr retinfo);
        [DllImport("esent.dll")] static extern int JetCloseTable(IntPtr sesid, IntPtr tableid);
        [DllImport("esent.dll")] static extern int JetCloseDatabase(IntPtr sesid, uint dbid, uint grbit);
        [DllImport("esent.dll", EntryPoint = "JetDetachDatabaseA", CharSet = CharSet.Ansi)] static extern int JetDetachDatabase(IntPtr sesid, string file);
        [DllImport("esent.dll")] static extern int JetEndSession(IntPtr sesid, uint grbit);
        [DllImport("esent.dll")] static extern int JetTerm(IntPtr instance);

        static void Check(int err, string what) { if (err < 0) throw new Exception(what + " failed (JET error " + err + ")"); }

        public static int PageSize(string file)
        {
            using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                byte[] h = new byte[240]; fs.Read(h, 0, h.Length);
                if (BitConverter.ToUInt32(h, 4) != 0x89ABCDEF) throw new Exception("Not an ESE database");
                return BitConverter.ToInt32(h, 236);
            }
        }

        static object Convert(byte[] b, int len, uint coltyp, ushort cp)
        {
            switch (coltyp)
            {
                case 1: return b[0] != 0;
                case 2: return b[0];
                case 3: return BitConverter.ToInt16(b, 0);
                case 4: return BitConverter.ToInt32(b, 0);
                case 5: case 15: return BitConverter.ToInt64(b, 0);
                case 6: return BitConverter.ToSingle(b, 0);
                case 7: return BitConverter.ToDouble(b, 0);
                case 8: try { return DateTime.FromOADate(BitConverter.ToDouble(b, 0)).ToString("yyyy-MM-dd HH:mm:ss"); } catch { return ""; }
                case 10: case 12: return cp == 1200 ? Encoding.Unicode.GetString(b, 0, len).TrimEnd('\0') : Encoding.Default.GetString(b, 0, len).TrimEnd('\0');
                case 14: return BitConverter.ToUInt32(b, 0);
                case 16: { byte[] g = new byte[16]; Buffer.BlockCopy(b, 0, g, 0, 16); return new Guid(g).ToString(); }
                case 17: return BitConverter.ToUInt16(b, 0);
                default: { byte[] r = new byte[len]; Buffer.BlockCopy(b, 0, r, 0, len); return r; }
            }
        }

        public static Dictionary<string, List<Dictionary<string, object>>> ReadTables(string file, string tempDir, Dictionary<string, string[]> tables)
        {
            Dictionary<string, List<Dictionary<string, object>>> result = new Dictionary<string, List<Dictionary<string, object>>>();
            IntPtr zero = IntPtr.Zero;
            JetSetSystemParameter(ref zero, IntPtr.Zero, 64, (IntPtr)PageSize(file), null);
            IntPtr inst; Check(JetCreateInstance(out inst, "Daleel" + Guid.NewGuid().ToString("N").Substring(0, 6)), "JetCreateInstance");
            string td = tempDir.TrimEnd('\\') + "\\";
            JetSetSystemParameter(ref inst, IntPtr.Zero, 34, IntPtr.Zero, "Off");
            JetSetSystemParameter(ref inst, IntPtr.Zero, 1, IntPtr.Zero, td);
            JetSetSystemParameter(ref inst, IntPtr.Zero, 2, IntPtr.Zero, td);
            JetSetSystemParameter(ref inst, IntPtr.Zero, 0, IntPtr.Zero, td);
            JetSetSystemParameter(ref inst, IntPtr.Zero, 45, IntPtr.Zero, null);
            IntPtr ses = IntPtr.Zero; uint dbid = 0;
            try
            {
                Check(JetInit(ref inst), "JetInit");
                Check(JetBeginSession(inst, out ses, "", ""), "JetBeginSession");
                Check(JetAttachDatabase(ses, file, 1), "JetAttachDatabase");
                Check(JetOpenDatabase(ses, file, null, out dbid, 1), "JetOpenDatabase");
                foreach (KeyValuePair<string, string[]> t in tables)
                {
                    List<Dictionary<string, object>> rows = new List<Dictionary<string, object>>();
                    result[t.Key] = rows;
                    IntPtr tid;
                    if (JetOpenTable(ses, dbid, t.Key, IntPtr.Zero, 0, 4, out tid) < 0) continue;
                    List<string> names = new List<string>(); List<JET_COLUMNDEF> defs = new List<JET_COLUMNDEF>();
                    foreach (string c in t.Value)
                    {
                        JET_COLUMNDEF d = new JET_COLUMNDEF(); d.cbStruct = (uint)Marshal.SizeOf(typeof(JET_COLUMNDEF));
                        if (JetGetColumnInfo(ses, dbid, t.Key, c, ref d, d.cbStruct, 0) >= 0) { names.Add(c); defs.Add(d); }
                    }
                    byte[] buf = new byte[65536];
                    int err = JetMove(ses, tid, unchecked((int)0x80000000), 0);
                    while (err >= 0)
                    {
                        Dictionary<string, object> row = new Dictionary<string, object>();
                        for (int i = 0; i < names.Count; i++)
                        {
                            uint got;
                            int e = JetRetrieveColumn(ses, tid, defs[i].columnid, buf, (uint)buf.Length, out got, 0, IntPtr.Zero);
                            if (e == 1006) { buf = new byte[got + 16]; e = JetRetrieveColumn(ses, tid, defs[i].columnid, buf, (uint)buf.Length, out got, 0, IntPtr.Zero); }
                            row[names[i]] = (e < 0 || e == 1004 || got == 0) ? null : Convert(buf, (int)got, defs[i].coltyp, defs[i].cp);
                        }
                        rows.Add(row);
                        err = JetMove(ses, tid, 1, 0);
                    }
                    JetCloseTable(ses, tid);
                }
            }
            finally
            {
                if (dbid != 0) JetCloseDatabase(ses, dbid, 0);
                if (ses != IntPtr.Zero) { JetDetachDatabase(ses, file); JetEndSession(ses, 0); }
                JetTerm(inst);
            }
            return result;
        }
    }
}
'@
}

function Use-KCs {
    param([string]$Name)
    $t = @{ Ntfs = 'Daleel.Ntfs'; Sqlite = 'Daleel.SqliteDb'; LevelDb = 'Daleel.LevelDb'; Esent = 'Daleel.Esent' }[$Name]
    if ($t -as [type]) { return $true }
    try { Add-Type -TypeDefinition $script:CsSource[$Name] -ErrorAction Stop; return $true }
    catch { $script:CsError = "$Name : $($_.Exception.Message)"; return $false }
}

function Test-KTyped {
    param($Rows)
    $f = $null; foreach ($x in $Rows) { $f = $x; break }
    return ($null -ne $f -and $f.GetType().Namespace -eq 'Daleel')
}

function Get-KNtfsSource {
    $r = $script:Ctx.Root
    $o = @{ Letter = $null; Mft = $null; J = $null; Prefix = $r }
    if ($script:Ctx.Mode -eq 'Live') { $o.Letter = $env:SystemDrive; $o.Prefix = $env:SystemDrive; return $o }
    if ($r -match '^[A-Za-z]:$') { $o.Letter = $r }
    foreach ($c in "$r\`$MFT") { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $c) { $o.Mft = $c } }
    foreach ($c in "$r\`$Extend\`$J", "$r\`$Extend\`$UsnJrnl%3A`$J", "$r\`$Extend\`$UsnJrnl_`$J", "$r\`$J") { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $c) { $o.J = $c; break } }
    return $o
}

function Get-KMFT {
    if (-not (Use-KCs 'Ntfs')) { Write-K "NTFS parser not available: $script:CsError" Err; return , @() }
    $src = Get-KNtfsSource
    $list = $null
    if ($src.Letter) { try { $list = [Daleel.Ntfs]::ParseMftVolume($src.Letter) } catch { Write-K "Raw volume read failed: $($_.Exception.Message)" Warn } }
    if (-not $list -and $src.Mft) { $list = [Daleel.Ntfs]::ParseMftFile($src.Mft, $src.Prefix) }
    if (-not $list) { Write-K '$MFT not readable (needs Administrator on a live/mounted volume, or a $MFT file in the triage folder)' Warn; return , @() }
    Write-K "  `$MFT: $($list.Count) records" Info
    return , $list.ToArray()
}

function Get-KUsnJrnl {
    if (-not (Use-KCs 'Ntfs')) { Write-K "NTFS parser not available: $script:CsError" Err; return , @() }
    $src = Get-KNtfsSource
    if ([Daleel.Ntfs]::LastPaths.Count -eq 0) {
        Write-K '  reading $MFT for path resolution ...' Info
        try { if ($src.Letter) { [void][Daleel.Ntfs]::ParseMftVolume($src.Letter) } elseif ($src.Mft) { [void][Daleel.Ntfs]::ParseMftFile($src.Mft, $src.Prefix) } } catch {}
    }
    $list = $null
    if ($src.Letter) { try { $list = [Daleel.Ntfs]::ParseUsnVolume($src.Letter) } catch { Write-K "USN journal read failed: $($_.Exception.Message)" Warn } }
    if (-not $list -and $src.J) { $list = [Daleel.Ntfs]::ParseUsnFile($src.J) }
    if (-not $list) { Write-K '$UsnJrnl not readable' Warn; return , @() }
    [Daleel.Ntfs]::ResolveUsnPaths($list, $src.Prefix)
    Write-K "  `$UsnJrnl: $($list.Count) records" Info
    return , $list.ToArray()
}

function ConvertFrom-KChromeTime { param($V) try { $l = [long]$V; if ($l -le 0) { return '' }; return [datetime]::FromFileTimeUtc($l * 10).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' } }
function ConvertFrom-KUnixUs { param($V) try { $l = [long]$V; if ($l -le 0) { return '' }; return $script:Epoch.AddTicks($l * 10).ToString('yyyy-MM-dd HH:mm:ss') } catch { return '' } }

function Open-KSqlite {
    param([string]$Path)
    if (-not (Use-KCs 'Sqlite')) { Write-K "SQLite reader not available: $script:CsError" Err; return $null }
    $copy = Copy-KLockedFile $Path
    if (-not $copy) { Write-K "Cannot read $Path (locked?)" Warn; return $null }
    $walBytes = $null
    if (Test-Path -ErrorAction SilentlyContinue -LiteralPath "$Path-wal") { $wc = Copy-KLockedFile "$Path-wal"; if ($wc) { $walBytes = [IO.File]::ReadAllBytes($wc) } }
    try { return [Daleel.SqliteDb]::new([IO.File]::ReadAllBytes($copy), $walBytes) } catch { Write-K "SQLite open failed for $Path : $($_.Exception.Message)" Warn; return $null }
}

$script:ChromeTransition = @{ 0 = 'Link'; 1 = 'Typed'; 2 = 'AutoBookmark'; 3 = 'AutoSubframe'; 4 = 'ManualSubframe'; 5 = 'Generated'; 6 = 'AutoToplevel'; 7 = 'FormSubmit'; 8 = 'Reload'; 9 = 'Keyword'; 10 = 'KeywordGenerated' }
$script:FirefoxVisit = @{ 1 = 'Link'; 2 = 'Typed'; 3 = 'Bookmark'; 4 = 'Embed'; 5 = 'Redirect (permanent)'; 6 = 'Redirect (temporary)'; 7 = 'Download'; 8 = 'Framed link'; 9 = 'Reload' }

function Convert-KBrowserDb {
    param([string]$Path, [string]$Browser, [string]$BrowserProfile, [string]$User)
    $db = Open-KSqlite $Path; if (-not $db) { return }
    $tables = @($db.Tables())
    $mk = { param($type, $time, $url, $title, $count, $detail, $dl, $bytes)
        if ($time) { Add-Timeline $time "Browser:$Browser" $type $(if ($dl) { "$dl <- $url" } else { $url }) $User $title }
        [pscustomobject]@{ Browser = $Browser; Profile = $BrowserProfile; User = $User; Type = $type; TimeUTC = $time; URL = $url; Title = $title
            VisitCount = $count; Detail = $detail; DownloadPath = $dl; Bytes = $bytes; WalUsed = $db.WalApplied; SourceDB = $Path } }
    if ($tables -contains 'urls') {
        $urls = @{}; foreach ($u in $db.Query('urls')) { $urls[[long]$u['id']] = $u }
        foreach ($v in $db.Query('visits')) {
            $u = $urls[[long]$v['url']]; if (-not $u) { continue }
            $tr = [long]$v['transition'] -band 0xFF
            & $mk 'Visit' (ConvertFrom-KChromeTime $v['visit_time']) "$($u['url'])" "$($u['title'])" $u['visit_count'] $script:ChromeTransition[[int]$tr] '' ''
        }
        if ($tables -contains 'downloads') {
            $chain = @{}; if ($tables -contains 'downloads_url_chains') { foreach ($c in $db.Query('downloads_url_chains')) { $chain[[long]$c['id']] = "$($c['url'])" } }
            foreach ($d in $db.Query('downloads')) {
                $src = if ($chain.ContainsKey([long]$d['id'])) { $chain[[long]$d['id']] } else { "$($d['tab_url'])" }
                & $mk 'Download' (ConvertFrom-KChromeTime $d['start_time']) $src "$($d['mime_type'])" '' "From page: $($d['tab_url']) | End: $(ConvertFrom-KChromeTime $d['end_time']) | Opened: $($d['opened'])" "$($d['target_path'])" $d['total_bytes']
            }
        }
    } elseif ($tables -contains 'moz_places') {
        $pl = @{}; foreach ($p in $db.Query('moz_places')) { $pl[[long]$p['id']] = $p }
        foreach ($v in $db.Query('moz_historyvisits')) {
            $p = $pl[[long]$v['place_id']]; if (-not $p) { continue }
            & $mk 'Visit' (ConvertFrom-KUnixUs $v['visit_date']) "$($p['url'])" "$($p['title'])" $p['visit_count'] $script:FirefoxVisit[[int]$v['visit_type']] '' ''
        }
        if ($tables -contains 'moz_annos') {
            $attr = @{}; foreach ($a in $db.Query('moz_anno_attributes')) { $attr[[long]$a['id']] = "$($a['name'])" }
            foreach ($a in $db.Query('moz_annos')) {
                if ($attr[[long]$a['anno_attribute_id']] -ne 'downloads/destinationFileURI') { continue }
                $p = $pl[[long]$a['place_id']]
                $dest = [uri]::UnescapeDataString(("$($a['content'])" -replace '^file:///', '')) -replace '/', '\'
                & $mk 'Download' (ConvertFrom-KUnixUs $a['dateAdded']) "$(if ($p) { $p['url'] })" '' '' '' $dest ''
            }
        }
    }
}

function Get-KBrowserHistory {
    $chromium = @(@('Chrome', 'AppData\Local\Google\Chrome\User Data'), @('Edge', 'AppData\Local\Microsoft\Edge\User Data'), @('Brave', 'AppData\Local\BraveSoftware\Brave-Browser\User Data'), @('Opera', 'AppData\Roaming\Opera Software'))
    foreach ($u in Get-UserProfileDirs) {
        foreach ($c in $chromium) {
            $base = Join-Path $u.FullName $c[1]
            Get-ChildItem -LiteralPath $base -Filter History -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Convert-KBrowserDb $_.FullName $c[0] $_.Directory.Name $u.Name
            }
        }
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $f = Join-Path $_.FullName 'places.sqlite'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f) { Convert-KBrowserDb $f 'Firefox' $_.Name $u.Name }
        }
    }
}

$script:ActivityTypes = @{ 2 = 'Notification'; 5 = 'Opened'; 6 = 'In use'; 10 = 'Clipboard'; 16 = 'Copy or paste' }

function Get-KJsonProp {
    param($O, [string[]]$Names)
    if ($null -eq $O -or $O -isnot [psobject]) { return '' }
    foreach ($n in $Names) { $p = $O.PSObject.Properties[$n]; if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { return "$($p.Value)" } }
    return ''
}

function ConvertFrom-KJsonSafe {
    param($V)
    if ($V -is [byte[]]) { $V = [Text.Encoding]::UTF8.GetString($V) }
    $V = "$V".Trim([char]0, ' ')
    if ($V -notmatch '^[\{\[]') { return $null }
    try { return (ConvertFrom-Json -InputObject $V -ErrorAction Stop) } catch { return $null }
}

function Resolve-KFolderGuid {
    param([string]$P)
    if ($P -match '^\{([0-9A-Fa-f-]{36})\}(.*)$') { $rest = $Matches[2]; $g = $Matches[1].ToUpper(); foreach ($k in $script:TimelineFolders.Keys) { if ($k -eq $g) { return $script:TimelineFolders[$k] + $rest } } }
    return $P
}
$script:TimelineFolders = @{
    '6D809377-6AF0-444B-8957-A3773F02200E' = 'Program Files'; '7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E' = 'Program Files (x86)'
    '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7' = 'Windows\System32'; 'D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27' = 'Windows\SysWOW64'; 'F38BF404-1D43-42F2-9305-67DE0B28FC23' = 'Windows'
}

function Convert-KActivitiesCache {
    param([string]$Path, [string]$User)
    $db = Open-KSqlite $Path; if (-not $db) { return }
    if (@($db.Tables()) -notcontains 'Activity') { Write-K "WindowsTimeline: $Path has no Activity table" Warn; return }
    $id = { param($v) if ($v -is [byte[]]) { [BitConverter]::ToString($v) } else { "$v" } }
    $seen = @{}
    foreach ($table in 'Activity', 'ActivityOperation') {
        if (@($db.Tables()) -notcontains $table) { continue }
        foreach ($r in $db.Query($table)) {
            $key = & $id $r['Id']
            if ($table -eq 'Activity') { $seen[$key] = $true } elseif ($seen.ContainsKey($key)) { continue }
            $apps = @(ConvertFrom-KJsonSafe $r['AppId'] | ForEach-Object { $_ })
            $app = ''; $alt = ''
            foreach ($pf in 'x_exe_path', 'windows_win32', 'windows_universal', 'packageId') {
                foreach ($a in $apps) { if ((Get-KJsonProp $a 'platform') -eq $pf) { $n = Get-KJsonProp $a 'application'; if ($n) { if (-not $app) { $app = $n } elseif (-not $alt -and $n -ne $app) { $alt = $n } } } }
            }
            $app = Resolve-KFolderGuid $app; $alt = Resolve-KFolderGuid $alt
            $j = ConvertFrom-KJsonSafe $r['Payload']
            $uri = Get-KJsonProp $j 'contentUri'
            if ($uri) { try { $uri = [uri]::UnescapeDataString($uri) } catch {} ; $uri = [regex]::Replace($uri, '\{[0-9A-Fa-f-]{36}\}', { param($m) Resolve-KFolderGuid $m.Value }) }
            $clip = @(foreach ($c in @(ConvertFrom-KJsonSafe $r['ClipboardPayload'] | ForEach-Object { $_ })) {
                $b64 = Get-KJsonProp $c 'content'; $fmt = Get-KJsonProp $c 'formatName'
                if ($b64 -and (-not $fmt -or $fmt -match 'text')) { try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)).TrimEnd([char]0) } catch {} }
            }) -join ' | '
            $type = "$($r['ActivityType'])"
            $name = if ($type -match '^\d+$' -and $script:ActivityTypes.ContainsKey([int]$type)) { $script:ActivityTypes[[int]$type] } else { "Type $type" }
            $start = ConvertFrom-KUnixSeconds $r['StartTime']; $end = ConvertFrom-KUnixSeconds $r['EndTime']
            $text = Get-KJsonProp $j 'displayText'; $shown = Get-KJsonProp $j 'appDisplayName'
            $secs = Get-KJsonProp $j 'activeDurationSeconds'
            $what = if ($uri) { $uri } elseif ($text) { $text } else { $app }
            Add-Timeline $start 'WindowsTimeline' $name $what $User $(if ($secs) { "$app, active for $secs s" } else { $app })
            [pscustomobject]@{
                StartTimeUTC = $start; EndTimeUTC = $end; User = $User; Activity = $name; Application = $app; DisplayText = $text; AppName = $shown
                Description = (Get-KJsonProp $j 'description'); Content = $uri; ActiveSeconds = $secs; ClipboardText = $clip
                UserTimeZone = (Get-KJsonProp $j 'userTimezone'); DevicePlatform = (Get-KJsonProp $j 'devicePlatform'); DeviceId = "$($r['PlatformDeviceId'])"
                LastModifiedUTC = (ConvertFrom-KUnixSeconds $r['LastModifiedTime']); ExpiresUTC = (ConvertFrom-KUnixSeconds $r['ExpirationTime'])
                OtherAppId = $alt; Table = $table; WalUsed = $db.WalApplied; SourceDB = $Path
            }
        }
    }
}

function Get-KWindowsTimeline {
    foreach ($u in Get-UserProfileDirs) {
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\ConnectedDevicesPlatform') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $f = Join-Path $_.FullName 'ActivitiesCache.db'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f) { Convert-KActivitiesCache $f $u.Name }
        }
    }
}

function Convert-KTeamsFolder {
    param([string]$Folder, [string]$User)
    if (-not (Use-KCs 'LevelDb')) { Write-K "Teams reader not available: $script:CsError" Err; return }
    $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ldb', '.sst', '.log' })
    $paths = @(); $names = @()
    foreach ($f in $files) {
        if ($f.Length -gt 512MB) { Write-K "Teams: $($f.FullName) is too large to read ($([int]($f.Length / 1MB)) MB)" Warn; continue }
        $c = Copy-KLockedFile $f.FullName
        if ($c) { $paths += $c; $names += $f.Name } else { Write-K "Teams: cannot read $($f.FullName) (locked?)" Warn }
    }
    if ($paths.Count -eq 0) { return }
    try { $db = New-Object Daleel.TeamsDb($Folder, [string[]]$paths, [string[]]$names) } catch { Write-K "Teams: $Folder could not be read: $($_.Exception.Message)" Warn; return }
    foreach ($p in ($db.Problems | Select-Object -Unique -First 5)) { Write-K "Teams: $p" Warn }
    if ($db.Partial) { Write-K "Teams: $($db.Partial) of $($db.Records) records could only be read in part" Warn }
    if ($db.OutsideFile) { Write-K "Teams: $($db.OutsideFile) large records are stored in the separate .blob folder and were not read" Warn }
    foreach ($i in $db.Items) {
        $who = if ($i.Sender) { $i.Sender } elseif ($i.SenderId -and $db.Names.ContainsKey($i.SenderId)) { $db.Names[$i.SenderId] } else { '' }
        $topic = if ($i.Conversation -and $db.Topics.ContainsKey($i.Conversation)) { $db.Topics[$i.Conversation] } else { '' }
        $x = ConvertFrom-KJsonSafe $i.Extra; $detail = ''
        if ($i.Type -eq 'Call' -and $x) {
            $detail = @(foreach ($n in 'callDirection', 'callState', 'callType', 'startTime', 'connectTime', 'endTime') { $v = $x.PSObject.Properties[$n]; if ($v -and "$($v.Value)") { $t = if ($n -like '*Time') { [Daleel.TeamsDb]::Time($(if ($v.Value -is [datetime]) { $v.Value.ToUniversalTime().ToString('o') } else { "$($v.Value)" })) } else { "$($v.Value)" }; if ($t) { "$n=$t" } } }) -join '; '
            $sides = @(foreach ($n in 'originatorParticipant', 'targetParticipant') { $s = $x.PSObject.Properties[$n]; if ($s) { $d = Get-KJsonProp $s.Value 'displayName'; if (-not $d) { $d = Get-KJsonProp $s.Value 'id'; if ($db.Names.ContainsKey($d)) { $d = $db.Names[$d] } }; $d } }) -ne ''
            if ($sides) { $detail += "; participants=$($sides -join ' -> ')" }
        }
        elseif ($i.Type -eq 'Notification' -and $x) { $detail = @(foreach ($n in 'activityType', 'activitySubtype', 'sourceUserImDisplayName', 'messagePreview') { $v = Get-KJsonProp $x $n; if ($v) { "$n=$v" } }) -join '; ' }
        elseif ($i.Type -eq 'Meeting' -and $x) { if (-not $i.Text) { $i.Text = Get-KJsonProp $x 'subject' }; $detail = @(foreach ($n in 'startTime', 'endTime') { $v = $x.PSObject.Properties[$n]; if ($v -and $v.Value) { $t = [Daleel.TeamsDb]::Time($(if ($v.Value -is [datetime]) { $v.Value.ToUniversalTime().ToString('o') } else { "$($v.Value)" })); if ($t) { "$n=$t" } } }) -join '; ' }
        $att = @(foreach ($a in @(ConvertFrom-KJsonSafe $i.Files | ForEach-Object { $_ })) { $n = Get-KJsonProp $a 'fileName', 'title'; $l = Get-KJsonProp $a 'objectUrl'; if ($n -or $l) { ("$n $(if ($l) { "<$l>" })").Trim() } }) -join ' | '
        if ($i.Type -ne 'Contact') { Add-Timeline $i.Time 'Teams' $(if ($i.State -eq 'Current') { $i.Type } else { "$($i.Type) ($($i.State.ToLower()))" }) $(if ($i.Text) { $i.Text } elseif ($detail) { $detail } else { $i.MessageType }) $User $(if ($who) { "From: $who" } else { $i.SenderId }) }
        [pscustomobject]@{
            TimeUTC = $i.Time; User = $User; Type = $i.Type; SentByUser = $i.FromMe; Sender = $who; Text = $i.Text; Attachments = $att; Detail = $detail; Conversation = $topic
            State = $i.State; EditedUTC = $i.Edited; DeletedUTC = $i.Deleted; Email = $i.Email; SenderId = $i.SenderId; ConversationId = $i.Conversation
            MessageType = $i.MessageType; MessageId = $i.Id; Store = $i.Store; SourceFile = $i.File; SourceFolder = $Folder
        }
    }
}

function Get-KTeams {
    foreach ($u in Get-UserProfileDirs) {
        $bases = @((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Teams'), (Join-Path $u.FullName 'AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView'))
        if ($script:Ctx.Mode -eq 'Image') { $bases += Join-Path $u.FullName '_Teams' }
        foreach ($b in $bases) {
            $dirs = @($b) + @(Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            foreach ($d in $dirs) {
                Get-ChildItem -LiteralPath (Join-Path $d 'IndexedDB') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^https_teams\..*\.leveldb$' } | ForEach-Object { Convert-KTeamsFolder $_.FullName $u.Name }
            }
        }
    }
}

function New-KOutlookRow {
    param([string]$Type, [string]$User, [string]$Name, [string]$Path, [string]$Detail = '', $File = $null, [string]$KeyTime = '', [string]$Hash = '')
    [pscustomobject]@{ Type = $Type; User = $User; Name = $Name; Path = $Path; Detail = $Detail; SizeBytes = $(if ($File) { $File.Length } else { '' })
        CreatedUTC = $(if ($File) { Format-UTC $File.CreationTime } else { '' }); ModifiedUTC = $(if ($File) { Format-UTC $File.LastWriteTime } else { '' }); KeyLastWriteUTC = $KeyTime; SHA256 = $Hash }
}

function Convert-KMailStore {
    param([IO.FileInfo]$F, [string]$User)
    $d = 'Header could not be read (the file may be locked)'
    try {
        $b = New-Object byte[] 520
        $s = New-Object IO.FileStream($F.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        try { $n = $s.Read($b, 0, 520) } finally { $s.Close() }
        if ($n -lt 520 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne '!BDN') { $d = 'Not a valid Outlook data file' }
        else {
            $ver = [BitConverter]::ToUInt16($b, 10); $ansi = $ver -lt 23
            $enc = $b[$(if ($ansi) { 461 } else { 513 })]
            $kind = switch ([Text.Encoding]::ASCII.GetString($b, 8, 2)) { 'SM' { 'PST (personal folders)' } 'SO' { 'OST (offline copy of a mailbox)' } default { 'Outlook data file' } }
            $d = "$kind, $(if ($ansi) { 'old ANSI format' } else { 'Unicode format' }), $(switch ($enc) { 0 { 'content not encoded' } 1 { 'content encoded (compressible)' } 2 { 'content encoded (high)' } 16 { 'content protected (Windows Information Protection)' } default { "encoding $enc" } })"
        }
    } catch {}
    Add-Timeline (Format-UTC $F.CreationTime) 'Outlook' 'Mail store created' $F.FullName $User
    New-KOutlookRow 'Mail store' $User $F.Name $F.FullName $d $F
}

function Convert-KOutlookTemp {
    param([IO.FileInfo]$F, [string]$User)
    Add-Timeline (Format-UTC $F.CreationTime) 'Outlook' 'Attachment opened or previewed' $F.Name $User $F.FullName
    New-KOutlookRow 'Opened attachment' $User $F.Name $F.FullName 'Saved by Outlook when the attachment was opened or previewed' $F '' (Get-FileHashSafe $F.FullName)
}

function Get-KOutlookRegistry {
    $txt = { param($v) if ($v -is [byte[]]) { [Text.Encoding]::Unicode.GetString($v).TrimEnd([char]0) } else { "$v" } }
    foreach ($h in $script:Ctx.UserHives) {
        $roots = @("$($h.Root)\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles")
        foreach ($ver in @(Get-ChildItem "$($h.Root)\Software\Microsoft\Office" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+\.\d+$' } | ForEach-Object { $_.PSChildName })) {
            $o = "$($h.Root)\Software\Microsoft\Office\$ver\Outlook"; $roots += "$o\Profiles"
            foreach ($c in 'Search\Catalog', 'Catalog') {
                $k = Get-Item "$o\$c" -ErrorAction SilentlyContinue
                if ($k) { foreach ($n in $k.GetValueNames()) { if ($n -match '\.(ost|pst|nst)$') { New-KOutlookRow 'Mail store used' $h.User (($n -split '\\')[-1]) $n "Listed in Outlook $ver $c" $null (Format-UTC (Get-KKeyTime $k)) } }; $k.Close() }
            }
            $k = Get-Item "$o\Security" -ErrorAction SilentlyContinue
            if ($k) { $t = "$($k.GetValue('OutlookSecureTempFolder'))"; if ($t) { New-KOutlookRow 'Attachment folder' $h.User '' $t "Where Outlook $ver saves opened attachments" $null (Format-UTC (Get-KKeyTime $k)) }; $k.Close() }
            foreach ($k in @(Get-ChildItem "$o\WebView" -ErrorAction SilentlyContinue)) {
                $url = "$($k.GetValue('URL'))"; $lw = Format-UTC (Get-KKeyTime $k)
                if ($url) { Add-Timeline $lw 'Outlook' 'Folder home page set' $url $h.User $k.PSChildName; New-KOutlookRow 'Folder home page' $h.User $k.PSChildName $url 'This page opens with the folder and has been abused to run code' $null $lw }
                $k.Close()
            }
        }
        foreach ($r in $roots) {
            foreach ($prof in @(Get-ChildItem $r -ErrorAction SilentlyContinue)) {
                foreach ($k in @(Get-ChildItem "$($prof.PSPath)\9375CFF0413111d3B88A00104B2A6676" -ErrorAction SilentlyContinue)) {
                    $name = & $txt $k.GetValue('Account Name'); $mail = & $txt $k.GetValue('Email')
                    if ($name -match '@' -or $mail) {
                        $srv = @(foreach ($n in 'IMAP Server', 'POP3 Server', 'SMTP Server', 'IMAP User', 'POP3 User', 'Display Name') { $v = & $txt $k.GetValue($n); if ($v) { "$n=$v" } }) -join '; '
                        New-KOutlookRow 'Account' $h.User $(if ($mail) { $mail } else { $name }) '' ("Profile: $($prof.PSChildName)$(if ($srv) { "; $srv" })") $null (Format-UTC (Get-KKeyTime $k))
                    }
                    $k.Close()
                }
                $prof.Close()
            }
        }
    }
}

function Get-KOutlook {
    Get-KOutlookRegistry
    foreach ($u in Get-UserProfileDirs) {
        foreach ($d in 'AppData\Local\Microsoft\Outlook', 'Documents\Outlook Files', 'Documents', 'Desktop', 'Downloads') {
            Get-ChildItem -LiteralPath (Join-Path $u.FullName $d) -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ost', '.pst', '.nst' } | ForEach-Object { Convert-KMailStore $_ $u.Name }
        }
        foreach ($d in 'AppData\Local\Microsoft\Windows\INetCache\Content.Outlook', 'AppData\Local\Microsoft\Windows\Temporary Internet Files\Content.Outlook', 'AppData\Local\Microsoft\Olk\Attachments') {
            Get-ChildItem -LiteralPath (Join-Path $u.FullName $d) -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Convert-KOutlookTemp $_ $u.Name }
        }
    }
}

function Convert-KSrumFile {
    param([string]$Path)
    if (-not (Use-KCs 'Esent')) { Write-K "ESE reader not available: $script:CsError" Err; return }
    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $Path)) { return }
    if (-not $script:TempDir) { $script:TempDir = Join-Path $env:TEMP ('Daleel_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    $work = Join-Path $script:TempDir ('srum_' + [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $work -Force | Out-Null
    $dir = Split-Path $Path
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq (Split-Path $Path -Leaf) -or $_.Name -like 'SRU*.log' -or $_.Name -like 'SRU*.chk' -or $_.Name -like '*.jrs' })) {
        $c = Copy-KLockedFile $f.FullName
        if ($c) { Move-Item -LiteralPath $c -Destination (Join-Path $work $f.Name) -Force }
    }
    $db = Join-Path $work (Split-Path $Path -Leaf)
    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $db)) { Write-K 'SRUDB.dat could not be copied' Warn; return }
    $state = (& esentutl.exe /mh $db 2>&1 | Out-String)
    if ($state -match 'Dirty Shutdown') {
        Write-K '  SRUDB.dat is in dirty state - replaying its logs on the copy (esentutl /r)' Info
        Push-Location $work; & esentutl.exe /r sru /i 2>&1 | Out-Null; Pop-Location
    }
    $want = New-Object 'System.Collections.Generic.Dictionary[string,string[]]'
    $want['SruDbIdMapTable'] = [string[]]('IdType', 'IdIndex', 'IdBlob')
    $want['{973F5D5C-1D90-4944-BE8E-24B94231A174}'] = [string[]]('TimeStamp', 'AppId', 'UserId', 'InterfaceLuid', 'L2ProfileId', 'BytesSent', 'BytesRecvd')
    $want['{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}'] = [string[]]('TimeStamp', 'AppId', 'UserId', 'ForegroundCycleTime', 'BackgroundCycleTime', 'FaceTime', 'ForegroundBytesRead', 'ForegroundBytesWritten', 'BackgroundBytesRead', 'BackgroundBytesWritten')
    try { $res = [Daleel.Esent]::ReadTables($db, $work, $want) }
    catch { Write-K "SRUM read failed: $($_.Exception.Message). If the error is -550 (dirty), run 'esentutl /p' on a COPY of SRUDB.dat and give Daleel that copy." Warn; return }
    $ids = @{}
    foreach ($r in $res['SruDbIdMapTable']) {
        $b = $r['IdBlob']; $name = ''
        if ($b -is [byte[]]) {
            if ([int]$r['IdType'] -eq 3) { try { $name = Resolve-KSid ((New-Object Security.Principal.SecurityIdentifier($b, 0)).Value) } catch {} }
            else { $name = [Text.Encoding]::Unicode.GetString($b).TrimEnd([char]0) }
        }
        $ids[[long]$r['IdIndex']] = $name
    }
    $ifType = @{ 6 = 'Ethernet'; 71 = 'Wi-Fi'; 243 = 'Mobile broadband'; 244 = 'Mobile broadband'; 131 = 'Tunnel/VPN'; 24 = 'Loopback' }
    foreach ($r in $res['{973F5D5C-1D90-4944-BE8E-24B94231A174}']) {
        $app = $ids[[long]$r['AppId']]; $usr = $ids[[long]$r['UserId']]
        $luid = 0L; try { $luid = [long]$r['InterfaceLuid'] } catch {}
        Add-Timeline "$($r['TimeStamp'])" 'SRUM' 'Network usage' "$app sent=$($r['BytesSent']) recv=$($r['BytesRecvd'])" $usr
        [pscustomobject]@{ Table = 'NetworkUsage'; TimeUTC = "$($r['TimeStamp'])"; App = $app; User = $usr; BytesSent = $r['BytesSent']; BytesRecvd = $r['BytesRecvd']
            Interface = $ifType[[int](($luid -shr 48) -band 0xFFFF)]; ForegroundCycleTime = ''; BackgroundCycleTime = ''; ForegroundBytesRead = ''; ForegroundBytesWritten = ''; BackgroundBytesRead = ''; BackgroundBytesWritten = '' }
    }
    foreach ($r in $res['{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}']) {
        [pscustomobject]@{ Table = 'AppResourceUsage'; TimeUTC = "$($r['TimeStamp'])"; App = $ids[[long]$r['AppId']]; User = $ids[[long]$r['UserId']]; BytesSent = ''; BytesRecvd = ''; Interface = ''
            ForegroundCycleTime = $r['ForegroundCycleTime']; BackgroundCycleTime = $r['BackgroundCycleTime']; ForegroundBytesRead = $r['ForegroundBytesRead']; ForegroundBytesWritten = $r['ForegroundBytesWritten']
            BackgroundBytesRead = $r['BackgroundBytesRead']; BackgroundBytesWritten = $r['BackgroundBytesWritten'] }
    }
}

function Get-KSRUM { Convert-KSrumFile "$($script:Ctx.WinDir)\System32\sru\SRUDB.dat" }

function Convert-KThumbcache {
    param([IO.FileInfo]$F, [string]$User)
    $p = Copy-KLockedFile $F.FullName; if (-not $p) { return }
    $b = [IO.File]::ReadAllBytes($p)
    if ($b.Length -lt 24 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'CMMM') { return }
    $ver = [BitConverter]::ToUInt32($b, 4); $win8 = $ver -ge 30
    $hs = if ($ver -eq 21) { 48 } else { 56 }
    $pos = -1; for ($i = 24; $i + 4 -le [Math]::Min($b.Length, 4096); $i += 4) { if ($b[$i] -eq 0x43 -and $b[$i + 1] -eq 0x4D -and $b[$i + 2] -eq 0x4D -and $b[$i + 3] -eq 0x4D) { $pos = $i; break } }
    if ($pos -lt 0) { return }
    if (-not $script:ThumbDir) { $script:ThumbDir = Join-Path $OutputPath ('Thumbcache_' + (Get-Date -Format 'yyyyMMdd_HHmmss')) }
    while ($pos + $hs -le $b.Length -and [Text.Encoding]::ASCII.GetString($b, $pos, 4) -eq 'CMMM') {
        $size = [BitConverter]::ToUInt32($b, $pos + 4); if ($size -lt $hs -or $pos + $size -gt $b.Length) { break }
        $hash = '{0:x16}' -f [BitConverter]::ToUInt64($b, $pos + 8)
        if ($win8) { $idSize = [BitConverter]::ToUInt32($b, $pos + 16); $pad = [BitConverter]::ToUInt32($b, $pos + 20); $dSize = [BitConverter]::ToUInt32($b, $pos + 24); $w = [BitConverter]::ToUInt32($b, $pos + 28); $h = [BitConverter]::ToUInt32($b, $pos + 32) }
        elseif ($ver -eq 21) { $idSize = [BitConverter]::ToUInt32($b, $pos + 16); $pad = [BitConverter]::ToUInt32($b, $pos + 20); $dSize = [BitConverter]::ToUInt32($b, $pos + 24); $w = ''; $h = '' }
        else { $idSize = [BitConverter]::ToUInt32($b, $pos + 24); $pad = [BitConverter]::ToUInt32($b, $pos + 28); $dSize = [BitConverter]::ToUInt32($b, $pos + 32); $w = ''; $h = '' }
        $id = ''; if ($idSize -gt 0 -and $pos + $hs + $idSize -le $b.Length) { $id = [Text.Encoding]::Unicode.GetString($b, $pos + $hs, $idSize) }
        $dOff = $pos + $hs + $idSize + $pad
        $type = ''; $out = ''
        if ($dSize -gt 0 -and $dOff + $dSize -le $pos + $size) {
            $type = if ($b[$dOff] -eq 0x42 -and $b[$dOff + 1] -eq 0x4D) { 'bmp' } elseif ($b[$dOff] -eq 0xFF -and $b[$dOff + 1] -eq 0xD8) { 'jpg' } elseif ($b[$dOff] -eq 0x89 -and $b[$dOff + 1] -eq 0x50) { 'png' } else { 'bin' }
            New-Item -ItemType Directory -Path $script:ThumbDir -Force | Out-Null
            $out = Join-Path $script:ThumbDir ('{0}_{1}_{2}.{3}' -f $User, $F.BaseName, $hash, $type)
            $img = New-Object byte[] $dSize; [Array]::Copy($b, $dOff, $img, 0, $dSize); [IO.File]::WriteAllBytes($out, $img)
        }
        if ($dSize -gt 0) {
            [pscustomobject]@{ User = $User; CacheFile = $F.Name; EntryHash = $hash; Identifier = $id; Width = $w; Height = $h; DataSize = $dSize; ImageType = $type; ExtractedFile = $out; CacheModifiedUTC = (Format-UTC $F.LastWriteTime) }
        }
        $pos += $size
    }
}

function Get-KThumbcache {
    foreach ($u in Get-UserProfileDirs) {
        Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\Microsoft\Windows\Explorer') -Filter 'thumbcache_*.db' -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike 'thumbcache_idx*' } | ForEach-Object { Convert-KThumbcache $_ $u.Name }
    }
}

function Convert-KRecycleIFile {
    param([IO.FileInfo]$f, [string]$User)
    try {
        $b = [IO.File]::ReadAllBytes($f.FullName)
        $ver = [BitConverter]::ToInt64($b, 0); $size = [BitConverter]::ToInt64($b, 8); $del = ConvertFrom-FileTimeBytes $b 16
        if ($ver -eq 2) { $len = [BitConverter]::ToInt32($b, 24); $orig = [Text.Encoding]::Unicode.GetString($b, 28, ($len * 2)).TrimEnd([char]0) }
        else { $orig = [Text.Encoding]::Unicode.GetString($b, 24, [Math]::Min(520, $b.Length - 24)).Split([char]0)[0] }
        $rFile = Join-Path $f.DirectoryName ('$R' + $f.Name.Substring(2))
        Add-Timeline $del 'RecycleBin' 'File Deleted' $orig $User "Size=$size"
        [pscustomobject]@{ User = $User; OriginalPath = $orig; SizeBytes = $size; DeletedUTC = $del; IFile = $f.Name; RFileExists = (Test-Path -ErrorAction SilentlyContinue -LiteralPath $rFile) }
    } catch {}
}

function Get-KRecycleBin {
    Get-ChildItem -LiteralPath "$($script:Ctx.Root)\`$Recycle.Bin" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $user = Resolve-KSid $_.Name
        Get-ChildItem -LiteralPath $_.FullName -Filter '$I*' -Force -File -ErrorAction SilentlyContinue | ForEach-Object { Convert-KRecycleIFile $_ $user }
    }
}

function Convert-KPSHistoryFile {
    param([IO.FileInfo]$f, [string]$User)
    $mod = Format-UTC $f.LastWriteTime
    Add-Timeline $mod 'PSHistory' 'History file last written' $f.FullName $User
    $i = 0
    Read-KTextFile $f.FullName | Where-Object { $_ -ne '' } | ForEach-Object { $i++
        [pscustomobject]@{ User = $User; Line = $i; Command = $_; HistoryFileModifiedUTC = $mod }
    }
}

function Get-KPSHistory {
    foreach ($u in Get-UserProfileDirs) {
        $h = "$($u.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $h) { Convert-KPSHistoryFile (Get-Item -LiteralPath $h -Force) $u.Name }
    }
}

function Get-KInstalledSoftware {
    $paths = @()
    if ($script:Ctx.Software) { $paths += "$($script:Ctx.Software)\Microsoft\Windows\CurrentVersion\Uninstall", "$($script:Ctx.Software)\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall" }
    $paths += $script:Ctx.UserHives | ForEach-Object { "$($_.Root)\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
    foreach ($p in $paths) {
        Get-ChildItem $p -ErrorAction SilentlyContinue | ForEach-Object {
            $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if (-not $v.DisplayName) { return }
            $inst = "$($v.InstallDate)"; if ($inst -match '^\d{8}$') { try { $inst = [datetime]::ParseExact($inst, 'yyyyMMdd', $null).ToString('yyyy-MM-dd') } catch {} }
            $lw = Format-UTC ((Get-KKeyTime $_))
            Add-Timeline $lw 'Software' 'Uninstall key LastWrite (install/update)' $v.DisplayName
            [pscustomobject]@{ Name = $v.DisplayName; Version = $v.DisplayVersion; Publisher = $v.Publisher; InstallDate = $inst
                KeyLastWriteUTC = $lw; InstallLocation = $v.InstallLocation; Uninstall = $v.UninstallString }
        }
    }
}

function Get-KProcesses {
    Get-CimInstance Win32_Process | ForEach-Object {
        $p = $_; $owner = ''
        try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $owner = "$($o.Domain)\$($o.User)" } } catch {}
        [pscustomobject]@{ PID = $p.ProcessId; PPID = $p.ParentProcessId; Name = $p.Name; Path = $p.ExecutablePath; CommandLine = $p.CommandLine
            Owner = $owner; StartUTC = (Format-UTC $p.CreationDate); Signature = (Get-SignatureSafe $p.ExecutablePath); SHA256 = (Get-FileHashSafe $p.ExecutablePath) }
    }
}

function Get-KNetwork {
    $procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Type = 'TCP'; State = "$($_.State)"; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = $_.RemoteAddress
            RemotePort = $_.RemotePort; PID = $_.OwningProcess; Process = $procs[[int]$_.OwningProcess]; CreatedUTC = (Format-UTC $_.CreationTime) }
    }
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Type = 'UDP'; State = 'Listen'; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = ''
            RemotePort = ''; PID = $_.OwningProcess; Process = $procs[[int]$_.OwningProcess]; CreatedUTC = (Format-UTC $_.CreationTime) }
    }
}

function Get-KDnsCache {
    Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Entry; RecordName = $_.Name; Type = "$($_.Type)"; Data = $_.Data; TTL = $_.TimeToLive } }
}

function Get-KArpCache {
    Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Unreachable' -and $_.LinkLayerAddress } | ForEach-Object {
        [pscustomobject]@{ Interface = $_.InterfaceAlias; IPAddress = $_.IPAddress; MAC = $_.LinkLayerAddress; State = "$($_.State)" }
    }
}

$script:EventMap = @(
    @{ Log = 'Security'; Ids = 4624,4625,4634,4647,4648,4672,4688,4697,4698,4699,4702,4720,4722,4724,4726,4732,4738,4740,4768,4769,4771,4776,4778,4779,1102,5140,5145 }
    @{ Log = 'System'; Ids = 7045,7036,7040,104,6005,6006,6008,1074 }
    @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Ids = 4103,4104 }
    @{ Log = 'Windows PowerShell'; Ids = 400,600 }
    @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Ids = 21,22,23,24,25 }
    @{ Log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Ids = 1149 }
    @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Ids = 106,140,141,200,201 }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Ids = 1116,1117,1118,1119,5001,5007 }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = 1,3,7,8,10,11,13,22 }
    @{ Log = 'Microsoft-Windows-WinRM/Operational'; Ids = 6,91,168 }
    @{ Log = 'Microsoft-Windows-WMI-Activity/Operational'; Ids = 5857,5858,5860,5861 }
    @{ Log = 'Microsoft-Windows-Bits-Client/Operational'; Ids = 3,59,60 }
    @{ Log = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Ids = 2004,2005,2006,2033 }
)
$script:EventDesc = @{
    5140='Network share accessed'; 5145='Share object access checked'; 6='WinRM session created'; 91='WinRM remote shell request'; 168='WinRM authentication'
    5857='WMI provider loaded'; 5858='WMI query error'; 5860='WMI temporary event consumer'; 5861='WMI permanent event consumer (persistence)'
    3='BITS job created'; 59='BITS transfer started'; 60='BITS transfer stopped'
    2004='Firewall rule added'; 2005='Firewall rule modified'; 2006='Firewall rule deleted'; 2033='All firewall rules deleted'
    4624='Logon success'; 4625='Logon failed'; 4634='Logoff'; 4647='User initiated logoff'; 4648='Logon w/ explicit creds'
    4672='Admin privileges assigned'; 4688='Process created'; 4697='Service installed'; 4698='Sched task created'; 4699='Sched task deleted'
    4702='Sched task updated'; 4720='User created'; 4722='User enabled'; 4724='Password reset'; 4726='User deleted'; 4732='Added to local group'
    4738='User changed'; 4740='Account locked'; 4768='Kerberos TGT'; 4769='Kerberos service ticket'; 4771='Kerberos pre-auth failed'
    4776='NTLM auth'; 4778='RDP reconnect'; 4779='RDP disconnect'; 1102='Security log cleared'; 7045='Service installed'
    7036='Service state change'; 7040='Service start type changed'; 104='Event log cleared'; 6005='Boot (EventLog start)'
    6006='Shutdown (EventLog stop)'; 6008='Unexpected shutdown'; 1074='Shutdown/Restart initiated'; 4103='PS module logging'
    4104='PS script block'; 400='PS engine start'; 600='PS provider start'; 21='RDP logon'; 22='RDP shell start'; 23='RDP logoff'
    24='RDP disconnect'; 25='RDP reconnect'; 1149='RDP auth success (network)'; 106='Task registered'; 140='Task updated'
    141='Task deleted'; 200='Task action started'; 201='Task action completed'; 1116='Defender: detected'; 1117='Defender: action taken'
    1118='Defender: action failed'; 1119='Defender: critical failure'; 5001='Defender: realtime OFF'; 5007='Defender: config changed'
}
$script:EventFields = 'TargetUserName','TargetDomainName','SubjectUserName','LogonType','IpAddress','WorkstationName','ProcessName',
    'NewProcessName','CommandLine','ParentProcessName','ServiceName','ImagePath','ServiceFileName','TaskName','ScriptBlockText','Image',
    'TargetObject','DestinationIp','DestinationPort','QueryName','Path','Threat Name','Address','User','MemberName','Status','FailureReason','Param1','Param3',
    'ShareName','ShareLocalPath','RelativeTargetName','IpPort','connection','resourceUri','jobTitle','url','fileTime','Operation','Consumer','PossibleCause','ESS',
    'CONSUMER','NamespaceName','RuleName','ApplicationPath','ModifyingApplication','ClientProcessId'

function Read-KEvtx {
    param([hashtable]$FilterBase, $Ids, [string]$Short)
    $events = New-Object System.Collections.Generic.List[object]
    if ($Ids) {
        for ($c = 0; $c -lt $Ids.Count; $c += 20) {
            $flt = $FilterBase.Clone(); $flt.Id = $Ids[$c..([Math]::Min($c + 19, $Ids.Count - 1))]
            try { Get-WinEvent -FilterHashtable $flt -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object { $events.Add($_) } }
            catch { if ($_.Exception.Message -notmatch 'No events') { Write-K "  $($Short): $($_.Exception.Message)" Warn } }
        }
    } else {
        try { Get-WinEvent -FilterHashtable $FilterBase -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object { $events.Add($_) } }
        catch { if ($_.Exception.Message -notmatch 'No events') { Write-K "  $($Short): $($_.Exception.Message)" Warn } }
    }
    if ($events.Count -eq 0) { return }
    Write-K "  $Short : $($events.Count) events" Info
    foreach ($e in $events) {
        $fields = [ordered]@{}
        try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $fields[$d.Name] = $d.'#text' } }
              if ($x.Event.UserData) { foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $fields[$n.LocalName] = $n.InnerText } } } catch {}
        $det = ($script:EventFields | Where-Object { $fields[$_] -and $fields[$_] -ne '-' } | ForEach-Object {
            $v = "$($fields[$_])"; if ($v.Length -gt 400) { $v = $v.Substring(0, 400) + '...' }; "$_=$v" }) -join ' | '
        if (-not $det) {
            $det = (@($fields.Keys) | Where-Object { $fields[$_] } | Select-Object -First 10 | ForEach-Object { $v = "$($fields[$_])"; if ($v.Length -gt 200) { $v = $v.Substring(0, 200) + '...' }; "$_=$v" }) -join ' | '
            if (-not $det) { try { $det = ("$($e.Message)" -split "`n")[0].Trim() } catch {} }
        }
        $t = Format-UTC $e.TimeCreated
        $desc = $script:EventDesc[[int]$e.Id]; if (-not $desc) { $desc = "Event $($e.Id)" }
        $user = if ($fields['TargetUserName']) { $fields['TargetUserName'] } elseif ($fields['SubjectUserName']) { $fields['SubjectUserName'] } elseif ($fields['User']) { $fields['User'] } else { '' }
        $tl = "$det" -replace '\s+', ' '; if ($tl.Length -gt 300) { $tl = $tl.Substring(0, 300) }
        Add-Timeline $t "EVTX:$Short" "$($e.Id) $desc" $tl $user
        [pscustomobject]@{ TimeUTC = $t; Log = $Short; EventId = $e.Id; Provider = $e.ProviderName; Description = $desc; User = $user; LogonType = $fields['LogonType']
            SourceIP = if ($fields['IpAddress']) { $fields['IpAddress'] } else { $fields['Address'] }; Details = $det; RecordId = $e.RecordId; Computer = $e.MachineName }
    }
}

function Get-KEventLogs {
    $start = $null; if ($script:EffDays -gt 0) { $start = (Get-Date).AddDays(-$script:EffDays) }
    foreach ($m in $script:EventMap) {
        $fb = @{}
        if ($script:Ctx.Mode -eq 'Live') {
            if (-not (Get-WinEvent -ListLog $m.Log -ErrorAction SilentlyContinue)) { continue }
            $fb.LogName = $m.Log
        } else {
            $f = "$($script:Ctx.WinDir)\System32\winevt\Logs\$($m.Log -replace '/', '%4').evtx"
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f)) { continue }
            $fb.Path = $f
        }
        if ($start) { $fb.StartTime = $start }
        Read-KEvtx $fb $m.Ids ($m.Log -replace 'Microsoft-Windows-', '' -replace '/Operational', '')
    }
}

$script:ModuleTable = [ordered]@{
    SystemInfo        = @{ Fn = 'Get-KSystemInfo';        Needs = @('System','Software'); Modes = 'Live','Image'; Desc = 'OS, install date, timezone, last shutdown' }
    Users             = @{ Fn = 'Get-KUsers';             Needs = @('Software'); Modes = 'Live','Image'; Desc = 'User profiles, logon/logoff times' }
    Prefetch          = @{ Fn = 'Get-KPrefetch'; Admin = $true;          Needs = @('System'); Modes = 'Live','Image'; Desc = 'Execution: run count + last 8 run times' }
    ShimCache         = @{ Fn = 'Get-KShimCache'; Admin = $true;         Needs = @('System'); Modes = 'Live','Image'; Desc = 'AppCompatCache (Win7, 8, 8.1, 10, 11)' }
    Amcache           = @{ Fn = 'Get-KAmcache'; Admin = $true;           Needs = @('Amcache'); Modes = 'Live','Image'; Desc = 'Amcache (new + old format) + RecentFileCache.bcf: programs with SHA1' }
    RADAR             = @{ Fn = 'Get-KRADAR';             Needs = @('Software'); Modes = 'Live','Image'; Desc = 'Programs Windows examined for high memory use, with the last time' }
    BAM_DAM           = @{ Fn = 'Get-KBAM'; Admin = $true; Label = 'BAM/DAM'; Needs = @('System'); Modes = 'Live','Image'; Desc = 'Last execution per user, BAM + DAM (with drive letters)' }
    UserAssist        = @{ Fn = 'Get-KUserAssist';        Needs = @('Users'); Modes = 'Live','Image'; Desc = 'GUI programs run per user' }
    UserMRU           = @{ Fn = 'Get-KUserMRU';           Needs = @('Users'); Modes = 'Live','Image'; Desc = 'RunMRU (Win+R), TypedPaths, Explorer search box' }
    LNKFiles          = @{ Fn = 'Get-KLNKFiles';          Needs = @(); Modes = 'Live','Image'; Desc = 'LNK files: target, times, volume serial, machine ID, MAC' }
    RecentFiles       = @{ Fn = 'Get-KRecentFiles';       Needs = @('Users'); Modes = 'Live','Image'; Desc = 'RecentDocs, OpenSaveMRU, LastVisitedMRU, Office File/Place MRU' }
    ShellBags         = @{ Fn = 'Get-KShellBags';         Needs = @('Classes','Users'); Modes = 'Live','Image'; Desc = 'Folders the user opened (incl. deleted / USB / network)' }
    PCA               = @{ Fn = 'Get-KPCA';               Needs = @(); Modes = 'Live','Image'; Desc = 'Win11 Program Compatibility Assistant: program launches with time' }
    DefenderLogs      = @{ Fn = 'Get-KDefenderLogs';      Admin = $true; Needs = @(); Modes = 'Live','Image'; Desc = 'Defender MPLog: threats, exclusions, protection changes, process activity' }
    RDPClient         = @{ Fn = 'Get-KRDPClient';         Needs = @('Users'); Modes = 'Live','Image'; Desc = 'Outgoing RDP: hosts, usernames, .rdp files, bitmap cache' }
    MountPoints       = @{ Fn = 'Get-KMountPoints';       Needs = @('Users','System'); Modes = 'Live','Image'; Desc = 'MountPoints2 + mapped drives: which user mounted which USB/share' }
    SetupAPI          = @{ Fn = 'Get-KSetupAPI';          Needs = @('System'); Modes = 'Live','Image'; Desc = 'setupapi.dev.log: first install time of each USB/device' }
    RemoteAccess      = @{ Fn = 'Get-KRemoteAccess';      Needs = @(); Modes = 'Live','Image'; Desc = 'AnyDesk / TeamViewer / ScreenConnect connections' }
    SAM               = @{ Fn = 'Get-KSAM';               Admin = $true; Needs = @('Sam'); Modes = 'Live','Image'; Desc = 'Local accounts: created, last logon, logon count, failed logons' }
    NotepadTabs       = @{ Fn = 'Get-KNotepadTabs';       Needs = @(); Modes = 'Live','Image'; Desc = 'Win11 Notepad tabs: unsaved text and opened files' }
    MFT               = @{ Fn = 'Get-KMFT'; Bulk = $true; Admin = $true; Needs = @(); Modes = 'Live','Image'; Desc = '$MFT: every file with SI/FN times + timestomping hints (large)' }
    UsnJrnl           = @{ Fn = 'Get-KUsnJrnl'; Bulk = $true; Admin = $true; Needs = @(); Modes = 'Live','Image'; Desc = '$UsnJrnl: file create / delete / rename history (large)' }
    BrowserHistory    = @{ Fn = 'Get-KBrowserHistory';    Needs = @(); Modes = 'Live','Image'; Desc = 'Chrome / Edge / Brave / Opera / Firefox: visits + downloads (incl. WAL)' }
    WindowsTimeline   = @{ Fn = 'Get-KWindowsTimeline';   Needs = @(); Modes = 'Live','Image'; Desc = 'Windows Timeline: programs and files used, how long each was active, clipboard text' }
    Teams             = @{ Fn = 'Get-KTeams';             Needs = @(); Modes = 'Live','Image'; Desc = 'Microsoft Teams (classic and new): messages, calls, meetings, contacts, and removed messages that can still be read' }
    Outlook           = @{ Fn = 'Get-KOutlook';           Needs = @('Users'); Modes = 'Live','Image'; Desc = 'Outlook: accounts, mail stores (OST/PST), opened attachments, folder home pages' }
    SRUM              = @{ Fn = 'Get-KSRUM';              Admin = $true; Needs = @(); Modes = 'Live','Image'; Desc = 'SRUM: network bytes + resource usage per app (30-60 days) [experimental]' }
    Thumbcache        = @{ Fn = 'Get-KThumbcache';        Needs = @(); Modes = 'Live','Image'; Desc = 'Thumbcache: extracts cached thumbnails (images the user viewed)' }
    JumpLists         = @{ Fn = 'Get-KJumpLists';         Needs = @(); Modes = 'Live','Image'; Desc = 'Jump Lists: files opened per application (+ LNK details)' }
    RecycleBin        = @{ Fn = 'Get-KRecycleBin'; Admin = $true;        Needs = @(); Modes = 'Live','Image'; Desc = 'Deleted files ($I records)' }
    PSHistory         = @{ Fn = 'Get-KPSHistory';         Needs = @(); Modes = 'Live','Image'; Desc = 'PowerShell PSReadLine history' }
    Autoruns          = @{ Fn = 'Get-KAutoruns';          Needs = @('Software','Users'); Modes = 'Live','Image'; Desc = 'Persistence: Run keys, Startup, IFEO, Winlogon, WMI' }
    StartupInfo       = @{ Fn = 'Get-KStartupInfo'; Admin = $true; Needs = @(); Modes = 'Live','Image'; Desc = 'Programs started in the first 90 seconds after sign-in, with command line and parent' }
    Services          = @{ Fn = 'Get-KServices';          Needs = @('System'); Modes = 'Live','Image'; Desc = 'Services + signature + hash' }
    ScheduledTasks    = @{ Fn = 'Get-KScheduledTasks';    Needs = @(); Modes = 'Live','Image'; Desc = 'Scheduled tasks (XML)' }
    USBDevices        = @{ Fn = 'Get-KUSBDevices';        Needs = @('System'); Modes = 'Live','Image'; Desc = 'USB storage history' }
    NetworkProfiles   = @{ Fn = 'Get-KNetworkProfiles';   Needs = @('Software'); Modes = 'Live','Image'; Desc = 'Networks connected (WiFi/Wired) + dates' }
    NetInterfaces     = @{ Fn = 'Get-KNetInterfaces';     Needs = @('System'); Modes = 'Live','Image'; Desc = 'Interface IP/DNS/DHCP config' }
    InstalledSoftware = @{ Fn = 'Get-KInstalledSoftware'; Needs = @('Software','Users'); Modes = 'Live','Image'; Desc = 'Installed programs' }
    AuditPolicy       = @{ Fn = 'Get-KAuditPolicy'; Hidden = $true; Admin = $true; Needs = @('Security'); Modes = 'Live','Image'; Desc = 'Audit policy: which Security events were being recorded' }
    EventLogs         = @{ Fn = 'Get-KEventLogs'; Admin = $true;         Needs = @(); Modes = 'Live','Image'; Desc = 'Logons, services, PS, RDP, Defender, Sysmon' }
    Processes         = @{ Fn = 'Get-KProcesses';         Needs = @(); Modes = 'Live';         Desc = 'Running processes + cmdline + hash' }
    Network           = @{ Fn = 'Get-KNetwork';           Needs = @(); Modes = 'Live';         Desc = 'Active TCP/UDP connections' }
    DnsCache          = @{ Fn = 'Get-KDnsCache';          Needs = @(); Modes = 'Live';         Desc = 'DNS client cache' }
    ArpCache          = @{ Fn = 'Get-KArpCache';          Needs = @(); Modes = 'Live';         Desc = 'ARP cache' }
}

function Test-KMatch {
    param($Row, [string]$Text)
    if (-not $Text) { return $true }
    foreach ($pr in $Row.PSObject.Properties) { if ("$($pr.Value)".IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    return $false
}

function Get-KCellText {
    param($V)
    if ($null -eq $V) { return '' }
    if ($V -isnot [string] -and $V -is [Collections.IEnumerable]) { return ((@($V) | ForEach-Object { "$_" }) -join '; ') }
    return "$V"
}

function Show-KRows {
    param($Rows, [string]$Name)
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { return }
    $width = 0; try { $width = $Host.UI.RawUI.WindowSize.Width - 1 } catch {}
    if ($width -lt 40) { $width = 160 }
    $cols = @($Rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    $numW = "$($Rows.Count)".Length
    $nat = @{}
    $sample = if ($Rows.Count -gt 2000) { $Rows[0..1999] } else { $Rows }
    foreach ($c in $cols) { $m = $c.Length; foreach ($r in $sample) { $l = ((Get-KCellText $r.$c) -replace '\s+', ' ').Length; if ($l -gt $m) { $m = $l } }; $nat[$c] = $m }
    $need = $numW + 2; foreach ($c in $cols) { $need += $nat[$c] + 2 }
    if ($need -le $width) {
        $page = 40
        $hdr = ('#'.PadRight($numW) + '  ' + (($cols | ForEach-Object { $_.PadRight($nat[$_]) }) -join '  ')).TrimEnd()
        $sep = ('-' * $numW) + '  ' + (($cols | ForEach-Object { '-' * $nat[$_] }) -join '  ')
        for ($s = 0; $s -lt $Rows.Count; $s += $page) {
            $e = [Math]::Min($s + $page, $Rows.Count) - 1
            Write-Host ''; Write-Host $hdr -ForegroundColor Cyan; Write-Host $sep -ForegroundColor DarkGray
            for ($i = $s; $i -le $e; $i++) {
                $r = $Rows[$i]
                Write-Host (("$($i + 1)".PadLeft($numW) + '  ' + (($cols | ForEach-Object { ((Get-KCellText $r.$_) -replace '\s+', ' ').PadRight($nat[$_]) }) -join '  ')).TrimEnd())
            }
            if ($e -lt $Rows.Count - 1) { $k = Read-Host "  [$($e + 1)/$($Rows.Count)] Enter = more, q = stop"; if ($null -eq $k -or $k -eq 'q') { return } }
        }
    } else {
        $page = 10
        $nw = ($cols | Measure-Object -Property Length -Maximum).Maximum
        $pad = ' ' * ($nw + 5)
        for ($s = 0; $s -lt $Rows.Count; $s += $page) {
            $e = [Math]::Min($s + $page, $Rows.Count) - 1
            for ($i = $s; $i -le $e; $i++) {
                $r = $Rows[$i]
                Write-Host ''
                Write-Host ("  [{0}/{1}] {2}" -f ($i + 1), $Rows.Count, ('-' * [Math]::Max(10, [Math]::Min(60, $width - 20)))) -ForegroundColor Cyan
                foreach ($c in $cols) {
                    $v = Get-KCellText $r.$c
                    $lines = @($v -split "\r?\n")
                    Write-Host ('  ' + $c.PadRight($nw) + ' : ') -NoNewline -ForegroundColor Gray
                    Write-Host $lines[0]
                    for ($j = 1; $j -lt $lines.Count; $j++) { Write-Host ($pad + $lines[$j]) }
                }
            }
            if ($e -lt $Rows.Count - 1) { $k = Read-Host "  [$($e + 1)/$($Rows.Count)] Enter = more, q = stop"; if ($null -eq $k -or $k -eq 'q') { return } }
        }
    }
}

function Search-KData {
    param($Data, [string]$Title)
    $names = @($Data.Keys)
    if ($names.Count -eq 0) { Write-K 'Nothing to show.' Warn; return }
    while ($true) {
        $sel = $names
        if ($names.Count -gt 1) {
            Write-Host ''
            Write-Host "=== $Title" -ForegroundColor Cyan
            for ($i = 0; $i -lt $names.Count; $i++) { $rs = $Data[$names[$i]]; Write-Host ('  [{0,2}] {1,-24} {2,8} rows' -f ($i + 1), (Get-KLabel $names[$i]), (Get-KCount $rs)) }
            Write-Host '  [ 0] Search all of them'
            if ($script:CanSave) { Write-Host '  [ w] Save CSV' }
            Write-Host '  [ q] Back'
            $c = Read-Host '  Choice'
            if ($null -eq $c -or $c -eq 'q') { return }
            if ($c -eq 'w' -and $script:CanSave) { [void](Save-KResults $Data $Title); $script:CanSave = $false; continue }
            if ($c -eq '0') { $sel = $names }
            elseif ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $names.Count) { $sel = @($names[[int]$c - 1]) }
            else { continue }
        }
        $label = if ($sel.Count -eq 1) { Get-KLabel $sel[0] } else { 'All' }
        Write-Host ''
        Write-Host "  Type text to search in [$label].  Enter = show all rows | q = back" -ForegroundColor Gray
        while ($true) {
            $t = Read-Host "  [$label] Search"
            if ($null -eq $t -or $t -eq 'q') { break }
            $total = 0
            foreach ($n in $sel) {
                $rs = $Data[$n]
                $hits = @(if (Test-KTyped $rs) { [Daleel.Fast]::Search([object[]]$rs, $t) } else { $rs | Where-Object { Test-KMatch $_ $t } })
                if ($hits.Count -eq 0) { continue }
                $total += $hits.Count
                if ($sel.Count -gt 1) { Write-Host "`n--- $(Get-KLabel $n) : $($hits.Count) match(es)" -ForegroundColor Yellow }
                else { Write-Host "`n  $($hits.Count) match(es)" -ForegroundColor Yellow }
                Show-KRows $hits $n
            }
            if ($total -eq 0) { Write-K "No matches for '$t'" Warn }
        }
        if ($names.Count -eq 1) { return }
    }
}

function Show-KViewer {
    param([string]$Target)
    $Target = "$Target".Trim('"', ' ')
    if (-not $Target -or -not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $Target)) { Write-K "Not found: $Target" Err; return }
    $data = [ordered]@{}
    $item = Get-Item -LiteralPath $Target
    if ($item.PSIsContainer) {
        Get-ChildItem -LiteralPath $Target -Filter *.csv | Where-Object { $_.Name -notin 'hashes_sha256.csv', '00_Summary.csv' } | Sort-Object Name |
            ForEach-Object { $data[$_.BaseName] = Import-KCsv $_.FullName }
    } else { $data[$item.BaseName] = Import-KCsv $item.FullName }
    $script:CanSave = $false
    Search-KData $data $item.Name
}

function Save-KResults {
    param($Data, [string]$Label)
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    $arts = @(@($Data.Keys) | Where-Object { $_ -ne '00_Timeline' })
    if ($arts.Count -eq 1) {
        $f = Get-KUniquePath (Join-Path $OutputPath "$($arts[0]).csv")
        $rs = $Data[$arts[0]]
        Export-KCsv $rs $f
        Write-K "Saved: $f" Head
        return $f
    }
    $dir = Join-Path $OutputPath ('Daleel_{0}_{1}' -f ($Label -replace '[^\w-]', ''), (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $summary = foreach ($k in @($Data.Keys)) {
        $rs = $Data[$k]
        Export-KCsv $rs (Join-Path $dir "$k.csv")
        [pscustomobject]@{ Artifact = $k; Rows = (Get-KCount $rs) }
    }
    Export-KCsv $summary (Join-Path $dir '00_Summary.csv')
    Write-KHashes $dir
    if ($Zip) { Compress-Archive -Path "$dir\*" -DestinationPath "$dir.zip" -Force; Write-K "Zip: $dir.zip" Ok }
    Write-K "Saved: $dir" Head
    return $dir
}

function Complete-KResults {
    param($Data, [string]$Label, [string]$Act)
    if (-not $Data -or $Data.Count -eq 0) { Write-K 'Nothing extracted.' Warn; return }
    Write-Host ''
    @($Data.Keys) | ForEach-Object { $rs = $Data[$_]; [pscustomobject]@{ Artifact = (Get-KLabel $_); Rows = (Get-KCount $rs) } } | Format-Table -AutoSize | Out-String | Write-Host
    if ($Act -eq 'Browse') { $Act = 'View' }
    while ($Act -notin 'Csv', 'View') {
        Write-Host '  [1] Save CSV'
        Write-Host '  [2] Search / view here in PowerShell'
        $in = Read-Host '  Choice'
        if ($null -eq $in) { $Act = 'Csv'; break }
        $Act = @{ '1' = 'Csv'; '2' = 'View' }[$in]
    }
    if ($Act -eq 'Csv') { [void](Save-KResults $Data $Label) }
    else { $script:CanSave = $true; Search-KData $Data $Label }
}

function Get-KFileKind {
    param([IO.FileInfo]$f)
    $n = $f.Name.ToLower()
    if ($f.FullName -match '[\\/]Start Menu[\\/]Programs[\\/]Startup[\\/]' -and $n -ne 'desktop.ini') { return 'Startup' }
    if ($f.FullName -match 'Terminal Server Client[\\/]Cache[\\/]' -or $n -like 'bcache*.bmc' -or $n -match '^cache\d{4}\.bin$') { return 'RDPCache' }
    if ($n -eq 'objects.data') { return 'WMIRepo' }
    if ($f.FullName -match '[\\/]https_teams\.[^\\/]*\.leveldb[\\/][^\\/]+$') { return 'Teams' }
    if ($f.FullName -match '[\\/](Content\.Outlook|Olk[\\/]Attachments)[\\/]') { return 'OutlookTemp' }
    if ($n -match '\.(ost|pst|nst)$') { return 'MailStore' }
    if ($n -like '*activitiescache*.db') { return 'ActivitiesCache' }
    if ($n -like '*.pf') { return 'Prefetch' }
    if ($n -eq 'recentfilecache.bcf') { return 'BCF' }
    if ($n -match '_startupinfo\d*\.xml$') { return 'StartupInfo' }
    if ($n -like '*.evtx') { return 'EVTX' }
    if ($n -like '*.lnk') { return 'LNK' }
    if ($n -like '*.automaticdestinations-ms' -or $n -like '*.customdestinations-ms') { return 'JumpList' }
    if ($n -like 'pcaapplaunchdic*.txt' -or $n -like 'pcageneraldb*.txt') { return 'PCA' }
    if ($n -like 'mplog-*.log') { return 'MPLog' }
    if ($n -like 'setupapi.dev*.log') { return 'SetupAPI' }
    if ($n -in 'connection_trace.txt', 'ad.trace', 'ad_svc.trace', 'connections_incoming.txt', 'connections.txt' -or $n -like 'teamviewer*_logfile*.log') { return 'Remote' }
    if ($n -like '*.rdp') { return 'RDP' }
    if ($n -like '*consolehost_history*.txt') { return 'PSHistory' }
    if ($n -eq '$mft') { return 'MFT' }
    if ($n -eq '$j' -or $n -like '*usnjrnl*' -or $n -like '*`$j') { return 'UsnJrnl' }
    if ($n -eq 'srudb.dat') { return 'SRUM' }
    if ($n -like 'thumbcache_*.db' -and $n -notlike 'thumbcache_idx*') { return 'Thumbcache' }
    if ($n -match '\.(log\d?|blf|regtrans-ms|tmp|csv|zip|jrs|chk)$') { return $null }
    if ($f.Length -lt 24) { return $null }
    $head = New-Object byte[] 4096
    try { $fs = [IO.File]::OpenRead($f.FullName); $read = $fs.Read($head, 0, 4096); $fs.Close() } catch { return $null }
    if ($n -like '$i*' -and $f.Length -le 4096) {
        $ver = [BitConverter]::ToInt64($head, 0)
        if ($ver -eq 1 -or $ver -eq 2) { return 'RecycleBin' }
    }
    if ([Text.Encoding]::ASCII.GetString($head, 0, 4) -eq 'regf') { return 'Hive' }
    if ([Text.Encoding]::ASCII.GetString($head, 0, 15) -eq 'SQLite format 3') { return 'SQLite' }
    if ([Text.Encoding]::ASCII.GetString($head, 0, 4) -eq 'FILE' -and $f.Length -ge 1024 * 16) { return 'MFT' }
    if ($n -like '*.bin' -and $head[0] -eq 0x4E -and $head[1] -eq 0x50 -and ($f.FullName -match 'TabState' -or $n -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\.\d+)?\.bin$')) { return 'NotepadTab' }
    if ([BitConverter]::ToInt32($head, 4) -eq 0x89ABCDEF -and $n -like '*sru*') { return 'SRUM' }
    if ($n -like '*history*.txt') { return 'PSHistory' }
    $txt = [Text.Encoding]::Unicode.GetString($head, 0, $read) + [Text.Encoding]::UTF8.GetString($head, 0, $read)
    if ($txt -match '<Task[\s>]' -and $txt -match 'schemas.microsoft.com/windows/2004/02/mit/task') { return 'Task' }
    return $null
}

function Get-KHiveEmbeddedName {
    param([string]$File)
    try { $fs = [IO.File]::OpenRead($File); $h = New-Object byte[] 112; [void]$fs.Read($h, 0, 112); $fs.Close() } catch { return '' }
    if ([Text.Encoding]::ASCII.GetString($h, 0, 4) -ne 'regf') { return '' }
    return ([Text.Encoding]::Unicode.GetString($h, 48, 64)).Trim([char]0, ' ')
}

function Get-KHiveKind {
    param([string]$Root, [string]$File)
    $emb = if ($File) { Get-KHiveEmbeddedName $File } else { '' }
    $byName = switch -Regex ($emb) {
        '(?i)(^|\\)SYSTEM$'        { 'SYSTEM'; break }
        '(?i)(^|\\)SOFTWARE$'      { 'SOFTWARE'; break }
        '(?i)(^|\\)SAM$'           { 'SAM'; break }
        '(?i)(^|\\)SECURITY$'      { 'SECURITY'; break }
        '(?i)(^|\\)DEFAULT$'       { 'DEFAULT'; break }
        '(?i)ntuser\.dat$'         { 'NTUSER'; break }
        '(?i)usrclass\.dat$'       { 'UsrClass'; break }
        '(?i)amcache\.hve$'        { 'Amcache'; break }
        '(?i)(COMPONENTS|DRIVERS|BBI|ELAM|BCD-Template)$' { 'Other'; break }
    }
    if ($byName) { return $byName }
    $has = { param($rel) try { $k = Get-Item -LiteralPath "$Root\$rel" -ErrorAction Stop; return [bool]$k } catch { return $false } }
    if ((& $has 'Select') -and ((& $has 'ControlSet001') -or (& $has 'ControlSet002'))) { return 'SYSTEM' }
    if (& $has 'SAM\Domains') { return 'SAM' }
    if ((& $has 'Policy') -and ((& $has 'Policy\PolAdtEv') -or (& $has 'RXACT'))) { return 'SECURITY' }
    if ((& $has 'Root\InventoryApplicationFile') -or (& $has 'Root\File')) { return 'Amcache' }
    if (& $has 'Local Settings\Software\Microsoft\Windows\Shell') { return 'UsrClass' }
    if (& $has 'Software\Microsoft\Windows\CurrentVersion\Explorer') { return 'NTUSER' }
    if (& $has 'Microsoft\Windows NT\CurrentVersion') { return 'SOFTWARE' }
    return 'Unknown'
}

function Grant-KHiveRead {
    param([string]$Root)
    $sub = $Root -replace '^Registry::HKEY_LOCAL_MACHINE\\', ''
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $rule = New-Object Security.AccessControl.RegistryAccessRule($admins, [Security.AccessControl.RegistryRights]::ReadKey, [Security.AccessControl.InheritanceFlags]::ContainerInherit, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    $rights = [Security.AccessControl.RegistryRights]::ReadPermissions -bor [Security.AccessControl.RegistryRights]::ChangePermissions
    $stack = New-Object System.Collections.Stack; $stack.Push($sub); $n = 0; $denied = 0
    while ($stack.Count -gt 0 -and $n -lt 50000) {
        $p = $stack.Pop(); $n++
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if ($k) { $acl = $k.GetAccessControl(); $acl.AddAccessRule($rule); $k.SetAccessControl($acl); $k.Close() }
        } catch { $denied++ }
        try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p); if ($k) { foreach ($c in $k.GetSubKeyNames()) { $stack.Push("$p\$c") }; $k.Close() } } catch {}
    }
    if ($denied) { Write-K "  could not open $denied protected key(s) even after granting read access - run Daleel as SYSTEM (e.g. PsExec -s -i) for full SAM data" Warn }
}

function Get-KNtUserName {
    param([string]$Root, [IO.FileInfo]$f)
    $desk = (Get-ItemProperty "$Root\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" -ErrorAction SilentlyContinue).Desktop
    if ($desk -match '\\Users\\([^\\]+)\\') { return $Matches[1] }
    if ($f.Name -notlike 'ntuser*') { return $f.BaseName }
    return $f.Directory.Name
}

function Invoke-KFileParse {
    param([string[]]$InputPath, [bool]$AllEvents = $false)
    $files = @()
    foreach ($ip in $InputPath) {
        $ip = $ip.Trim('"', ' ')
        if (-not (Test-Path -LiteralPath $ip)) { Write-K "Not found: $ip" Err; continue }
        $item = Get-Item -LiteralPath $ip -Force
        $files += if ($item.PSIsContainer) { @(Get-ChildItem -LiteralPath $ip -Recurse -File -Force -ErrorAction SilentlyContinue) } else { @($item) }
    }
    if ($files.Count -eq 0) { Write-K 'No files found in the given path(s) (empty folder, or no read permission).' Warn; return $null }

    $script:Timeline.Clear(); $script:EffDays = 0
    $script:TempDir = Join-Path $env:TEMP ('Daleel_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
    $noRoot = Join-Path $script:TempDir 'no_root'
    $script:Ctx = [pscustomobject]@{ Mode = 'File'; Root = $noRoot; WinDir = "$noRoot\Windows"; UsersDir = "$noRoot\Users"
        System = $null; Software = $null; ControlSet = 'ControlSet001'; Amcache = $null; UserHives = @(); ClassHives = @(); Sam = $null; Security = $null
        SidMap = @{}; ComputerName = ''; Profiles = @(); BiasMinutes = $null }

    $kinds = [ordered]@{}; $unknown = New-Object System.Collections.Generic.List[string]
    foreach ($f in $files) {
        $k = Get-KFileKind $f
        if ($k) { if (-not $kinds.Contains($k)) { $kinds[$k] = New-Object System.Collections.Generic.List[object] }; $kinds[$k].Add($f) }
        elseif ($f.Name -notmatch '\.(log\d?|blf|regtrans-ms|jrs|chk)$' -and $f.Name -notlike '*-wal' -and $f.Name -notlike '*-journal' -and -not ($f.FullName -match 'TabState' -and $f.Name -match '\.\d+\.bin$')) { $unknown.Add($f.FullName) }
    }
    if ($unknown.Count) {
        Write-K "$($unknown.Count) file(s) not recognised as a supported artifact (skipped)" Warn
        $unknown | Select-Object -First 10 | ForEach-Object { Write-Host "     - $_" -ForegroundColor DarkGray }
        if ($unknown.Count -gt 10) { Write-Host "     ... and $($unknown.Count - 10) more" -ForegroundColor DarkGray }
    }
    if ($kinds.Contains('UsnJrnl') -and -not $kinds.Contains('MFT')) {
        foreach ($j in $kinds['UsnJrnl']) {
            foreach ($cand in (Join-Path $j.DirectoryName '$MFT'), (Join-Path (Split-Path $j.DirectoryName) '$MFT')) {
                if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $cand) { $script:SiblingMft = $cand; Write-K "Using $cand for USN path resolution" Info; break }
            }
        }
    }
    if ($kinds.Count -eq 0) { Write-K 'No supported artifact files found. Use option [3] in the menu to see the supported list. (A hive must be the real registry file, e.g. SAM copied with FTK.)' Warn; Dismount-KHives; return $null }
    Write-K ('Detected: ' + (($kinds.Keys | ForEach-Object { "$_ x$($kinds[$_].Count)" }) -join ', ')) Ok

    $results = [ordered]@{}
    $add = { param($name, $rows) if (Test-KTyped $rows) { if ($rows.Count) { $results[$name] = $rows; Write-K ('{0} : {1} rows' -f $name, $rows.Count) Ok }; return }; $rows = @($rows | Where-Object { $_ }); if ($rows.Count) { if (-not $results.Contains($name)) { $results[$name] = New-Object System.Collections.Generic.List[object] }; foreach ($r in $rows) { $results[$name].Add($r) }; Write-K ('{0} : {1} rows' -f $name, $rows.Count) Ok } }

    try {
        if ($kinds.Contains('Hive')) {
            $i = 0; $uh = @(); $raw = @()
            foreach ($f in $kinds['Hive']) {
                $i++
                $root = Mount-KHive $f.FullName ("DALEEL_F$i")
                if (-not $root) { continue }
                $hk = Get-KHiveKind $root $f.FullName
                Write-K "  $($f.Name) -> $hk hive" Info
                if ($hk -in 'SAM', 'SECURITY') { Grant-KHiveRead $root }
                switch ($hk) {
                    'SYSTEM'   { if (-not $script:Ctx.System) { $script:Ctx.System = $root } }
                    'SOFTWARE' { if (-not $script:Ctx.Software) { $script:Ctx.Software = $root } }
                    'Amcache'  { if (-not $script:Ctx.Amcache) { $script:Ctx.Amcache = $root } }
                    'NTUSER'   { $uh += [pscustomobject]@{ Sid = ''; User = (Get-KNtUserName $root $f); Root = $root } }
                    'UsrClass' { $script:Ctx.ClassHives += [pscustomobject]@{ Sid = ''; User = $(if ($f.FullName -match '[\\/]Users[\\/]([^\\/]+)[\\/]') { $Matches[1] } else { $f.Directory.Name }); Root = $root } }
                    'SAM'      { if (-not $script:Ctx.Sam) { $script:Ctx.Sam = $root } }
                    'SECURITY' { if (-not $script:Ctx.Security) { $script:Ctx.Security = $root }; $raw += , @($root, $f.Name) }
                    default    { $raw += , @($root, $f.Name) }
                }
            }
            $script:Ctx.UserHives = $uh
            if ($script:Ctx.System) {
                $cur = (Get-ItemProperty "$($script:Ctx.System)\Select" -ErrorAction SilentlyContinue).Current; if (-not $cur) { $cur = 1 }
                $script:Ctx.ControlSet = 'ControlSet{0:D3}' -f [int]$cur
                $script:Ctx.ComputerName = (Get-ItemProperty "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Control\ComputerName\ComputerName" -ErrorAction SilentlyContinue).ComputerName
                $b = (Get-ItemProperty "$($script:Ctx.System)\$($script:Ctx.ControlSet)\Control\TimeZoneInformation" -ErrorAction SilentlyContinue).ActiveTimeBias
                if ($null -ne $b) { $script:Ctx.BiasMinutes = [BitConverter]::ToInt32([BitConverter]::GetBytes([int64]$b), 0) }
            }
            if ($script:Ctx.Software) {
                $profiles = @()
                Get-ChildItem "$($script:Ctx.Software)\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction SilentlyContinue | ForEach-Object {
                    $pth = "$((Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)"; $nm = Split-Path $pth -Leaf
                    if ($nm) { $script:Ctx.SidMap[$_.PSChildName] = $nm }
                    $profiles += [pscustomobject]@{ Sid = $_.PSChildName; Path = $pth; Name = $nm; Key = $_.PSPath }
                }
                $script:Ctx.Profiles = $profiles
            }
            $mods = @()
            if ($script:Ctx.System -or $script:Ctx.Software) { $mods += 'SystemInfo' }
            if ($script:Ctx.System)   { $mods += 'ShimCache', 'BAM_DAM', 'Services', 'USBDevices', 'NetInterfaces' }
            if ($script:Ctx.Software) { $mods += 'Users', 'NetworkProfiles', 'RADAR' }
            if ($script:Ctx.Software -or $uh.Count) { $mods += 'Autoruns', 'InstalledSoftware' }
            if ($uh.Count)            { $mods += 'Outlook', 'UserAssist', 'UserMRU', 'RecentFiles', 'RDPClient' }
            if ($uh.Count -or $script:Ctx.ClassHives.Count) { $mods += 'ShellBags' }
            if ($uh.Count -and $script:Ctx.System) { $mods += 'MountPoints' }
            if ($script:Ctx.Sam)      { $mods += 'SAM' }
            if ($script:Ctx.Security) { $mods += 'AuditPolicy' }
            if ($script:Ctx.Amcache)  { $mods += 'Amcache' }
            foreach ($m in $mods) {
                try { & $add $m @(& $script:ModuleTable[$m].Fn) } catch { Write-K "$m : $($_.Exception.Message)" Err }
            }
            foreach ($r in $raw) { try { [object[]]$rows = Export-KRawHive $r[0] $r[1]; & $add 'RawRegistry' $rows } catch { Write-K "RawRegistry: $($_.Exception.Message)" Err } }
        }
        if ($kinds.Contains('Prefetch'))   { & $add 'Prefetch' @($kinds['Prefetch'] | ForEach-Object { Convert-KPrefetchFile $_ }) }
        if ($kinds.Contains('RecycleBin')) { & $add 'RecycleBin' @($kinds['RecycleBin'] | ForEach-Object { $u = $_.Directory.Name; if ($u -match '^S-1-') { $u = Resolve-KSid $u }; Convert-KRecycleIFile $_ $u }) }
        if ($kinds.Contains('PSHistory'))  { & $add 'PSHistory' @($kinds['PSHistory'] | ForEach-Object { $u = if ($_.FullName -match '[\\/]Users[\\/]([^\\/]+)[\\/]') { $Matches[1] } else { $_.Directory.Name }; Convert-KPSHistoryFile $_ $u }) }
        if ($kinds.Contains('Task'))       { & $add 'ScheduledTasks' @($kinds['Task'] | ForEach-Object { Convert-KTaskFile $_ '' $null }) }
        if ($kinds.Contains('StartupInfo')) { & $add 'StartupInfo' @($kinds['StartupInfo'] | ForEach-Object { Convert-KStartupInfoFile $_ }) }
        $uOf = { param($fi) if ($fi.FullName -match '[\\/]Users[\\/]([^\\/]+)[\\/]') { $Matches[1] } else { '' } }
        if ($kinds.Contains('MFT') -and (Use-KCs 'Ntfs')) {
            foreach ($f in $kinds['MFT']) { try { $l = [Daleel.Ntfs]::ParseMftFile($f.FullName, 'C:'); & $add 'MFT' $l.ToArray() } catch { Write-K "MFT: $($_.Exception.Message)" Err } }
        }
        if ($kinds.Contains('UsnJrnl') -and (Use-KCs 'Ntfs') -and -not $kinds.Contains('MFT') -and $script:SiblingMft) {
            try { [void][Daleel.Ntfs]::ParseMftFile($script:SiblingMft, 'C:') } catch {}
        }
        if ($kinds.Contains('UsnJrnl') -and (Use-KCs 'Ntfs')) {
            foreach ($f in $kinds['UsnJrnl']) { try { $l = [Daleel.Ntfs]::ParseUsnFile($f.FullName); [Daleel.Ntfs]::ResolveUsnPaths($l, 'C:'); & $add 'UsnJrnl' $l.ToArray() } catch { Write-K "UsnJrnl: $($_.Exception.Message)" Err } }
        }
        if ($kinds.Contains('SQLite')) {
            & $add 'BrowserHistory' @($kinds['SQLite'] | ForEach-Object {
                $br = if ($_.FullName -match 'Edge') { 'Edge' } elseif ($_.FullName -match 'Brave') { 'Brave' } elseif ($_.FullName -match 'Opera') { 'Opera' } elseif ($_.FullName -match 'Firefox|places\.sqlite') { 'Firefox' } elseif ($_.FullName -match 'Chrome') { 'Chrome' } else { 'Unknown' }
                Convert-KBrowserDb $_.FullName $br $_.Directory.Name (& $uOf $_) })
        }
        if ($kinds.Contains('ActivitiesCache')) { & $add 'WindowsTimeline' @($kinds['ActivitiesCache'] | ForEach-Object { Convert-KActivitiesCache $_.FullName (& $uOf $_) }) }
        if ($kinds.Contains('Teams'))      { & $add 'Teams' @($kinds['Teams'] | Group-Object DirectoryName | ForEach-Object { Convert-KTeamsFolder $_.Name (& $uOf $_.Group[0]) }) }
        if ($kinds.Contains('MailStore'))  { & $add 'Outlook' @($kinds['MailStore'] | ForEach-Object { Convert-KMailStore $_ (& $uOf $_) }) }
        if ($kinds.Contains('OutlookTemp')) { & $add 'Outlook' @($kinds['OutlookTemp'] | ForEach-Object { Convert-KOutlookTemp $_ (& $uOf $_) }) }
        if ($kinds.Contains('SRUM'))       { & $add 'SRUM' @($kinds['SRUM'] | ForEach-Object { Convert-KSrumFile $_.FullName }) }
        if ($kinds.Contains('Thumbcache')) { & $add 'Thumbcache' @($kinds['Thumbcache'] | ForEach-Object { Convert-KThumbcache $_ (& $uOf $_) }) }
        if ($kinds.Contains('BCF'))        { & $add 'Amcache' @($kinds['BCF'] | ForEach-Object { Convert-KRecentFileCache $_.FullName }) }
        if ($kinds.Contains('PCA'))        { & $add 'PCA' @($kinds['PCA'] | ForEach-Object { Convert-KPcaFile $_ }) }
        if ($kinds.Contains('MPLog'))      { & $add 'DefenderLogs' @($kinds['MPLog'] | ForEach-Object { Convert-KMpLogFile $_ }) }
        if ($kinds.Contains('SetupAPI'))   { & $add 'SetupAPI' @($kinds['SetupAPI'] | ForEach-Object { Convert-KSetupApiFile $_ }) }
        if ($kinds.Contains('Remote'))     { & $add 'RemoteAccess' @($kinds['Remote'] | ForEach-Object { Convert-KRemoteFile $_ (& $uOf $_) }) }
        if ($kinds.Contains('NotepadTab')) { & $add 'NotepadTabs' @($kinds['NotepadTab'] | Where-Object { $_.Name -notmatch '\.\d+\.bin$' } | ForEach-Object { Convert-KNotepadTab $_ (& $uOf $_) }) }
        if ($kinds.Contains('RDP'))        { & $add 'RDPClient' @($kinds['RDP'] | ForEach-Object { Convert-KRdpFile $_ (& $uOf $_) }) }
        if ($kinds.Contains('RDPCache'))   { & $add 'RDPClient' @($kinds['RDPCache'] | ForEach-Object { Convert-KRdpCacheFile $_ (& $uOf $_) }) }
        if ($kinds.Contains('Startup'))    { & $add 'Autoruns' @($kinds['Startup'] | ForEach-Object { $u = & $uOf $_; Convert-KStartupItem $_ $(if ($u) { $u } else { 'All users' }) }) }
        if ($kinds.Contains('WMIRepo'))    { & $add 'Autoruns' @($kinds['WMIRepo'] | ForEach-Object { Convert-KWmiRepo $_.FullName }) }
        if ($kinds.Contains('JumpList')) {
            & $add 'JumpLists' @($kinds['JumpList'] | ForEach-Object { $u = if ($_.FullName -match '[\\/]Users[\\/]([^\\/]+)[\\/]') { $Matches[1] } else { '' }; Convert-KJumpListFile $_ $u })
        }
        if ($kinds.Contains('LNK')) {
            & $add 'LNKFiles' @($kinds['LNK'] | ForEach-Object { $u = if ($_.FullName -match '[\\/]Users[\\/]([^\\/]+)[\\/]') { $Matches[1] } else { '' }; Convert-KLnkFile $_ $u 'Exported' })
        }
        if ($kinds.Contains('EVTX')) {
            $rows = foreach ($f in $kinds['EVTX']) {
                $logName = [IO.Path]::GetFileNameWithoutExtension($f.Name) -replace '%4', '/'
                $map = $script:EventMap | Where-Object { $_.Log -eq $logName } | Select-Object -First 1
                $ids = if ($map -and -not $AllEvents) { $map.Ids } else { $null }
                $short = $logName -replace 'Microsoft-Windows-', '' -replace '/Operational', ''
                Read-KEvtx @{ Path = $f.FullName } $ids $short
            }
            & $add 'EventLogs' $rows
            $app = @($kinds['EVTX'] | Where-Object { $_.Name -eq 'Application.evtx' })
            foreach ($a in $app) { & $add 'RemoteAccess' @(Convert-KScreenConnect @{ Path = $a.FullName }) }
        }
    } finally { Dismount-KHives }

    if ($script:Timeline.Count -and $results.Count -gt 1) {
        $tl = New-Object System.Collections.Generic.List[object]
        $script:Timeline | Sort-Object TimestampUTC -Descending | ForEach-Object { $tl.Add($_) }
        $ordered = [ordered]@{ '00_Timeline' = $tl }
        foreach ($k in $results.Keys) { $ordered[$k] = $results[$k] }
        $results = $ordered
    }
    if ($results.Count -eq 0) { Write-K 'Files were recognised but produced no rows.' Warn; return $null }
    return $results
}

function Test-KLooksExported {
    param([string]$P)
    foreach ($x in (Split-KPaths $P)) {
        $x = $x.Trim('"', ' ') -replace '/', '\'
        if (-not (Test-Path -LiteralPath $x)) { continue }
        $it = Get-Item -LiteralPath $x -Force
        if (-not $it.PSIsContainer) {
            if ($it.Extension -in '.vhd', '.vhdx', '.iso', '.e01', '.ex01', '.ad1', '.dd', '.raw', '.img', '.001', '.vmdk', '.aff', '.aff4') { return $false }
            if (Get-KFileKind $it) { return $true }
        } else {
            foreach ($f in (Get-ChildItem -LiteralPath $x -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 300)) { if (Get-KFileKind $f) { return $true } }
        }
    }
    return $false
}

function Split-KPaths {
    param([string]$Text)
    $t = "$Text".Trim()
    if (-not $t) { return @() }
    if ($t.Contains('"')) {
        $l = @([regex]::Matches($t, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
        $rest = ([regex]::Replace($t, '"[^"]+"', ' ')).Trim()
        if ($rest) { $l += @($rest -split '\s+' | Where-Object { $_ }) }
        return $l
    }
    if ($t.Contains('|')) { return @($t -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if (-not (Test-Path -LiteralPath $t) -and $t -match ',\s*(?=[A-Za-z]:\\|\\\\)') { return @($t -split ',\s*(?=[A-Za-z]:\\|\\\\)' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if (-not (Test-Path -LiteralPath $t) -and $t -match '\s(?=[A-Za-z]:\\|\\\\)') { return @($t -split '\s+(?=[A-Za-z]:\\|\\\\)' | Where-Object { $_ }) }
    return @($t)
}

function Start-KFileMode {
    param([string[]]$InputPath, [string]$Action)
    $InputPath = @($InputPath | ForEach-Object { Split-KPaths $_ })
    $script:SiblingMft = $null
    $evtxCount = 0
    foreach ($ip in $InputPath) {
        if (-not (Test-Path -LiteralPath $ip)) { continue }
        $it = Get-Item -LiteralPath $ip -Force
        $evtxCount += if ($it.PSIsContainer) { @(Get-ChildItem -LiteralPath $ip -Recurse -File -Filter *.evtx -ErrorAction SilentlyContinue).Count } elseif ($it.Extension -eq '.evtx') { 1 } else { 0 }
    }
    $allEv = [bool]$AllEvents
    if ($evtxCount -gt 0 -and -not $Action) {
        Write-Host ''
        Write-Host "  $evtxCount .evtx file(s) found:" -ForegroundColor Gray
        Write-Host '   [1] Key event IDs only (logons, services, PS, RDP...)  [default]' -ForegroundColor DarkGray
        Write-Host "   [2] All events (up to $MaxEvents per log)" -ForegroundColor DarkGray
        $allEv = ((Read-Host '  Choice') -eq '2')
    }
    $script:FileLabel = Split-Path ("$($InputPath[0])".Trim('"', ' ').TrimEnd('\')) -Leaf
    $data = Invoke-KFileParse $InputPath $allEv
    if (-not $data) { return }
    Complete-KResults $data ("File_" + $script:FileLabel) $Action
}

$script:NoDataHint = @{
    BAM_DAM     = 'BAM/DAM exists only on Windows 10 1709+ / Server 2019+ (not on Win7, 8.1, Server 2012 R2, 2016)'
    PCA         = 'PCA launch files exist only on Windows 11 22H2+'
    NotepadTabs = 'Notepad tab state exists only with the Windows 11 Notepad app'
    SRUM        = 'SRUM exists on Windows 8+ client editions (usually absent on Windows Server)'
    Amcache     = 'no Amcache.hve / RecentFileCache.bcf found'
    UserAssist  = 'no UserAssist entries in the loaded user hives'
    ShellBags   = 'no BagMRU entries (no user hives loaded, or the users never browsed folders)'
    DefenderLogs = 'no MPLog files (Defender not used / logs rotated)'
    RemoteAccess = 'no AnyDesk / TeamViewer / ScreenConnect traces'
    NetworkProfiles = 'no NetworkList profiles'
}

function Invoke-KCollection {
    param([string]$CMode, [string]$Root, [string[]]$Mods, [bool]$Minimal = $false)
    $script:EffDays = $Days
    if ($script:EffDays -lt 0) { $script:EffDays = if ($CMode -eq 'Live') { 30 } else { 0 } }
    $script:Timeline.Clear()
    $all = @($script:ModuleTable.Keys | Where-Object { $script:ModuleTable[$_].Modes -contains $CMode })
    $Mods = @($Mods | ForEach-Object { if ($_ -in 'BAM', 'DAM', 'BAM/DAM') { 'BAM_DAM' } else { $_ } } | Select-Object -Unique)
    foreach ($u in @($Mods | Where-Object { $_ -ne 'All' -and $_ -notin $all })) { Write-K "Module '$u' is unknown or not available in $CMode mode - skipped" Warn }
    $selected = @(if ($Mods -contains 'All') { $all } else { $Mods | Where-Object { $_ -in $all } })
    if ($selected -contains 'EventLogs' -and $selected -notcontains 'AuditPolicy' -and $all -contains 'AuditPolicy') { $selected += 'AuditPolicy' }
    if ($Minimal) {
        $needs = @($selected | ForEach-Object { $script:ModuleTable[$_].Needs } | Where-Object { $_ } | Select-Object -Unique)
        Write-K 'Minimal hive loading: user names may appear as SIDs, computer name may be IMAGE.' Warn
    } else { $needs = @('System', 'Software', 'Users', 'Amcache', 'Classes', 'Sam', 'Security') }
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    $script:LogFile = Join-Path $OutputPath 'daleel.log'
    try { Initialize-KContext $CMode $Root $needs }
    catch { Write-K "Init failed: $($_.Exception.Message)" Err; Dismount-KHives; return $null }
    $script:RunLabel = '{0}_{1}' -f $CMode, ($script:Ctx.ComputerName -replace '[^\w-]', '')
    Write-K ("Events : {0} | MaxEvents/log: {1} | Hashing: {2}" -f $(if ($script:EffDays -gt 0) { "last $($script:EffDays) day(s)" } else { 'all' }), $MaxEvents, (-not $NoHash)) Info

    $results = [ordered]@{}
    $n = 0
    try {
        foreach ($m in $selected) {
            $n++
            Write-Progress -Activity "Daleel ($CMode)" -Status $m -PercentComplete ($n / $selected.Count * 100)
            Write-K "$m ..." Info
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                if ($script:ModuleTable[$m].Bulk) { $rows = & $script:ModuleTable[$m].Fn; if ($null -eq $rows) { $rows = @() } }
                else { $rows = @(& $script:ModuleTable[$m].Fn) }
            } catch { $rows = @(); Write-K "$m : $($_.Exception.Message)" Err }
            $sw.Stop()
            if ($rows.Count) { $results[$m] = $rows; Write-K ('{0} : {1} rows ({2:N1}s)' -f $m, $rows.Count, $sw.Elapsed.TotalSeconds) Ok }
            elseif ($CMode -eq 'Live' -and $script:ModuleTable[$m].Admin -and -not (Test-IsAdmin)) { Write-K "$m : no data - needs Administrator" Err }
            else { $why = $script:NoDataHint[$m]; Write-K ("$m : no data" + $(if ($why) { " - $why" } else { "" })) Warn }
        }
    } finally {
        Write-Progress -Activity 'Daleel' -Completed
        Dismount-KHives
        $script:LogFile = $null
    }
    if ($script:Timeline.Count -and $results.Count -gt 1) {
        $out = [ordered]@{ '00_Timeline' = @($script:Timeline | Sort-Object TimestampUTC -Descending) }
        foreach ($k in @($results.Keys)) { $out[$k] = $results[$k] }
        $results = $out
    }
    return $results
}

function Read-KModules {
    param([string]$CMode)
    $avail = @($script:ModuleTable.Keys | Where-Object { $script:ModuleTable[$_].Modes -contains $CMode -and -not $script:ModuleTable[$_].Hidden })
    Write-Host '  [Enter] All modules   or pick numbers:' -ForegroundColor Gray
    for ($i = 0; $i -lt $avail.Count; $i++) { Write-Host ('   [{0,2}] {1,-18} {2}' -f ($i + 1), (Get-KLabel $avail[$i]), $script:ModuleTable[$avail[$i]].Desc) -ForegroundColor DarkGray }
    $s = Read-Host '  Modules (e.g. 1,3,5)'
    if (-not $s) { return @('All') }
    return @($s -split ',' | Where-Object { $_.Trim() -match '^\d+$' -and [int]$_.Trim() -ge 1 -and [int]$_.Trim() -le $avail.Count } | ForEach-Object { $avail[[int]$_.Trim() - 1] })
}

function Read-KHiveMode {
    param([string[]]$Mods)
    if ($Mods -contains 'All') { return $false }
    Write-Host ''
    Write-Host '  Hive loading:' -ForegroundColor Gray
    Write-Host '   [1] Full    - load all hives (resolves user names & computer name)  [default]' -ForegroundColor DarkGray
    Write-Host '   [2] Minimal - load only what the selected modules need (faster)' -ForegroundColor DarkGray
    return ((Read-Host '  Choice') -eq '2')
}

function Show-Banner {
    Clear-Host
    $falcon = @(
        "        ___.-----.__      "
        "   _.--'            '\    "
        "  '--------.____      \   "
        "   \__  \  \_<>_'--.   |  "
        "    '-_  \  /       '. |  "
        "       '-_\/          '   ")
    $word = @(
        ' ____        _           _ '
        '|  _ \  __ _| | ___  ___| |'
        '| | | |/ _` | |/ _ \/ _ \ |'
        '| |_| | (_| | |  __/  __/ |'
        '|____/ \__,_|_|\___|\___|_|'
        "Windows Artifacts Collector & Viewer  v$($script:Version)")
    $vt = $false; try { $vt = [bool]$Host.UI.SupportsVirtualTerminal } catch {}
    $e = [char]27
    Write-Host ''
    for ($i = 0; $i -lt $falcon.Count; $i++) {
        if ($vt) {
            $wc = if ($i -eq 5) { "$e[38;2;159;176;188m" } else { "$e[38;2;242;238;230m" }
            Write-Host ("  $e[38;2;201;164;92m" + $falcon[$i] + $wc + $word[$i] + "$e[0m")
        } else {
            Write-Host ('  ' + $falcon[$i]) -NoNewline -ForegroundColor Yellow
            Write-Host $word[$i] -ForegroundColor $(if ($i -eq 5) { 'Gray' } else { 'White' })
        }
    }
    Write-Host ''
}

function Start-KElevated {
    $script = $PSCommandPath
    if (-not $script) { $script = $MyInvocation.ScriptName }
    if (-not $script -or -not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $script)) { return $false }
    $psExe = (Get-Process -Id $PID).Path
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$script`" -OutputPath `"$OutputPath`""
    try { Start-Process -FilePath $psExe -ArgumentList $argList -Verb RunAs -WorkingDirectory (Get-Location).Path -ErrorAction Stop; return $true }
    catch { Write-K "Elevation cancelled: $($_.Exception.Message)" Warn; return $false }
}

function Start-KMenu {
    $isAdmin = Test-IsAdmin
    if (-not $isAdmin) {
        Show-Banner
        Write-K 'Daleel is NOT running as Administrator.' Err
        Write-Host '  Without admin: Prefetch, Amcache, ShimCache, BAM/DAM, Security events and other users'' data cannot be read.' -ForegroundColor Yellow
        $a = Read-Host '  Restart as Administrator now? (Y/n)'
        if ($a -ne 'n') { if (Start-KElevated) { return } }
    }
    while ($true) {
        Show-Banner
        if ($isAdmin) { Write-Host '  Running as: Administrator' -ForegroundColor Green }
        else { Write-Host '  Running as: NOT Administrator (limited - many artifacts will be missing)' -ForegroundColor Red }
        Write-Host "  Output folder: $OutputPath`n" -ForegroundColor DarkGray
        Write-Host '  [1] Collect from THIS machine (Live)'
        Write-Host '  [2] Collect from an IMAGE (mounted drive, VHD/VHDX, or KAPE/triage folder)'
        Write-Host '  [3] Parse exported artifact file(s) (FTK export: .pf, .evtx, hives, .lnk ...)'
        Write-Host '  [4] Open previous results (viewer)'
        Write-Host '  [5] List modules'
        Write-Host '  [0] Exit'
        $c = Read-Host "`n  Choice"
        if ($null -eq $c) { return }
        switch ($c) {
            '1' {
                $mods = Read-KModules 'Live'
                if ($mods.Count -eq 0) { continue }
                $min = Read-KHiveMode $mods
                $data = Invoke-KCollection 'Live' $env:SystemDrive $mods $min
                Complete-KResults $data $script:RunLabel ''
                Read-Host '  Press Enter to return to menu' | Out-Null
            }
            '2' {
                Write-Host ''
                Write-Host '  Accepted inputs:' -ForegroundColor Gray
                Write-Host '   - Drive letter of a mounted image (Arsenal Image Mounter / FTK Imager), e.g.  F:\' -ForegroundColor DarkGray
                Write-Host '   - .vhd / .vhdx file (mounted read-only automatically)' -ForegroundColor DarkGray
                Write-Host '   - KAPE / triage output folder that contains Windows\System32\config' -ForegroundColor DarkGray
                Write-Host '   - E01 / dd / raw: mount it first with Arsenal or FTK, then give the drive letter' -ForegroundColor DarkGray
                Write-Host '   (single exported files such as SYSTEM or NTUSER.DAT belong to option [3] - Daleel will offer to switch)' -ForegroundColor DarkGray
                $p = Read-Host "`n  Path"
                if (-not $p) { continue }
                try { $root = Resolve-ImageRoot $p } catch {
                    $msg = $_.Exception.Message
                    Dismount-KHives
                    if (Test-KLooksExported $p) {
                        Write-K 'This is not a full image: it looks like exported artifact file(s).' Warn
                        $a = Read-Host '  Parse it as exported files (same as option [3])? (Y/n)'
                        if ($a -ne 'n') { Start-KFileMode @(Split-KPaths $p); Read-Host '  Press Enter to return to menu' | Out-Null; continue }
                    }
                    Dismount-KHives; Write-K $msg Err; Read-Host '  Press Enter' | Out-Null; continue
                }
                Write-K "Windows root found: $root" Ok
                $mods = Read-KModules 'Image'
                if ($mods.Count -eq 0) { Dismount-KHives; continue }
                $min = Read-KHiveMode $mods
                $data = Invoke-KCollection 'Image' $root $mods $min
                Complete-KResults $data $script:RunLabel ''
                Read-Host '  Press Enter to return to menu' | Out-Null
            }
            '3' {
                Write-Host ''
                Write-Host '  Give one file, a folder, or several paths (drag & drop them, or separate with |). Supported:' -ForegroundColor Gray
                Write-Host '   Hives : SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat, Amcache.hve  (type auto-detected)' -ForegroundColor DarkGray
                Write-Host '   Files : .pf  .evtx  .lnk  Jump Lists  $I  $MFT  $J  SRUDB.dat  thumbcache_*.db' -ForegroundColor DarkGray
                Write-Host '           Chrome/Edge History, Firefox places.sqlite, PCA, MPLog, setupapi.dev.log,' -ForegroundColor DarkGray
                Write-Host '           AnyDesk/TeamViewer logs, .rdp, Notepad TabState, PS history, Task XML,' -ForegroundColor DarkGray
                Write-Host '           ActivitiesCache.db, Teams leveldb folder, .ost/.pst (details only)' -ForegroundColor DarkGray
                $p = Read-Host "`n  Path(s)"
                if ($p) { Start-KFileMode @(Split-KPaths $p) }
                Read-Host '  Press Enter to return to menu' | Out-Null
            }
            '4' {
                $items = @(Get-ChildItem -LiteralPath $OutputPath -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -or $_.Extension -eq '.csv' } | Sort-Object LastWriteTime -Descending)
                for ($i = 0; $i -lt $items.Count; $i++) { Write-Host ('   [{0,2}] {1}{2}' -f ($i + 1), $items[$i].Name, $(if ($items[$i].PSIsContainer) { '\' } else { '' })) }
                $s = Read-Host '  Number, or full path to a CSV file / results folder'
                if ($s -match '^\d+$' -and [int]$s -ge 1 -and [int]$s -le $items.Count) { Show-KViewer $items[[int]$s - 1].FullName }
                elseif ($s) { Show-KViewer $s }
            }
            '5' {
                $script:ModuleTable.GetEnumerator() | Where-Object { -not $_.Value.Hidden } | ForEach-Object { [pscustomobject]@{ Module = (Get-KLabel $_.Key); Modes = ($_.Value.Modes -join '+'); Hives = ($_.Value.Needs -join ','); Description = $_.Value.Desc } } | Format-Table -AutoSize | Out-String | Write-Host
                Read-Host '  Press Enter' | Out-Null
            }
            '0' { return }
        }
    }
}

if ($ListModules) {
    $script:ModuleTable.GetEnumerator() | Where-Object { -not $_.Value.Hidden } | ForEach-Object { [pscustomobject]@{ Module = (Get-KLabel $_.Key); Modes = ($_.Value.Modes -join '+'); Hives = ($_.Value.Needs -join ','); Description = $_.Value.Desc } } | Format-Table -AutoSize | Out-String -Width 4096 | Write-Host
    return
}
if ($View) {
    if (-not $Path) { $Path = Get-ChildItem -LiteralPath $OutputPath -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -or $_.Extension -eq '.csv' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName }
    Show-KViewer $Path; return
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

switch ($Mode) {
    'Menu' { Start-KMenu }
    'Live' {
        Show-Banner
        if (-not (Test-IsAdmin)) { Write-K 'Not running as Administrator: many artifacts will be missing.' Warn }
        $data = Invoke-KCollection 'Live' $env:SystemDrive $Modules ([bool]$MinimalHives)
        Complete-KResults $data $script:RunLabel $(if ($NoView) { 'Csv' } else { $Action })
    }
    'Image' {
        Show-Banner
        if (-not $ImagePath) { Write-K '-ImagePath is required in Image mode' Err; return }
        try { $root = Resolve-ImageRoot $ImagePath } catch {
            if (Test-KLooksExported $ImagePath) { Write-K 'Not a full image - parsing it as exported artifact files instead (-Mode File).' Warn; Dismount-KHives; Start-KFileMode @($ImagePath) $(if ($NoView) { 'Csv' } else { $Action }); return }
            Write-K $_.Exception.Message Err; Dismount-KHives; return
        }
        $data = Invoke-KCollection 'Image' $root $Modules ([bool]$MinimalHives)
        Complete-KResults $data $script:RunLabel $(if ($NoView) { 'Csv' } else { $Action })
    }
    'File' {
        Show-Banner
        if (-not $FilePath) { Write-K '-FilePath is required in File mode' Err; return }
        if (-not $Action) { $Action = if ($NoView) { 'Csv' } else { '' } }
        Start-KFileMode $FilePath $Action
    }
}

