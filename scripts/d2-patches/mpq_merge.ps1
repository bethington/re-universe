# MPQ Merge Helper - merges files from source MPQ into target MPQ
# Uses 32-bit StormLib.dll via P/Invoke
# Must be run with 32-bit PowerShell: C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
param(
    [Parameter(Mandatory=$true)][string]$SourceMpq,
    [Parameter(Mandatory=$true)][string]$TargetMpq,
    [string]$StormLibPath = "C:\pd2\ProjectD2\StormLib.dll",
    [string]$TempDir = "C:\tmp\mpq_merge_temp",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# Copy StormLib to temp for reliable loading
$stormTemp = Join-Path ([System.IO.Path]::GetTempPath()) "StormLib.dll"
Copy-Item $StormLibPath $stormTemp -Force
$env:PATH = "$([System.IO.Path]::GetDirectoryName($stormTemp));$env:PATH"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public class SFile {
    [DllImport("StormLib.dll", CharSet=CharSet.Ansi, SetLastError=true)]
    public static extern bool SFileOpenArchive(string name, uint priority, uint flags, out IntPtr handle);

    [DllImport("StormLib.dll")]
    public static extern bool SFileCloseArchive(IntPtr handle);

    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileExtractFile(IntPtr handle, string archiveName, string destPath, uint searchScope);

    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileHasFile(IntPtr handle, string fileName);

    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileAddFileEx(IntPtr handle, string fileName, string archivedName, uint flags, uint compression, uint compressionNext);

    [DllImport("StormLib.dll")]
    public static extern bool SFileSetMaxFileCount(IntPtr handle, uint maxCount);

    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileRemoveFile(IntPtr handle, string fileName, uint searchScope);

    [DllImport("StormLib.dll")]
    public static extern bool SFileCompactArchive(IntPtr handle, string listFile, bool reserved);

    [DllImport("StormLib.dll")]
    public static extern bool SFileFlushArchive(IntPtr handle);

    [DllImport("StormLib.dll")]
    public static extern uint SFileGetMaxFileCount(IntPtr handle);
}
'@

# Create temp directory
if (Test-Path $TempDir) { Remove-Item $TempDir -Recurse -Force }
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

# Step 1: Open source MPQ (read-only) and extract listfile
$hSource = [IntPtr]::Zero
$ok = [SFile]::SFileOpenArchive($SourceMpq, 0, 0x100, [ref]$hSource)
if (-not $ok) {
    Write-Error "Failed to open source: $SourceMpq (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))"
    exit 1
}
Write-Host "Opened source: $SourceMpq"

$listFile = Join-Path $TempDir "listfile.txt"
$ok = [SFile]::SFileExtractFile($hSource, "(listfile)", $listFile, 0)
if (-not $ok -or -not (Test-Path $listFile)) {
    [SFile]::SFileCloseArchive($hSource) | Out-Null
    Write-Error "Source MPQ has no listfile"
    exit 1
}

$sourceFiles = Get-Content $listFile | Where-Object { $_.Trim() -ne "" }
Write-Host "Source files: $($sourceFiles.Count)"

# Step 2: Extract all files from source
$extracted = @()
foreach ($file in $sourceFiles) {
    $safeName = $file.Replace('\', '_').Replace('/', '_')
    $destPath = Join-Path $TempDir $safeName
    $ok = [SFile]::SFileExtractFile($hSource, $file, $destPath, 0)
    if ($ok) {
        $extracted += @{ ArchiveName = $file; DiskPath = $destPath }
        if (-not $DryRun) {
            Write-Host "  Extracted: $file"
        }
    } else {
        Write-Host "  SKIP (extract failed): $file"
    }
}
[SFile]::SFileCloseArchive($hSource) | Out-Null
Write-Host "Extracted $($extracted.Count) files from source"

if ($DryRun) {
    Write-Host "DRY RUN - would merge $($extracted.Count) files into $TargetMpq"
    Remove-Item $TempDir -Recurse -Force
    exit 0
}

# Step 3: Open target MPQ (read-write)
$hTarget = [IntPtr]::Zero
$ok = [SFile]::SFileOpenArchive($TargetMpq, 0, 0, [ref]$hTarget)
if (-not $ok) {
    Write-Error "Failed to open target: $TargetMpq (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))"
    Remove-Item $TempDir -Recurse -Force
    exit 1
}
Write-Host "Opened target: $TargetMpq"

# Ensure enough file slots
$currentMax = [SFile]::SFileGetMaxFileCount($hTarget)
$needed = $currentMax + $extracted.Count + 10
if ($needed -gt $currentMax) {
    [SFile]::SFileSetMaxFileCount($hTarget, $needed) | Out-Null
    Write-Host "Increased max file count: $currentMax -> $needed"
}

# Step 4: Add/replace files in target
$MPQ_FILE_COMPRESS = 0x00000200
$MPQ_FILE_REPLACEEXISTING = 0x80000000
$MPQ_COMPRESSION_ZLIB = 0x02
$added = 0
$replaced = 0

foreach ($entry in $extracted) {
    $flags = $MPQ_FILE_COMPRESS
    $hasExisting = [SFile]::SFileHasFile($hTarget, $entry.ArchiveName)
    if ($hasExisting) {
        [SFile]::SFileRemoveFile($hTarget, $entry.ArchiveName, 0) | Out-Null
        $replaced++
    }
    
    $ok = [SFile]::SFileAddFileEx($hTarget, $entry.DiskPath, $entry.ArchiveName, $flags, $MPQ_COMPRESSION_ZLIB, $MPQ_COMPRESSION_ZLIB)
    if ($ok) {
        $added++
        $action = if ($hasExisting) { "Replaced" } else { "Added" }
        Write-Host "  $action`: $($entry.ArchiveName)"
    } else {
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Host "  FAILED: $($entry.ArchiveName) (error $err)"
    }
}

# Step 5: Flush and close
[SFile]::SFileFlushArchive($hTarget) | Out-Null
[SFile]::SFileCloseArchive($hTarget) | Out-Null

# Cleanup
Remove-Item $TempDir -Recurse -Force

Write-Host ""
Write-Host "Merge complete: $added added ($replaced replaced) into $TargetMpq"
