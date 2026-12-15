param(
    [string]$MapPath = ".\output\duplicate_rename_map_d2common.csv",
    [string]$Program = "/LoD/1.07/D2Common.dll",
    [string]$Server = "http://127.0.0.1:8089",
    [switch]$DryRun = $true,
    [switch]$ConvertPseudo
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-JsonPost {
    param(
        [string]$Uri,
        [hashtable]$Body
    )
    return Invoke-RestMethod -Method Post -Uri $Uri -ContentType "application/json" -Body ($Body | ConvertTo-Json)
}

if (-not (Test-Path $MapPath)) {
    throw "Map file not found: $MapPath"
}

$rows = Import-Csv $MapPath
if (-not $rows -or $rows.Count -eq 0) {
    throw "Map file is empty: $MapPath"
}

$renameRows = @($rows | Where-Object { $_.Action -eq "rename_function" })
$pseudoRows = @($rows | Where-Object { $_.Action -eq "convert_to_data_label" })

Write-Host "Map loaded: $($rows.Count) rows" -ForegroundColor Cyan
Write-Host "Rename rows: $($renameRows.Count)" -ForegroundColor Cyan
Write-Host "Pseudo rows: $($pseudoRows.Count)" -ForegroundColor Cyan
Write-Host "DryRun: $DryRun | ConvertPseudo: $ConvertPseudo" -ForegroundColor Cyan

$ok = 0
$fail = 0

foreach ($r in $renameRows) {
    $addr = "0x$($r.Address)"
    $newName = $r.ProposedName
    if ($DryRun) {
        Write-Host "[DRY] rename_function_by_address $addr -> $newName" -ForegroundColor Yellow
        continue
    }

    try {
        $body = @{
            function_address = $addr
            new_name = $newName
            program = $Program
        }
        $null = Invoke-JsonPost -Uri "$Server/rename_function_by_address" -Body $body
        $ok++
        Write-Host "[OK] $addr -> $newName" -ForegroundColor Green
    }
    catch {
        $fail++
        Write-Host "[FAIL] rename $addr -> $newName : $($_.Exception.Message)" -ForegroundColor Red
    }
}

if ($ConvertPseudo) {
    foreach ($r in $pseudoRows) {
        $addr = "0x$($r.Address)"
        $newLabel = $r.ProposedName

        if ($DryRun) {
            Write-Host "[DRY] delete_function $addr" -ForegroundColor Yellow
            Write-Host "[DRY] create_label $addr -> $newLabel" -ForegroundColor Yellow
            continue
        }

        try {
            $null = Invoke-JsonPost -Uri "$Server/delete_function" -Body @{ address = $addr; program = $Program }
            $null = Invoke-JsonPost -Uri "$Server/create_label" -Body @{ address = $addr; name = $newLabel; program = $Program }
            $ok++
            Write-Host "[OK] pseudo->label $addr -> $newLabel" -ForegroundColor Green
        }
        catch {
            $fail++
            Write-Host "[FAIL] pseudo conversion $addr : $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

Write-Host "Done. OK=$ok FAIL=$fail" -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 }
