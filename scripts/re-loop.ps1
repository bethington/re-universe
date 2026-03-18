param(
    [string]$Program = "D2Game.dll",
    [int]$Count = 10,
    [string]$Target = "",
    [ValidateSet("auto", "callee_first", "high_xref", "neighborhood", "worst_score")]
    [string]$Strategy = "auto",
    [switch]$Copy
)

$optionalTarget = if ([string]::IsNullOrWhiteSpace($Target)) { "(none)" } else { $Target }

$prompt = @"
Follow docs/prompts/FUNCTION_DOC_WORKFLOW_V4.md exactly.

Target program: $Program
Mode: RE loop
Stop condition: document $Count undocumented FUN_* functions, then stop
Optional target: $optionalTarget
Selection strategy: $Strategy

Rules:
- Apply all changes directly in Ghidra (no filesystem edits for RE results).
- For each function, execute Steps 1-7 from V5 in order.
- If get_current_selection or analyze_for_documentation fails, use equivalent fallback endpoints and continue.
- Use batch operations required by V5 (rename_variables, batch_set_comments).
- Run analyze_function_completeness exactly once at the end of each function.
- Save program after each completed function.

Output format per function:
DONE: <FunctionName>
Changes: <short summary>
Score: <N% with unfixable deductions note if any>
"@

if ($Copy) {
    if (Get-Command Set-Clipboard -ErrorAction SilentlyContinue) {
        $prompt | Set-Clipboard
        Write-Output "Prompt copied to clipboard."
    } else {
        Write-Output "Set-Clipboard not available; printing prompt instead."
        Write-Output $prompt
    }
} else {
    Write-Output $prompt
}
