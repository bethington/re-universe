# RE_LOOP_CODEX

Codex-compatible reverse engineering loop prompt for Ghidra MCP.

## Purpose

Use this when you want Codex to repeatedly document functions using the V4 function workflow, with clear stop conditions and reproducible output.

## How To Use

1. Start Ghidra MCP server in CodeBrowser.
2. Ensure the target program is open in Ghidra.
3. In Codex, send the prompt template below (or generate it with `scripts/re-loop.ps1`).

## Prompt Template

```text
Follow docs/prompts/FUNCTION_DOC_WORKFLOW_V4.md exactly.

Target program: <PROGRAM_NAME>
Mode: RE loop
Stop condition: document <COUNT> undocumented FUN_* functions, then stop
Optional target: <0xADDRESS or empty>
Selection strategy: <callee_first|high_xref|neighborhood|worst_score|auto>

Rules:
- Apply all changes directly in Ghidra (no filesystem edits for RE results).
- For each function, follow the V4 workflow sections in order: Initialize, Classify, Type Audit, Verify Decompiler, Control Flow Mapping, Structure ID, Name+Prototype, Variables, Globals, Plate Comment, Inline Comments.
- If get_current_selection or analyze_function_complete fails, use equivalent fallback endpoints and continue.
- Use batch operations (rename_variables, batch_set_comments).
- Run analyze_function_completeness exactly once at the end of each function.
- Save program after each completed function.

Output format per function:
DONE: <FunctionName>
Changes: <short summary>
Score: <N% with unfixable deductions note if any>
```

## Recommended Invocation

Use the launcher script:

```powershell
.\scripts\re-loop.ps1 -Program D2Game.dll -Count 10
```

Then paste the generated prompt into Codex.
