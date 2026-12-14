# Executable security and code-quality review

Review date: 2026-12-14

Latest reassessment: after the CSV remediation and report rename. **No new substantiated security vulnerabilities were identified in the reviewed runtime source.** The previous Medium finding is retained below as resolved history, not an open issue.

## Scope

Static review of the Memory Inspector GUI executable's runtime implementation: `MemInspUI\MemInspUI.cpp`, embedded `MemInspUI\MemoryInspector.cpp`, and relevant headers, resources, and project runtime settings. Reviewed areas included worker arguments, process launching/access, report paths and lifecycle, cleanup, input handling, and resource lifetime.

Build scripts, dependency supply-chain security, installers, and development tooling were excluded from the security attack-surface scope. Project build validation was included separately below, as requested. The initial review was read-only; the CSV finding was subsequently remediated on 2026-12-14 at the user's request.

## Current security findings

No open substantiated vulnerabilities were identified during this reassessment. This result is limited to the source-based review described here; it is not a binary security certification.

The reassessment covered worker entry and arguments, target launching, process ownership and PID-reuse checks, untrusted metadata/report parsing, native memory handling, report paths and transactional exports, and cleanup/reparse-point handling. Build scripts were not reviewed as an attack surface.

## Resolved finding history

The severity and line references in this table describe the original pre-fix finding. **Status: remediated and statically rechecked.**

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | MemInspUI\MemoryInspector.cpp | 747-755; 1225-1234 | Spreadsheet formula injection in exported CSV fields | 8/10 |

### 1. Spreadsheet formula injection in exported CSV fields

**Fix date:** 2026-12-14.

**Verified fixed build:** `2026.12.14.21` (x64 Debug), read from the file-version metadata of `x64\Debug\MemInspUI.exe`; executable last written 2026-12-14 at 12:21:29 local time. This is a verified build containing the fix, not a claim that it was the first fixed build. The exact first fixed build number was not recorded during remediation.

For each resolved issue, record its fix date and verified fixed build here. Only identify a first fixed build when supported by recorded build evidence.

**Original evidence (pre-fix line references above):** `CsvField` enclosed values in double quotes and escaped embedded quotes, but did not neutralize spreadsheet formula prefixes. CSV exports use this helper for module names, company, version, product, and paths. Loaded-file metadata can be controlled by the author of an inspected executable or module.

**Prerequisites:** An inspected process contains a module with crafted metadata or a crafted name, a CSV report is exported, and a user opens the report in spreadsheet software that evaluates that cell as a formula. This is a downstream report-consumer issue, not automatic code execution inside Memory Inspector.

**Impact:** A crafted value such as `=HYPERLINK(...)` can become an active spreadsheet formula instead of literal diagnostic text. Depending on the spreadsheet application, settings, and user interaction, this can expose misleading links or cause unintended external requests. CSV quoting prevents delimiter corruption but does not prevent formula interpretation. Arbitrary code execution was not demonstrated.

**Recommendation:** Apply a consistent spreadsheet-safe text encoding to untrusted CSV cells before normal CSV escaping. Account for formula-leading `=`, `+`, `-`, and `@` and relevant leading control characters. Document any added text prefix so consumers understand the distinction between exported literal values and raw metadata. Keep numeric measurement fields numeric.

**Remediation:** `CsvField` now prefixes a literal apostrophe before the original text when its first non-whitespace/control/BOM character is `=`, `+`, `-`, or `@`, or when the cell begins with an ASCII control character. Existing quote escaping remains in place. All existing text-field call sites receive this protection; numeric measurement output is unchanged. The apostrophe may be visible in non-spreadsheet CSV readers. Existing exported reports are not modified.

**Verification status:** Remediation applied and statically rechecked during the latest reassessment. Current `CsvField` protection is at `MemInspUI\MemoryInspector.cpp:747-766`; existing CSV text-field exports use the helper. The remediation appears sound for the stated formula-prefix threat model. Previously completed focused native C++ regression checks and build results are recorded below. No malicious spreadsheet was opened; spreadsheet-specific interpretation was not tested.

## Code-quality assessment

No additional high-confidence quality defects were identified in the reviewed scope. This is not a guarantee of defect-free code. The CSV serialization helper retains embedded-quote escaping and now includes formula-prefix protection. The original issue was missing spreadsheet-safety handling, not a general CSV delimiter-escaping defect.

## Build testing

- Ran the Visual Studio project build for `MemInspUI\MemInspUI.vcxproj` again during the latest reassessment.
- Result: **Build successful**. No production code was changed by this reassessment.
- Prior remediation validation (not rerun during this reassessment): compiled and ran a focused native C++ harness including the actual inspector source; **21 exact-output CSV regression cases passed**. Cases covered all four formula prefixes, leading spaces/tabs/CR/LF/BOM, leading controls without formulas, quoted formula arguments, empty text, ordinary metadata and paths, commas, embedded quotes, and multiline text.
- Confirmed numeric measurement serialization remains outside `CsvField` and was not changed.
- Build validation establishes compilation/link success for the selected project configuration; it does not establish runtime security by itself.
- No full runtime regression suite, fuzzing, malicious-target testing, spreadsheet execution testing, or penetration testing was performed for this review.

## Limitations and disposition

This was a static source review of the executable implementation with build validation, not binary reverse engineering, a security certification, or an exhaustive audit. Parent-directory ACL behavior and runtime race conditions were not dynamically tested. No Git repository metadata was available for change attribution. No new substantiated findings were identified. The previous Medium finding has been remediated in source; spreadsheet-application-specific validation remains a limitation. Intended same-user process inspection and diagnostic reports containing machine/user/path information were not treated as vulnerabilities without a concrete security-boundary violation. Spreadsheet behavior varies by application and configuration.
