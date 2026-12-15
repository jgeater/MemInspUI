# Changelog

Entries are grouped by development date, not published releases. Exact feature-to-build mappings were not recorded for every build; no unverified daily build numbers are assigned below.

## Unreleased

### Added

- **File > Settings > System / Light mode / Dark mode**, with immediate theme switching and startup restoration.
- Per-user theme persistence in the `Theme` DWORD under `HKEY_CURRENT_USER\Software\MemoryInspector`; missing settings default to System.
- System-theme change handling and high-contrast color priority.
- Verified live background palette changes, missing-setting default, and all three selections across application restarts.

### Fixed

- Neutralized spreadsheet formula prefixes in exported CSV text fields, including formulas after leading whitespace/control characters. Potentially dangerous cells receive a leading apostrophe, which may be visible in non-spreadsheet readers. Numeric memory measurements remain unchanged. Verified with 21 exact-output native regression cases and a successful project build; updated the security review with remediation status.
- Corrected unreadable inspection-source radio-button and group captions in dark mode by using palette-aware rendering.
- Increased the contrast of disabled control text in dark mode.
- `ReadModules` no longer aborts an in-progress observation session when `EnumProcessModulesEx` hits a transient (non-exit) failure. Previously that path threw an uncaught error instead of following the same "mark the sample incomplete and keep going" rule used by the function's other module-read failures, which could silently discard an entire long-running observation's accumulated peak data.
- `ReadModules` now retries `GetModuleFileNameExW` and `GetModuleInformation` a few times (with a brief pause) when they fail with `ERROR_INVALID_HANDLE` or `ERROR_PARTIAL_COPY` on a module that is still present in the enumerated list. This recovers module name/size/resident-byte details that were previously lost to the common race where a module unloads in the short window between enumeration and the per-module read, reducing spurious "Windows error 6" warnings and `Unavailable (see warnings)` module entries on otherwise-healthy, still-running processes.

### Changed

- Consolidated three duplicated injected/hotpatch resident-byte aggregation loops (initial snapshot, each observation sample, and final report summary) into one shared helper to remove copy/paste drift risk.
- Consolidated two duplicated font-creation blocks (initial appearance setup and DPI-change handling) into one shared helper.
- Named the layout breakpoints and chained vertical-offset constants used in `LayoutControls` instead of leaving them as unexplained inline literals, to make the control positioning easier to review and adjust safely.
- Restored partial totals for **All current-user processes (snapshot)**: valid measurements from accessible processes are now retained when another process has unavailable module-level data, instead of causing the affected aggregate cards to show `Unavailable`.

### Documentation

- Documented Windows error 5 (access denied), including protected and self-protecting processes.
- Documented Windows error 299 (partial copy), including possible startup, exit, module-list changes, and suspended-process limitations.
- Clarified that the inspector does not bypass protection, change target permissions, or resume suspended applications, and explained incomplete aggregate results.

## 2026-12-14

Latest verified local Debug executable: **2026.12.14.13**, built at 10:36 local time. This identifies the inspected binary, not a published release. The documentation updates above were made afterward.

### Added

- Mutually exclusive inspection-source radio buttons, enabling only the selected source's inputs.
- **Use process name (snapshot)** to snapshot matching instances and display combined memory totals. Matching is case-insensitive and accepts names with or without `.exe`.
- **All current-user processes (snapshot)** to inspect processes owned by the current account and show combined totals.
- Aggregate reports alongside individual process reports and module CSV exports.
- Explicit partial-total labeling when current-user processes cannot be inspected.
- An animated activity bar pinned to the top of the window and an inspection-in-progress message. The activity indicator stops on completion or failure and does not represent a percentage.

### Changed

- Expanded the source-selection layout to prevent its caption and inputs from overlapping.
- Restricted process-name and current-user aggregate sources to snapshot mode.
- Named individual TXT and CSV exports `<machine_name>_<EXE_name>_<PID>`, retaining numeric suffixes for repeated text reports and replacement of the same process's CSV within a session.
- Updated saving and cleanup to recognize the renamed exports while retaining recognition of older session filename formats.
- Extended the README and Quick Start Guide for source selection, aggregation, report names, and inspection activity.

### Fixed

- Completed the interrupted process-name worker implementation that caused an undefined-function build failure.
- Filtered current-user candidates by owner SID from the Windows process list before opening them. System processes, other accounts, and entries without an owner SID are skipped without inspection warnings.
- Added creation-time checks for current-user candidates to detect PID reuse between discovery and inspection.
- Preserved unavailable aggregate module measurements instead of substituting zero.

### Verification recorded

- Successful project builds after implementation changes.
- Process-name aggregation exercised with two matching test processes, plus a no-match case.
- Current-user aggregation checked against 142 individual reports, including working-set arithmetic within display-rounding tolerance.
- Current-user radio-button selection and input enablement exercised in the running GUI.
- Ownership filtering checked against a live process list: 148 reported PID entries belonged to the current user, with 236 foreign or unowned entries excluded.
- Renamed TXT/CSV exports and repeated-inspection filename collisions checked.
- Activity indicator checked while idle, during inspection, and after completion.

## 2026-12-10

### Added

- Executable product name and copyright metadata.
- Automated Windows file and product versions in `year.month.day.daily-build-number` format, generated during builds using a per-user daily counter.
- Generated version display in the About dialog.
- A Quick Start Guide explaining inspection modes, memory measurements, module classifications, warnings, saving, and troubleshooting.

### Changed

- Replaced the executable and title-bar icon with the supplied icon asset.
- Initially changed text report names from timestamp-based names to `<machine_name>_<PID>.txt`, with numeric collision suffixes. This naming was superseded on December 14 by names including the executable.
- Reorganized the README around build instructions, inspection workflow, reporting, and attribution.
- Updated documentation for x64-only distribution and support for inspecting both 32-bit and 64-bit targets.

### Fixed

- Detected target termination during module reads rather than continuing through a long series of unavailable module entries.
- Retained the last available module snapshot when a target exits during observation.
- Skipped incomplete subsequent module observations with a warning instead of replacing the previous snapshot.
- Continued reporting incomplete initial snapshots and genuine collection failures explicitly.

### Verification recorded

- Build metadata verified in generated executables; observed versions included **2026.12.10.1** through **2026.12.10.6** during metadata/versioning validation. Later builds on this date were not individually catalogued.
- Daily counter tested across build configurations and with concurrent generation.
- Executable icon compared with the supplied icon.
- Snapshot and observe-until-exit runs exercised; module-read failures for Windows errors 6 and 299 simulated.
- Report naming, repeated inspections, and session report recognition/copying checked.

## Initial GUI development (individual dates and build numbers not recorded)

### Added

- Native Windows GUI around MemoryInspector.
- PID inspection and launching a selected executable for inspection.
- Built-in inspector using an isolated worker instance of the GUI executable, removing the separate MemoryInspector executable dependency.
- Inspection report output in the GUI rather than target application output.
- Snapshot, timed observation, and observation-until-exit workflow.
- A separate warnings window accessible through **View warnings**.
- Eleven memory-summary boxes covering working set, peaks, private bytes, classified module usage, pagefile usage, and kernel pools.
- Per-session report folders and a close-time save/discard/cancel prompt.
- Copying reports to a chosen folder without overwriting existing destination files, followed by session cleanup after saving or discarding.
- A refreshed interface with responsive summary columns, scrolling, and per-monitor DPI handling.
- Embedded upstream MIT license access through the About dialog.

### Behavior retained

- A target launched by the GUI is not stopped when inspection finishes or is cancelled.
- Other sessions and pre-existing reports are not deleted during cleanup.
- Module classifications remain heuristic and do not prove injection or malicious activity.
