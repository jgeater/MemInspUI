# Memory Inspector GUI

A Windows desktop interface for [MemoryInspector](https://github.com/jgeater/MemoryInspector). The inspector is built into the GUI executable; no separate MemoryInspector executable is required. Each inspection runs in an isolated worker instance of the same executable.

See the [Quick Start Guide](QUICKSTART.md) for step-by-step instructions and help interpreting reports. See the [Changelog](CHANGELOG.md) for development history and recorded build verification.

## Build and run

1. Open `MemInspUI.slnx` in Visual Studio 2026 with the **Desktop development with C++** workload and a Windows SDK installed.
2. Select the x64 platform and a configuration, then build the solution.
3. Run `MemInspUI.exe` from a writable directory. The application creates a separate report folder beside the executable for each session.

The x64 application can inspect both 32-bit and 64-bit processes. A Release build may require the matching Microsoft Visual C++ Redistributable on another machine. The target process must be accessible and owned by the same user.

The executable's file and product versions use `year.month.day.daily-build-number`, based on the local build date. The daily counter is shared across configurations and architectures for the current Windows user and stored under `%LOCALAPPDATA%\MemInspUI\BuildVersionCounters`. It resets each day and is limited to 65535. It increments when the project's build runs, including incremental builds; builds skipped as up to date by Visual Studio do not increment it. The product name, copyright, and version are available in the executable's file properties; the version also appears in **Help > About**.

## Appearance

Choose **File > Settings > System**, **Light mode**, or **Dark mode**. Changes apply immediately and are restored on startup. **System** follows the Windows app theme and is the default when no preference has been saved. Windows high-contrast colors take priority over the selected theme. Native Windows menus and system dialogs may retain their Windows appearance.

The preference is stored per user in `HKEY_CURRENT_USER\Software\MemoryInspector`, as the `Theme` DWORD: `0` = System, `1` = Light mode, `2` = Dark mode. If saving fails, an error is shown and the previous selection remains active.

## Inspect a process

1. Choose one **Inspection source** with the radio buttons:
   - **Launch executable**: browse for an executable. It will be launched when you select **Inspect**.
   - **Use running process (PID)**: enter an existing PID, for example from Task Manager's Details tab. No new target is launched.
   - **Use process name (snapshot)**: enter an executable name, such as `notepad.exe`, to snapshot all matching processes and show their combined memory usage.
   - **All current-user processes (snapshot)**: inspect processes owned by the current user and show their combined memory usage.
   Only the field for the selected source is enabled.
2. For executable and PID sources, choose **Snapshot**, **Observe for minutes** (enter a positive whole number), or **Observe until target exits**. The process-name and current-user sources support snapshots only.
3. Select **Inspect**. The window remains responsive while inspection runs. The report pane displays the inspection report, not the target application's output.

The launched executable receives no command-line arguments and uses its own directory as its working directory. Applications requiring elevation or arguments may need to be started separately and inspected by PID. A short-lived target may exit before inspection completes. A target launched by the GUI is not stopped when inspection finishes, fails, or is cancelled.

The **Memory usage** section shows separate boxes for working set, peak working set, private bytes, injected-module and Windows hotpatch-module usage and peaks, pagefile usage and peak, paged pool, and non-paged pool. Values come from the completed report and may be unavailable. The interface adjusts to Windows display scaling and window size; use the window scrollbar or mouse wheel on smaller screens. The report has its own scrollbars.

When inspection completes with warnings, select **View warnings** beside the status to open them in a separate window. During observation, if the target exits while modules are being read, the last available module snapshot is retained. Incomplete later module observations are skipped with a warning; an incomplete initial snapshot is reported with warnings. Closing the window during inspection asks for confirmation before stopping the worker and may interrupt report exports.

## Reports and interpretation

Text reports and module CSV files are written to the session folder beside the GUI executable. Individual reports are named `<machine_name>_<EXE_name>_<PID>.txt` and `<machine_name>_<EXE_name>_<PID>.csv`, for example `DESKTOP_notepad.exe_1234.txt`. Repeated text reports add a numeric suffix (such as `_1`) rather than overwriting a report. A subsequent inspection of the same executable and PID in that session overwrites its CSV. When closing, choose whether to copy reports to another folder or delete them; **Cancel** keeps the application open. Existing destination files are not overwritten. If copying fails, the original reports remain available and any already-copied files remain at the destination. After a successful save, or if you choose not to save, session reports and temporary exports are deleted. Other sessions and pre-existing reports are not deleted. An abnormal termination may leave a session folder for manual recovery.

For process-name and current-user snapshots, the application enumerates instances and inspects them sequentially; totals are not a simultaneous system-wide measurement. Summed working sets and module totals can count shared pages more than once. Summed per-process peaks are not a simultaneous combined peak. The current-user snapshot excludes the inspector worker and filters the Windows process list by user SID before opening any candidate. System processes, other accounts, and entries without an owner SID are skipped without inspection warnings. If an identified current-user process cannot be queried or inspected, the total is labeled partial and warnings list the exclusions. A partial total includes only successful inspections; unavailable measurements are not treated as zero. Aggregate reports use `MemoryReport_Total_<number>.txt`, alongside individual reports and CSVs.

Module classifications are heuristics, not proof of injection or malicious activity. Module memory totals estimate resident working-set bytes and include shared pages; they are not private or exclusive usage. Measurements are sequential snapshots rather than an atomic view of the process. Reports can contain sensitive machine, user, and file-path information. See the original project's documentation for more about permissions, measurements, and classification.

## Known inspection limitations and warnings

Owning a process does not guarantee permission to inspect its memory. These warnings can occur even after system and other-account processes have been filtered out:

| Warning | Meaning and guidance |
| --- | --- |
| **Windows error 5 (Access denied)** from `OpenProcess` | Windows denied the access required for inspection. Process permissions, a protected process, or application self-protection may be responsible; the error alone does not identify which. If the target is elevated, running the inspector elevated under the same account may help where permitted, but it does not guarantee access or bypass protection. Do not disable application or security protections to obtain a report. |
| **Windows error 299 (Partial copy)** from `EnumProcessModulesEx` or another module read | Windows could not read all required module data. This can happen when a process is starting, exiting, or changing its module list. It can also be encountered with suspended processes, particularly before their loader has initialized; suspension alone does not prove the cause. If appropriate, bring the application into normal use and retry once it is running and initialized. The inspector does not force suspended processes to resume. |
| **The target process exited before diagnostics completed** | The process ended while being inspected. Retry with a longer-running instance if needed. |

There is no guaranteed nonintrusive fix for an inaccessible or unreadable target. The inspector does not bypass process protection, change target permissions, or resume suspended applications. Persistent failures remain visible rather than being hidden or replaced with zero measurements.

For **All current-user processes**, failed inspections are excluded and the result is labeled **partial total**; it represents only successfully inspected processes, not the complete memory usage of the account. For **Use process name**, a failed instance makes the aggregate values unavailable. Review **View warnings** and the individual reports before comparing totals. Module measurements may also be unavailable even when general process memory counters can be read.

## Attribution

The vendored inspector source is based on upstream commit `86fb44c519fb9b934530d826e943ef8fa06ae762`, with changes for embedded session exports and observation handling. It is distributed under its [MIT license](MemInspUI/MemoryInspector.LICENSE.txt), also available in **Help > About > License**.
