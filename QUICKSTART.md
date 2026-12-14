# Memory Inspector GUI: quick start

## Before you begin

Run `MemInspUI.exe` from a writable folder. The application can inspect both 32-bit and 64-bit processes. The target must be running under the same user and accessible to the inspector. No separate MemoryInspector executable is needed. See the [README](README.md) for build and runtime requirements.

## Choose an appearance

Open **File > Settings** and select **System**, **Light mode**, or **Dark mode**. Your choice takes effect immediately and is remembered for next time. The default is **System**, which follows the Windows app theme. Windows high-contrast colors take priority.

## Run an inspection

1. Choose one **Inspection source** with the radio buttons:
   - Select **Use running process (PID)** and enter the process ID. You can find it on the **Details** tab in Task Manager.
   - Select **Launch executable**, choose an executable with **Browse**, and the GUI will launch it when you select **Inspect**. It starts without command-line arguments and uses its own folder as its working directory. Start applications requiring arguments or elevation separately, then inspect them using the PID source.
   - Select **Use process name (snapshot)** and enter an executable name such as `notepad.exe` to inspect matching instances and see combined totals. Matching is case-insensitive; the `.exe` extension is optional. Paths and wildcards are not supported.
   - Select **All current-user processes (snapshot)** to inspect processes owned by the current user and see combined totals. No process name or PID is needed.
   Only the input for the selected source is enabled.
2. For executable and PID sources, select a mode. The process-name and current-user sources support snapshots only:
   - **Snapshot** collects a single set of measurements.
   - **Observe for minutes** samples modules approximately once per second until the specified positive whole number of minutes has elapsed.
   - **Observe until target exits** samples modules until the process exits.
3. Select **Inspect**. An animated bar at the top of the window and an "Inspection in progress" message indicate that inspection is running. The bar remains visible when you scroll; it indicates activity, not percentage complete. Wait for the status to show completion; the window remains responsive. The report pane contains inspection results, not the target application's output.
4. Review the **Memory usage** boxes and the report. If warnings are reported, select **View warnings** to read them in a separate window. Scroll the window to reach controls on smaller screens.

Closing during an inspection asks for confirmation before stopping the worker and may interrupt exports. The GUI does not stop a target it launched when an inspection ends or is cancelled. Short-lived processes can exit before the initial inspection completes.

## Understand the report

Start by checking the **Process Information** section to confirm the PID, executable path, architecture, and user. **Environment** records system and account information. In observation mode, the header also reports the duration, status, elapsed time, and number of successful samples.

### Memory usage

| Field | Meaning |
| --- | --- |
| Working Set / Peak Working Set | The process's resident physical-memory working set and its recorded peak. The working set includes shared pages. |
| Private Bytes | The process's private committed memory. It is not the same as resident physical memory. |
| Memory used by Potentially Injected Modules / Windows Hotpatch Modules | Estimated resident working-set bytes for modules matching each classification. These totals include shared pages and are not private or exclusive usage. |
| Peak Memory used by Potentially Injected Modules / Windows Hotpatch Modules | The largest class total found in the initial and successful observation samples; in snapshot mode this is based on the single sample. These sampled peaks can miss short-lived spikes. |
| Pagefile Usage / Peak Pagefile Usage | Process commit charge and its recorded peak, not the number of bytes physically stored in a page file. |
| Virtual Size / Virtual Committed / Virtual Reserved | The process's committed plus reserved address space, and its committed and reserved portions. Free regions are excluded; these are not physical-memory usage. |
| Paged Pool / Non-Paged Pool | Kernel pool usage attributed to the process, for pageable and non-pageable pool respectively. |

The general process memory counters and address-space values are collected at the start of inspection; observation refreshes module information and resident usage. The target is not suspended, so measurements are sequential and can change between reads. Values shown as unavailable are not zero: check the warnings for details.

For process-name and current-user snapshots, the total combines processes sampled sequentially, not at the same instant. Shared pages may be counted for more than one process, and sums of individual process peaks are not the peak combined usage at one time. The current-user snapshot excludes the inspector worker and filters the Windows process list by user SID before opening candidates. System processes, other accounts, and entries without an owner SID are skipped without inspection warnings. If an identified current-user process cannot be queried or inspected, the GUI labels the total partial and warnings describe the exclusions. It includes only successful inspections; a missing measurement is not assumed to be zero.

### Modules and classifications

- **Module Summary** counts loaded modules, Microsoft and non-Microsoft modules, potentially injected modules, and Windows hotpatch modules. Microsoft classification uses company metadata, not signature verification; missing company metadata is counted as non-Microsoft.
- **CLR Detection** looks for known CLR module names and reports their version when available. Not detecting one is not proof that no managed runtime is present.
- **Full Module List** provides module names, paths, image sizes, resident usage, version details, and any classification reasons. **Largest Modules By Resident Working Set** orders modules by estimated resident usage; image size is not the same as resident usage.
- **Windows Hotpatch Modules** lists modules matched by hotpatch naming or path indicators. These are excluded from the potentially injected classification.
- **Potentially Injected Modules** lists modules matched by heuristics, such as a path outside the Windows and application directories or certain vendor/name patterns. Review the listed reasons, path, and vendor in context. A flag does **not** prove injection or malicious activity; legitimate modules can be flagged and other injected code may not be detected.
- **Warnings** identifies unavailable information and collection problems. A target exiting during observation is reported; the last available module snapshot is retained. Incomplete later module observations are skipped with a warning instead of replacing that snapshot. An incomplete initial snapshot is reported with warnings.

## Save or discard reports

The GUI creates a session report folder beside its executable. Individual reports are named `<machine_name>_<EXE_name>_<PID>.txt` and `<machine_name>_<EXE_name>_<PID>.csv`, for example `DESKTOP_notepad.exe_1234.txt`. Repeated text reports receive a numeric suffix. The CSV is overwritten by a later inspection of the same executable and PID in the same session. Aggregate snapshots also produce a `MemoryReport_Total_<number>.txt` report.

When closing, choose **Yes** to copy reports to a selected folder, **No** to delete the session reports, or **Cancel** to keep the application open. Existing destination files are not overwritten. If copying fails, the original reports remain in the session folder, although some files may already have been copied. Successful saving or discarding removes the session reports and temporary exports; an abnormal termination can leave the folder for manual recovery.

Reports can contain sensitive computer, account, and file-path information. Review them before sharing.

## Troubleshooting

- **Cannot open or inspect the target:** Verify the PID, that the process is still running, that it belongs to the same user, and that your account has access.
- **Target exited / incomplete modules:** A process can exit or load and unload modules while being inspected. Review warnings, keep the target running longer if possible, and retry. Observation keeps the last available module snapshot when the target exits.
- **Missing version or memory values:** Check **View warnings** and the report. Some modules have no version metadata or become unavailable during collection; unavailable values should not be treated as zero.
- **Cannot write or save reports:** Check write permission for the folder containing the GUI and the selected destination. Choose a destination without files of the same name; existing files are not overwritten.
