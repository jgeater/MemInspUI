// MemInspUI.cpp : Defines the entry point for the application.
//

#include "framework.h"
#include "MemInspUI.h"

#include <commdlg.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <algorithm>
#include <climits>
#include <limits>
#include <string>
#include <vector>

#pragma comment(lib, "Comdlg32.lib")
#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "Uxtheme.lib")
#pragma comment(lib, "Dwmapi.lib")
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

// Compile the inspector into this executable and rename its entry point so GUI workers
// can call it in-process for aggregate snapshots as well as launch the GUI in worker mode.
std::wstring inspectorOutputDirectory;
#define MEMINSPUI_EMBEDDED
#define wmain MemoryInspectorMain
#include "MemoryInspector.cpp"
#undef wmain
#undef MEMINSPUI_EMBEDDED

#define MAX_LOADSTRING 100

extern HINSTANCE hInst;

namespace
{
    enum ControlId { TargetPid = 1003, Mode, Minutes, Run, Output, Status, TargetPath, BrowseTarget, ViewWarnings, SourceExecutable, SourcePid, SourceName, TargetName, SourceCurrentUser };
    enum class InspectionSource { Executable, Pid, Name, CurrentUser };
    HWND pidEdit, nameEdit, modeCombo, minutesEdit, runButton, outputEdit, statusText, targetEdit, warningsButton;
    HWND modeLabel, minutesLabel, targetBrowseButton, summaryHeading, reportHeading, inspectionProgress;
    HWND titleLabel, subtitleLabel, sourceGroup, sourceExecutableRadio, sourcePidRadio, sourceNameRadio, sourceCurrentUserRadio;
    InspectionSource inspectionSource = InspectionSource::Executable;
    HFONT bodyFont, headingFont, titleFont, valueFont, reportFont;
    HBRUSH backgroundBrush, cardBrush;
    COLORREF backgroundColor, cardColor, textColor, mutedColor, accentColor;
    bool highContrast = false;
    enum class ThemePreference : DWORD { System, Light, Dark };
    ThemePreference themePreference = ThemePreference::System;
    bool darkTheme = false;
    constexpr wchar_t SettingsKey[] = L"Software\\MemoryInspector";
    UINT windowDpi = 96;
    int scrollPosition = 0;
    int contentHeight = 0;
    struct SummaryItem
    {
        const wchar_t* name;
        HWND box;
        HWND label;
        HWND value;
    };
    SummaryItem summary[] = {
        { L"Working Set", nullptr, nullptr, nullptr },
        { L"Peak Working Set", nullptr, nullptr, nullptr },
        { L"Private Bytes", nullptr, nullptr, nullptr },
        { L"Memory used by Potentially Injected Modules", nullptr, nullptr, nullptr },
        { L"Memory used by Windows Hotpatch Modules", nullptr, nullptr, nullptr },
        { L"Peak Memory used by Potentially Injected Modules", nullptr, nullptr, nullptr },
        { L"Peak Memory used by Windows Hotpatch Modules", nullptr, nullptr, nullptr },
        { L"Pagefile Usage", nullptr, nullptr, nullptr },
        { L"Peak Pagefile Usage", nullptr, nullptr, nullptr },
        { L"Paged Pool", nullptr, nullptr, nullptr },
        { L"Non-Paged Pool", nullptr, nullptr, nullptr }
    };
    std::wstring warningDetails;
    std::wstring sessionDirectory;
    HANDLE inspectorProcess = nullptr;
    HANDLE launchedTarget = nullptr;
    HANDLE outputPipe = nullptr;
    std::string capturedOutput;
    constexpr UINT_PTR PollTimer = 1;

    std::wstring Text(HWND control)
    {
        const int length = GetWindowTextLengthW(control);
        std::vector<wchar_t> text(static_cast<size_t>(length) + 1);
        GetWindowTextW(control, text.data(), static_cast<int>(text.size()));
        return text.data();
    }

    std::wstring ErrorMessage(const std::wstring& operation, DWORD error)
    {
        wchar_t* message = nullptr;
        FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, 0,
            reinterpret_cast<wchar_t*>(&message), 0, nullptr);
        std::wstring result = std::wstring(operation) + L" (error " + std::to_wstring(error) + L")";
        if (message)
        {
            result += L": ";
            result += message;
            LocalFree(message);
        }
        return result;
    }

    void ShowError(HWND window, const std::wstring& message)
    {
        MessageBoxW(window, message.c_str(), L"Memory Inspector", MB_OK | MB_ICONERROR);
    }

    // Each GUI run gets a GUID-named report directory; exports stay isolated from other sessions.
    bool EnsureSessionDirectory(HWND window, const std::wstring& executable)
    {
        if (!sessionDirectory.empty()) return true;
        GUID id;
        const HRESULT result = CoCreateGuid(&id);
        if (FAILED(result))
        {
            ShowError(window, L"Could not create a unique report folder (HRESULT " + std::to_wstring(static_cast<unsigned long>(result)) + L").");
            return false;
        }
        wchar_t guid[40] = {};
        if (!StringFromGUID2(id, guid, _countof(guid)))
        {
            ShowError(window, L"Could not format the report folder name.");
            return false;
        }
        const std::wstring directory = executable.substr(0, executable.find_last_of(L'\\') + 1) + L"MemInspUI_Reports_" + guid;
        if (!CreateDirectoryW(directory.c_str(), nullptr))
        {
            ShowError(window, ErrorMessage(L"Could not create the session report folder", GetLastError()));
            return false;
        }
        sessionDirectory = directory + L"\\";
        return true;
    }

    bool SessionFiles(HWND window, std::vector<std::wstring>& reports, std::vector<std::wstring>& temporary)
    {
        if (sessionDirectory.empty()) return true;
        wchar_t machine[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD machineLength = _countof(machine);
        if (!GetComputerNameW(machine, &machineLength))
        {
            ShowError(window, ErrorMessage(L"Could not determine the report machine name", GetLastError()));
            return false;
        }
        const std::wstring reportPrefix = std::wstring(machine, machineLength) + L"_";
        WIN32_FIND_DATAW data = {};
        HANDLE find = FindFirstFileW((sessionDirectory + L"*").c_str(), &data);
        if (find == INVALID_HANDLE_VALUE)
        {
            ShowError(window, ErrorMessage(L"Could not list session reports", GetLastError()));
            return false;
        }
        bool valid = true;
        DWORD error = ERROR_SUCCESS;
        do
        {
            const std::wstring name = data.cFileName;
            if (name == L"." || name == L"..") continue;
            bool report = false;
            bool namedCsv = false;
            if (name.size() > reportPrefix.size() + 4 &&
                CompareStringOrdinal(name.data(), static_cast<int>(reportPrefix.size()), reportPrefix.data(),
                    static_cast<int>(reportPrefix.size()), TRUE) == CSTR_EQUAL)
            {
                const bool textExtension = name.compare(name.size() - 4, 4, L".txt") == 0;
                const bool csvExtension = name.compare(name.size() - 4, 4, L".csv") == 0;
                const std::wstring identifier = name.substr(reportPrefix.size(), name.size() - reportPrefix.size() - 4);
                const auto digits = [](const std::wstring& value)
                {
                    return !value.empty() && std::all_of(value.begin(), value.end(),
                        [](wchar_t c) { return c >= L'0' && c <= L'9'; });
                };
                const size_t separator = identifier.find(L'_');
                const bool legacy = digits(identifier.substr(0, separator)) &&
                    (separator == std::wstring::npos || digits(identifier.substr(separator + 1)));
                const size_t lastSeparator = identifier.find_last_of(L'_');
                const bool named = lastSeparator != std::wstring::npos && lastSeparator > 0 &&
                    digits(identifier.substr(lastSeparator + 1));
                report = textExtension && (legacy || named);
                namedCsv = csvExtension && named;
            }
            const std::wstring totalPrefix = L"MemoryReport_Total_";
            const bool totalReport = name.size() > totalPrefix.size() + 4 &&
                name.compare(0, totalPrefix.size(), totalPrefix) == 0 &&
                name.compare(name.size() - 4, 4, L".txt") == 0 &&
                std::all_of(name.begin() + totalPrefix.size(), name.end() - 4,
                    [](wchar_t c) { return c >= L'0' && c <= L'9'; });
            const bool csv = namedCsv || (name.compare(0, 8, L"Modules_") == 0 && name.size() > 12 && name.compare(name.size() - 4, 4, L".csv") == 0);
            const bool staged = (name.compare(0, 23, L".MemoryInspectorReport_") == 0 || name.compare(0, 24, L".MemoryInspectorModules_") == 0) && name.size() > 4 && name.compare(name.size() - 4, 4, L".tmp") == 0;
            // Delete only recognized session exports; never follow links or remove unexpected items.
            if ((data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) || (!report && !totalReport && !csv && !staged))
            {
                ShowError(window, L"Unexpected item in the session report folder; it will not be deleted:\n" + sessionDirectory + name);
                valid = false;
                break;
            }
            (staged ? temporary : reports).push_back(name);
        } while (FindNextFileW(find, &data));
        if (valid && GetLastError() != ERROR_NO_MORE_FILES) error = GetLastError();
        FindClose(find);
        if (error != ERROR_SUCCESS)
        {
            ShowError(window, ErrorMessage(L"Could not list session reports", error));
            return false;
        }
        return valid;
    }

    bool ChooseReportFolder(HWND window, std::wstring& folder)
    {
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        if (FAILED(initialized))
        {
            ShowError(window, L"Could not initialize the folder picker (HRESULT " + std::to_wstring(static_cast<unsigned long>(initialized)) + L").");
            return false;
        }
        IFileOpenDialog* dialog = nullptr;
        HRESULT result = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
        if (SUCCEEDED(result))
        {
            FILEOPENDIALOGOPTIONS options;
            result = dialog->GetOptions(&options);
            if (SUCCEEDED(result)) result = dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
            if (SUCCEEDED(result)) result = dialog->SetTitle(L"Choose where to save inspection reports");
            if (SUCCEEDED(result)) result = dialog->Show(window);
            if (SUCCEEDED(result))
            {
                IShellItem* item = nullptr;
                result = dialog->GetResult(&item);
                if (SUCCEEDED(result))
                {
                    PWSTR path = nullptr;
                    result = item->GetDisplayName(SIGDN_FILESYSPATH, &path);
                    if (SUCCEEDED(result)) { folder = path; CoTaskMemFree(path); }
                    item->Release();
                }
            }
            dialog->Release();
        }
        CoUninitialize();
        if (result == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return false;
        if (FAILED(result))
        {
            ShowError(window, L"Could not select the report destination (HRESULT " + std::to_wstring(static_cast<unsigned long>(result)) + L").");
            return false;
        }
        return true;
    }

    bool CopySessionReports(HWND window, const std::vector<std::wstring>& reports, std::wstring destination)
    {
        if (!destination.empty() && destination.back() != L'\\') destination += L'\\';
        for (const auto& name : reports)
        {
            if (!CopyFileW((sessionDirectory + name).c_str(), (destination + name).c_str(), TRUE))
            {
                ShowError(window, ErrorMessage(L"Could not copy " + name, GetLastError()) +
                    L"\nOriginal reports remain in the session folder. Some reports may already have been copied; existing files are not overwritten.");
                return false;
            }
        }
        return true;
    }

    // Ask whether to preserve reports, then clean only the files validated by SessionFiles.
    bool FinishSession(HWND window)
    {
        std::vector<std::wstring> reports, temporary;
        if (!SessionFiles(window, reports, temporary)) return false;
        if (!reports.empty())
        {
            const int choice = MessageBoxW(window, L"Save this session's reports to another folder before closing?\n\nChoose No to delete them, or Cancel to keep the application open.",
                L"Save inspection reports", MB_YESNOCANCEL | MB_ICONQUESTION);
            if (choice == IDCANCEL || !choice) return false;
            if (choice == IDYES)
            {
                std::wstring destination;
                if (!ChooseReportFolder(window, destination)) return false;
                if (!CopySessionReports(window, reports, destination)) return false;
            }
        }
        for (const auto& name : reports)
        {
            if (!DeleteFileW((sessionDirectory + name).c_str()))
            { ShowError(window, ErrorMessage(L"Could not delete session report " + name, GetLastError())); return false; }
        }
        for (const auto& name : temporary)
        {
            if (!DeleteFileW((sessionDirectory + name).c_str()))
            { ShowError(window, ErrorMessage(L"Could not delete temporary export " + name, GetLastError())); return false; }
        }
        if (!sessionDirectory.empty() && !RemoveDirectoryW(sessionDirectory.c_str()))
        { ShowError(window, ErrorMessage(L"Could not remove the session report folder", GetLastError())); return false; }
        sessionDirectory.clear();
        return true;
    }

    void ResetSummary()
    {
        for (const auto& item : summary) SetWindowTextW(item.value, L"Not available");
    }

    // Extract the first per-process or aggregate Memory Usage section for the summary cards.
    bool UpdateSummary(const std::wstring& report)
    {
        const std::wstring heading = L"Memory Usage\n------------\n";
        const size_t start = report.find(heading);
        if (start == std::wstring::npos) return false;
        const size_t sectionStart = start + heading.size();
        const size_t sectionEnd = report.find(L"\n\n", sectionStart);
        if (sectionEnd == std::wstring::npos) return false;
        bool complete = true;
        for (const auto& item : summary)
        {
            const std::wstring prefix = std::wstring(item.name) + L": ";
            size_t line = sectionStart;
            std::wstring value;
            while (line < sectionEnd)
            {
                const size_t end = report.find(L'\n', line);
                if (report.compare(line, prefix.size(), prefix) == 0)
                {
                    value = report.substr(line + prefix.size(), (std::min)(end, sectionEnd) - line - prefix.size());
                    break;
                }
                if (end == std::wstring::npos || end >= sectionEnd) break;
                line = end + 1;
            }
            if (value.empty())
            {
                value = L"Unavailable (not in report)";
                complete = false;
            }
            SetWindowTextW(item.value, value.c_str());
        }
        return complete;
    }

    bool PositiveDecimal(const std::wstring& text, unsigned long long maximum)
    {
        if (text.empty()) return false;
        unsigned long long value = 0;
        for (wchar_t c : text)
        {
            if (c < L'0' || c > L'9') return false;
            const unsigned digit = static_cast<unsigned>(c - L'0');
            if (value > (maximum - digit) / 10) return false;
            value = value * 10 + digit;
        }
        return value != 0;
    }

    void SetRunning(bool running);

    // Keep source choice, radio checks, and enabled inputs synchronized as one UI state.
    void SetSource(InspectionSource source)
    {
        inspectionSource = source;
        SendMessageW(sourceExecutableRadio, BM_SETCHECK, source == InspectionSource::Executable ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(sourcePidRadio, BM_SETCHECK, source == InspectionSource::Pid ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(sourceNameRadio, BM_SETCHECK, source == InspectionSource::Name ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(sourceCurrentUserRadio, BM_SETCHECK, source == InspectionSource::CurrentUser ? BST_CHECKED : BST_UNCHECKED, 0);
        if (source == InspectionSource::Name || source == InspectionSource::CurrentUser)
            SendMessageW(modeCombo, CB_SETCURSEL, 0, 0);
        SetRunning(inspectorProcess != nullptr);
    }

    void SetRunning(bool running)
    {
        EnableWindow(sourceExecutableRadio, !running);
        EnableWindow(sourcePidRadio, !running);
        EnableWindow(sourceNameRadio, !running);
        EnableWindow(sourceCurrentUserRadio, !running);
        EnableWindow(targetEdit, !running && inspectionSource == InspectionSource::Executable);
        EnableWindow(targetBrowseButton, !running && inspectionSource == InspectionSource::Executable);
        EnableWindow(pidEdit, !running && inspectionSource == InspectionSource::Pid);
        EnableWindow(nameEdit, !running && inspectionSource == InspectionSource::Name);
        const bool singleTarget = inspectionSource == InspectionSource::Executable || inspectionSource == InspectionSource::Pid;
        EnableWindow(modeCombo, !running && singleTarget);
        EnableWindow(minutesEdit, !running && singleTarget && SendMessageW(modeCombo, CB_GETCURSEL, 0, 0) == 1);
        EnableWindow(runButton, !running);
        SendMessageW(inspectionProgress, PBM_SETMARQUEE, running, 40);
        ShowWindow(inspectionProgress, running ? SW_SHOW : SW_HIDE);
        SetWindowTextW(subtitleLabel, running ? L"Inspection in progress - please wait..." :
            L"Inspect a running process or launch an application");
    }

    void CloseRun(HWND window)
    {
        KillTimer(window, PollTimer);
        if (outputPipe) CloseHandle(outputPipe);
        if (inspectorProcess) CloseHandle(inspectorProcess);
        if (launchedTarget) CloseHandle(launchedTarget);
        outputPipe = nullptr;
        inspectorProcess = nullptr;
        launchedTarget = nullptr;
        SetRunning(false);
    }

    void BrowseForExecutable(HWND window, HWND edit, const wchar_t* title)
    {
        wchar_t file[32768] = {};
        const std::wstring current = Text(edit);
        if (current.size() < _countof(file)) wcscpy_s(file, current.c_str());
        OPENFILENAMEW dialog = {};
        dialog.lStructSize = sizeof(dialog);
        dialog.hwndOwner = window;
        dialog.lpstrFilter = L"Executable files (*.exe)\0*.exe\0All files (*.*)\0*.*\0";
        dialog.lpstrFile = file;
        dialog.nMaxFile = _countof(file);
        dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        dialog.lpstrTitle = title;
        if (GetOpenFileNameW(&dialog)) SetWindowTextW(edit, file);
        else if (CommDlgExtendedError()) ShowError(window, L"The file selection dialog could not be opened.");
    }

    // Validate the selected source, optionally launch its target, then start a separate worker
    // whose stdout/stderr pipe carries the inspection report back to this window.
    void StartInspection(HWND window)
    {
        const std::wstring targetPath = Text(targetEdit);
        const std::wstring processName = Text(nameEdit);
        std::wstring pid = inspectionSource == InspectionSource::Pid ? Text(pidEdit) : L"";
        const int mode = static_cast<int>(SendMessageW(modeCombo, CB_GETCURSEL, 0, 0));
        const std::wstring minutes = Text(minutesEdit);
        if (inspectionSource == InspectionSource::Pid && !PositiveDecimal(pid, MAXDWORD))
        { ShowError(window, L"Enter a positive decimal Windows process ID."); return; }
        if (inspectionSource == InspectionSource::Executable && targetPath.empty())
        { ShowError(window, L"Select an executable to launch and inspect."); return; }
        if (inspectionSource == InspectionSource::Name &&
            (processName.empty() || IsBlank(processName) || processName.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos))
        { ShowError(window, L"Enter a process executable name without a path or wildcard (for example, notepad.exe)."); return; }
        if (mode == 1 && !PositiveDecimal(minutes, (std::numeric_limits<unsigned long long>::max)() / 60000))
        { ShowError(window, L"Enter a positive whole number of minutes within the supported range."); return; }
        if (mode < 0 || mode > 2) { ShowError(window, L"Select an inspection mode."); return; }

        std::vector<wchar_t> executable(32768);
        const DWORD executableLength = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (!executableLength || executableLength >= executable.size())
        {
            ShowError(window, ErrorMessage(L"Cannot resolve the inspector executable", executableLength ? ERROR_INSUFFICIENT_BUFFER : GetLastError()));
            return;
        }
        const std::wstring path(executable.data(), executableLength);
        if (!EnsureSessionDirectory(window, path)) return;
        SECURITY_ATTRIBUTES attributes = { sizeof(attributes), nullptr, TRUE };
        HANDLE readPipe = nullptr, writePipe = nullptr;
        if (!CreatePipe(&readPipe, &writePipe, &attributes, 0))
        { ShowError(window, ErrorMessage(L"CreatePipe failed", GetLastError())); return; }
        if (!SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0))
        {
            const DWORD error = GetLastError();
            CloseHandle(readPipe); CloseHandle(writePipe);
            ShowError(window, ErrorMessage(L"SetHandleInformation failed", error)); return;
        }
        // Launch a selected target separately; the inspector worker attaches to its PID afterward.
        if (inspectionSource == InspectionSource::Executable)
        {
            std::vector<wchar_t> fullPath(32768);
            const DWORD length = GetFullPathNameW(targetPath.c_str(), static_cast<DWORD>(fullPath.size()), fullPath.data(), nullptr);
            if (!length || length >= fullPath.size())
            {
                const DWORD error = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
                CloseHandle(readPipe); CloseHandle(writePipe);
                ShowError(window, ErrorMessage(L"Cannot resolve target executable path", error)); return;
            }
            const std::wstring fullTarget(fullPath.data(), length);
            const std::wstring directory = fullTarget.substr(0, fullTarget.find_last_of(L'\\') + 1);
            std::wstring targetCommand = L"\"" + fullTarget + L"\"";
            std::vector<wchar_t> mutableTarget(targetCommand.begin(), targetCommand.end());
            mutableTarget.push_back(L'\0');
            STARTUPINFOW targetStartup = {};
            targetStartup.cb = sizeof(targetStartup);
            PROCESS_INFORMATION target = {};
            if (!CreateProcessW(fullTarget.c_str(), mutableTarget.data(), nullptr, nullptr, FALSE, 0,
                nullptr, directory.c_str(), &targetStartup, &target))
            {
                const DWORD error = GetLastError();
                CloseHandle(readPipe); CloseHandle(writePipe);
                ShowError(window, ErrorMessage(L"Could not launch target executable", error)); return;
            }
            CloseHandle(target.hThread);
            launchedTarget = target.hProcess;
            pid = std::to_wstring(target.dwProcessId);
        }
        std::wstring command = L"\"" + path + L"\" --memory-inspector-worker \"" + sessionDirectory.substr(0, sessionDirectory.size() - 1) + L"\"";
        if (inspectionSource == InspectionSource::Name)
            command += L" --process-name \"" + processName + L"\"";
        else if (inspectionSource == InspectionSource::CurrentUser)
            command += L" --current-user";
        else
        {
            command += L" --pid " + pid;
            if (mode != 0) command += L" --observe";
            if (mode == 1) command += L" " + minutes;
        }
        std::vector<wchar_t> mutableCommand(command.begin(), command.end());
        mutableCommand.push_back(L'\0');
        STARTUPINFOW startup = {};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = writePipe;
        startup.hStdError = writePipe;
        PROCESS_INFORMATION process = {};
        // The pipe's read handle was made non-inheritable above; the worker writes its report through the inherited write handle.
        const BOOL started = CreateProcessW(path.c_str(), mutableCommand.data(), nullptr, nullptr,
            TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
        const DWORD error = started ? ERROR_SUCCESS : GetLastError();
        CloseHandle(writePipe);
        if (!started)
        {
            CloseHandle(readPipe);
            std::wstring message = ErrorMessage(L"Could not start the inspection worker", error);
            if (launchedTarget)
            {
                message += L"\nThe launched target (PID " + pid + L") was not stopped.";
                CloseHandle(launchedTarget);
                launchedTarget = nullptr;
            }
            ShowError(window, message); return;
        }
        CloseHandle(process.hThread);
        inspectorProcess = process.hProcess;
        outputPipe = readPipe;
        capturedOutput.clear();
        warningDetails.clear();
        EnableWindow(warningsButton, FALSE);
        SetWindowTextW(outputEdit, L"");
        ResetSummary();
        const bool aggregate = inspectionSource == InspectionSource::Name || inspectionSource == InspectionSource::CurrentUser;
        SetWindowTextW(summaryHeading, aggregate ? L"Memory usage - total" : L"Memory usage");
        const std::wstring status = aggregate ?
            L"Inspecting matching processes... Reports are stored for this session." :
            L"Inspecting PID " + pid + L"... Reports are stored for this session.";
        SetWindowTextW(statusText, status.c_str());
        SetRunning(true);
        if (!SetTimer(window, PollTimer, 100, nullptr))
        {
            const DWORD timerError = GetLastError();
            TerminateProcess(inspectorProcess, 1);
            CloseRun(window);
            SetWindowTextW(statusText, L"Could not monitor the inspector.");
            ShowError(window, ErrorMessage(L"SetTimer failed", timerError));
        }
    }

    // Drain output in bounded chunks so a verbose inspection cannot monopolize the UI thread.
    void PollInspection(HWND window)
    {
        DWORD available = 0;
        if (!PeekNamedPipe(outputPipe, nullptr, 0, nullptr, &available, nullptr))
        {
            const DWORD error = GetLastError();
            if (error != ERROR_BROKEN_PIPE)
            {
                TerminateProcess(inspectorProcess, 1);
                CloseRun(window);
                SetWindowTextW(statusText, L"Failed to read inspector output.");
                ShowError(window, ErrorMessage(L"Reading inspector output failed", error));
                return;
            }
        }
        char buffer[8192];
        size_t remaining = (std::min)(static_cast<size_t>(available), size_t{ 262144 });
        while (remaining)
        {
            DWORD read = 0;
            const DWORD count = static_cast<DWORD>((std::min)(remaining, sizeof(buffer)));
            if (!ReadFile(outputPipe, buffer, count, &read, nullptr) || !read)
            {
                const DWORD error = GetLastError();
                TerminateProcess(inspectorProcess, 1);
                CloseRun(window);
                SetWindowTextW(statusText, L"Failed to read inspector output.");
                ShowError(window, ErrorMessage(L"Reading inspector output failed", error));
                return;
            }
            capturedOutput.append(buffer, read);
            remaining -= read;
        }
        // Defer final report parsing until buffered pipe output has been drained on a later timer tick.
        if (available > 262144) return;
        const DWORD wait = WaitForSingleObject(inspectorProcess, 0);
        if (wait == WAIT_TIMEOUT) return;
        if (wait != WAIT_OBJECT_0)
        {
            const DWORD error = GetLastError();
            CloseRun(window);
            SetWindowTextW(statusText, L"Could not determine inspector status.");
            ShowError(window, ErrorMessage(L"Waiting for inspector failed", error));
            return;
        }
        DWORD unread = 0;
        if (!PeekNamedPipe(outputPipe, nullptr, 0, nullptr, &unread, nullptr))
        {
            const DWORD error = GetLastError();
            if (error != ERROR_BROKEN_PIPE)
            {
                CloseRun(window);
                SetWindowTextW(statusText, L"Failed to read inspector output.");
                ShowError(window, ErrorMessage(L"Reading inspector output failed", error));
                return;
            }
        }
        if (unread) return;
        DWORD exitCode = 0;
        if (!GetExitCodeProcess(inspectorProcess, &exitCode))
        {
            const DWORD error = GetLastError();
            CloseRun(window);
            SetWindowTextW(statusText, L"Could not determine inspector status.");
            ShowError(window, ErrorMessage(L"GetExitCodeProcess failed", error));
            return;
        }
        CloseRun(window);
        if (capturedOutput.size() > static_cast<size_t>(INT_MAX))
        {
            SetWindowTextW(statusText, L"Inspector output is too large to display.");
            ShowError(window, L"Inspector output is too large to display. Check the exported report.");
            return;
        }
        const int bytes = static_cast<int>(capturedOutput.size());
        const int length = bytes ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, capturedOutput.data(), bytes, nullptr, 0) : 0;
        if (bytes && !length)
        {
            SetWindowTextW(statusText, L"Inspector returned invalid UTF-8 output.");
            ShowError(window, L"Inspector output could not be decoded as UTF-8. Check the exported report.");
            return;
        }
        std::wstring text(static_cast<size_t>(length), L'\0');
        if (length) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, capturedOutput.data(), bytes, &text[0], length);
        std::wstring display;
        display.reserve(text.size());
        for (size_t i = 0; i < text.size(); ++i)
        {
            if (text[i] == L'\n' && (i == 0 || text[i - 1] != L'\r')) display += L'\r';
            display += text[i];
        }
        if (!SetWindowTextW(outputEdit, display.c_str()))
        {
            SetWindowTextW(statusText, L"Inspector output could not be displayed.");
            ShowError(window, L"Inspector output could not be displayed. Check the exported report.");
            return;
        }
        const bool summaryComplete = UpdateSummary(text);
        const bool partialTotal = text.find(L"\nCoverage: incomplete;") != std::wstring::npos;
        if (partialTotal) SetWindowTextW(summaryHeading, L"Memory usage - partial total");
        if (exitCode == 2)
        {
            const size_t exportLine = display.rfind(L"\r\nReport exported: ");
            const size_t heading = exportLine == std::wstring::npos ? std::wstring::npos :
                display.rfind(L"\r\nWarnings\r\n--------\r\n", exportLine);
            if (heading != std::wstring::npos)
            {
                const size_t start = heading + 2;
                size_t end = exportLine;
                while (end > start && (display[end - 1] == L'\r' || display[end - 1] == L'\n')) --end;
                warningDetails = display.substr(start, end - start);
                EnableWindow(warningsButton, TRUE);
            }
        }
        std::wstring status = exitCode == 0 ? L"Completed. Reports are stored for this session." :
            exitCode == 2 ? (!warningDetails.empty() ? L"Completed with warnings." :
                L"Completed with warnings; see the exported report.") :
            L"Inspector failed (exit code " + std::to_wstring(exitCode) + L"). Review the output.";
        if (partialTotal)
            status += L" Total is partial; see warnings.";
        if ((exitCode == 0 || exitCode == 2) && !summaryComplete)
            status += L" Memory summary is incomplete; see the report.";
        SetWindowTextW(statusText, status.c_str());
    }

    void ApplyTheme(HWND window);

    LRESULT ThemeControlColor(HDC dc, bool card, bool disabled = false)
    {
        const COLORREF disabledColor = darkTheme ? RGB(159, 168, 183) : GetSysColor(COLOR_GRAYTEXT);
        SetTextColor(dc, disabled ? disabledColor : textColor);
        SetBkColor(dc, card ? cardColor : backgroundColor);
        return reinterpret_cast<LRESULT>(card ? cardBrush : backgroundBrush);
    }

    void ThemeWindowControls(HWND window)
    {
        const BOOL dark = darkTheme;
        DwmSetWindowAttribute(window, 20, &dark, sizeof(dark));
        EnumChildWindows(window, [](HWND child, LPARAM) -> BOOL
        {
            const bool sourceCaption = child == sourceGroup || child == sourceExecutableRadio ||
                child == sourcePidRadio || child == sourceNameRadio || child == sourceCurrentUserRadio;
            // The native button theme ignores our text colors for radio and group captions.
            if (darkTheme && sourceCaption)
                SetWindowTheme(child, L"", L"");
            else
                SetWindowTheme(child, highContrast ? nullptr : darkTheme ? L"DarkMode_Explorer" : L"Explorer", nullptr);
            InvalidateRect(child, nullptr, TRUE);
            return TRUE;
        }, 0);
        RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME);
    }

    // A missing value intentionally means System; malformed or unreadable settings are surfaced.
    void LoadThemePreference(HWND window)
    {
        DWORD value = 0;
        DWORD size = sizeof(value);
        const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, SettingsKey, L"Theme", RRF_RT_REG_DWORD,
            nullptr, &value, &size);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return;
        if (status != ERROR_SUCCESS || value > static_cast<DWORD>(ThemePreference::Dark))
        {
            ShowError(window, status != ERROR_SUCCESS ? ErrorMessage(L"Could not read the theme setting", status) :
                L"The saved theme setting is invalid. Using System.");
            return;
        }
        themePreference = static_cast<ThemePreference>(value);
    }

    void SelectTheme(HWND window, ThemePreference preference)
    {
        const DWORD value = static_cast<DWORD>(preference);
        HKEY key = nullptr;
        LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, SettingsKey, 0, nullptr, 0, KEY_SET_VALUE,
            nullptr, &key, nullptr);
        if (status == ERROR_SUCCESS)
        {
            status = RegSetValueExW(key, L"Theme", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
            RegCloseKey(key);
        }
        if (status != ERROR_SUCCESS)
        {
            ShowError(window, ErrorMessage(L"Could not save the theme setting", status));
            return;
        }
        themePreference = preference;
        ApplyTheme(window);
    }

    INT_PTR CALLBACK WarningsDialog(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message)
        {
        case WM_INITDIALOG:
            ThemeWindowControls(dialog);
            SendDlgItemMessageW(dialog, IDC_WARNINGS_TEXT, EM_SETLIMITTEXT, 0x7ffffffe, 0);
            if (!SetDlgItemTextW(dialog, IDC_WARNINGS_TEXT, warningDetails.c_str()))
            {
                ShowError(dialog, L"Could not display the warnings. See the exported report.");
                EndDialog(dialog, IDCANCEL);
            }
            return TRUE;
        case WM_CTLCOLORDLG:
        case WM_CTLCOLORBTN:
            return ThemeControlColor(reinterpret_cast<HDC>(wParam), false);
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORSTATIC:
            return ThemeControlColor(reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam) == GetDlgItem(dialog, IDC_WARNINGS_TEXT));
        case WM_COMMAND:
            if (LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL)
            {
                EndDialog(dialog, LOWORD(wParam));
                return TRUE;
            }
            break;
        }
        return FALSE;
    }

    HFONT MakeFont(int points, int weight, const wchar_t* face, int dpi)
    {
        return CreateFontW(-MulDiv(points, dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, face);
    }

    // Resolve the effective palette from the saved preference, Windows app theme, and high contrast.
    void ApplyTheme(HWND window)
    {
        HIGHCONTRASTW contrast = { sizeof(contrast) };
        highContrast = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) &&
            (contrast.dwFlags & HCF_HIGHCONTRASTON);
        DWORD lightApps = 1;
        if (!highContrast && themePreference == ThemePreference::System)
        {
            DWORD size = sizeof(lightApps);
            const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &lightApps, &size);
            if (status != ERROR_SUCCESS)
            {
                lightApps = 1;
                if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
                    ShowError(window, ErrorMessage(L"Could not read the Windows app theme; using light colors", status));
            }
        }
        darkTheme = !highContrast && (themePreference == ThemePreference::Dark ||
            (themePreference == ThemePreference::System && lightApps == 0));
        backgroundColor = highContrast ? GetSysColor(COLOR_WINDOW) : darkTheme ? RGB(24, 27, 33) : RGB(245, 247, 251);
        cardColor = highContrast ? GetSysColor(COLOR_WINDOW) : darkTheme ? RGB(36, 40, 48) : RGB(255, 255, 255);
        textColor = highContrast ? GetSysColor(COLOR_WINDOWTEXT) : darkTheme ? RGB(235, 239, 245) : RGB(29, 39, 57);
        mutedColor = highContrast ? GetSysColor(COLOR_WINDOWTEXT) : darkTheme ? RGB(180, 191, 208) : RGB(82, 98, 120);
        accentColor = highContrast ? GetSysColor(COLOR_HIGHLIGHT) : RGB(36, 90, 202);
        HBRUSH nextBackground = CreateSolidBrush(backgroundColor);
        HBRUSH nextCard = CreateSolidBrush(cardColor);
        if (!nextBackground || !nextCard)
        {
            if (nextBackground) DeleteObject(nextBackground);
            if (nextCard) DeleteObject(nextCard);
            ShowError(window, L"Could not create theme colors.");
            return;
        }
        if (backgroundBrush) DeleteObject(backgroundBrush);
        if (cardBrush) DeleteObject(cardBrush);
        backgroundBrush = nextBackground;
        cardBrush = nextCard;
        CheckMenuRadioItem(GetMenu(window), IDM_THEME_SYSTEM, IDM_THEME_DARK,
            IDM_THEME_SYSTEM + static_cast<UINT>(themePreference), MF_BYCOMMAND);
        ThemeWindowControls(window);
    }

    // (Re)creates every named font at the current DPI. Shared by first-time initialization and
    // by DPI-change handling so the font set and sizes only need to be maintained in one place.
    void CreateAppFonts()
    {
        bodyFont = MakeFont(9, FW_NORMAL, L"Segoe UI", windowDpi);
        headingFont = MakeFont(10, FW_SEMIBOLD, L"Segoe UI", windowDpi);
        titleFont = MakeFont(17, FW_SEMIBOLD, L"Segoe UI", windowDpi);
        valueFont = MakeFont(11, FW_SEMIBOLD, L"Segoe UI", windowDpi);
        reportFont = MakeFont(9, FW_NORMAL, L"Consolas", windowDpi);
    }

    void InitializeAppearance(HWND window)
    {
        LoadThemePreference(window);
        ApplyTheme(window);
        windowDpi = GetDpiForWindow(window);
        if (!windowDpi) windowDpi = 96;
        CreateAppFonts();
    }

    void UseFont(HWND control, HFONT font)
    {
        SendMessageW(control, WM_SETFONT,
            reinterpret_cast<WPARAM>(font ? font : GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    }

    HWND MakeControl(HWND parent, const wchar_t* type, const wchar_t* text, DWORD style, int id)
    {
        HWND control = CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style,
            0, 0, 0, 0, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        UseFont(control, bodyFont);
        return control;
    }

    int Scale(int value)
    {
        return MulDiv(value, static_cast<int>(windowDpi), 96);
    }

    void UpdateFonts()
    {
        HFONT oldBody = bodyFont, oldHeading = headingFont, oldTitle = titleFont;
        HFONT oldValue = valueFont, oldReport = reportFont;
        CreateAppFonts();
        HWND bodyControls[] = { subtitleLabel, sourceGroup, sourceExecutableRadio, sourcePidRadio, sourceNameRadio,
            sourceCurrentUserRadio, targetEdit, targetBrowseButton, pidEdit, nameEdit, modeLabel, modeCombo, minutesLabel, minutesEdit,
            statusText, warningsButton };
        for (HWND control : bodyControls) UseFont(control, bodyFont);
        UseFont(titleLabel, titleFont);
        UseFont(runButton, headingFont);
        UseFont(summaryHeading, headingFont);
        UseFont(reportHeading, headingFont);
        UseFont(outputEdit, reportFont);
        for (const auto& item : summary)
        {
            UseFont(item.label, bodyFont);
            UseFont(item.value, valueFont);
        }
        if (oldBody) DeleteObject(oldBody);
        if (oldHeading) DeleteObject(oldHeading);
        if (oldTitle) DeleteObject(oldTitle);
        if (oldValue) DeleteObject(oldValue);
        if (oldReport) DeleteObject(oldReport);
        const int margin = Scale(6);
        SendMessageW(targetEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(margin, margin));
        SendMessageW(pidEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(margin, margin));
        SendMessageW(nameEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(margin, margin));
        SendMessageW(minutesEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(margin, margin));
    }

    // Reflow the summary cards to fit the window width and keep the remaining content scrollable.
    void LayoutControls(HWND window)
    {
        // Responsive breakpoints (in unscaled logical pixels) that decide how many summary-card
        // columns fit side by side, and when the source-selection controls switch to compact mode.
        constexpr int kWideLayoutMinWidth = 900;
        constexpr int kMediumLayoutMinWidth = 620;
        constexpr int kCompactLayoutMaxWidth = 600;
        // Vertical spacing used when stacking the summary cards and the sections below them;
        // these three values are chained (each depends on the previous), so they are named here
        // instead of left as inline literals to make that dependency visible.
        constexpr int kSummaryCardRowHeight = 70;
        constexpr int kCardsTopOffsetFromSummary = 28;
        constexpr int kReportTopGapAfterCards = 4;
        constexpr int kOutputTopGapAfterReportHeading = 27;
        constexpr int kOutputMinHeight = 150;
        constexpr int kBottomReserveBelowOutput = 55;
        constexpr int kFooterHeightFromBottom = 43;
        RECT client;
        GetClientRect(window, &client);
        const int width = client.right, height = client.bottom;
        const int margin = Scale(24), gap = Scale(10);
        const int contentWidth = (std::max)(width - 2 * margin, Scale(100));
            const int columns = contentWidth >= Scale(kWideLayoutMinWidth) ? 3 :
                contentWidth >= Scale(kMediumLayoutMinWidth) ? 2 : 1;
        const int rows = (static_cast<int>(_countof(summary)) + columns - 1) / columns;
        const bool compact = contentWidth < Scale(kCompactLayoutMaxWidth);
        const int summaryTop = compact ? 436 : 396;
        const int cardsTop = summaryTop + kCardsTopOffsetFromSummary;
        const int reportTop = cardsTop + rows * kSummaryCardRowHeight + kReportTopGapAfterCards;
        const int outputTop = reportTop + kOutputTopGapAfterReportHeading;
        const int desiredBottom = Scale(outputTop + kOutputMinHeight + kBottomReserveBelowOutput);
        contentHeight = (std::max)(height, desiredBottom);
        SCROLLINFO info = { sizeof(info), SIF_RANGE | SIF_PAGE | SIF_POS };
        info.nMin = 0;
        info.nMax = contentHeight - 1;
        info.nPage = static_cast<UINT>(height);
        scrollPosition = (std::max)(0, (std::min)(scrollPosition, (std::max)(0, contentHeight - height)));
        info.nPos = scrollPosition;
        SetScrollInfo(window, SB_VERT, &info, TRUE);
        auto place = [](HWND control, int x, int y, int w, int h)
        {
            MoveWindow(control, x, y - scrollPosition, w, h, TRUE);
        };
        MoveWindow(inspectionProgress, 0, 0, width, Scale(6), TRUE);
        place(titleLabel, margin, Scale(16), contentWidth, Scale(29));
        place(subtitleLabel, margin, Scale(48), contentWidth, Scale(20));
        place(sourceGroup, margin, Scale(76), contentWidth, Scale(244));
        place(sourceExecutableRadio, margin + Scale(12), Scale(101), Scale(250), Scale(22));
        place(targetEdit, margin + Scale(32), Scale(124), (std::max)(contentWidth - Scale(152), Scale(10)), Scale(27));
        place(targetBrowseButton, width - margin - Scale(110), Scale(122), Scale(100), Scale(30));
        place(sourcePidRadio, margin + Scale(12), Scale(155), Scale(250), Scale(22));
        place(pidEdit, margin + Scale(32), Scale(178), Scale(170), Scale(27));
        place(sourceNameRadio, margin + Scale(12), Scale(209), Scale(250), Scale(22));
        place(nameEdit, margin + Scale(32), Scale(232), (std::min)(Scale(300), contentWidth - Scale(48)), Scale(27));
        place(sourceCurrentUserRadio, margin + Scale(12), Scale(270), (std::min)(Scale(320), contentWidth - Scale(24)), Scale(22));
        place(modeLabel, margin, Scale(330), Scale(65), Scale(20));
        place(modeCombo, margin, Scale(353), Scale(190), Scale(220));
        place(minutesLabel, margin + Scale(205), Scale(330), Scale(65), Scale(20));
        place(minutesEdit, margin + Scale(205), Scale(353), Scale(65), Scale(27));
        place(runButton, compact ? margin : margin + Scale(285), Scale(compact ? 390 : 350), Scale(120), Scale(34));
        place(summaryHeading, margin, Scale(summaryTop), contentWidth, Scale(23));
        const int boxWidth = (contentWidth - (columns - 1) * gap) / columns;
        for (size_t i = 0; i < _countof(summary); ++i)
        {
            const int x = margin + static_cast<int>(i % columns) * (boxWidth + gap);
            const int y = Scale(cardsTop + static_cast<int>(i / columns) * kSummaryCardRowHeight);
            place(summary[i].box, x, y, boxWidth, Scale(64));
            place(summary[i].label, x + Scale(10), y + Scale(5), boxWidth - Scale(20), Scale(32));
            place(summary[i].value, x + Scale(10), y + Scale(39), boxWidth - Scale(20), Scale(21));
        }
        place(reportHeading, margin, Scale(reportTop), contentWidth, Scale(23));
        const int footer = contentHeight - Scale(kFooterHeightFromBottom);
        place(outputEdit, margin, Scale(outputTop), contentWidth,
            (std::max)(Scale(kOutputMinHeight), footer - Scale(outputTop) - Scale(12)));
        place(statusText, margin, footer + Scale(5), (std::max)(contentWidth - Scale(150), Scale(10)), Scale(24));
        place(warningsButton, width - margin - Scale(130), footer, Scale(130), Scale(30));
    }

    void ScrollTo(HWND window, int position)
    {
        RECT client;
        GetClientRect(window, &client);
        const int maximum = (std::max)(0, contentHeight - static_cast<int>(client.bottom));
        const int next = (std::max)(0, (std::min)(position, maximum));
        if (next != scrollPosition)
        {
            scrollPosition = next;
            LayoutControls(window);
            InvalidateRect(window, nullptr, TRUE);
        }
    }

    void ShowFocusedControl(HWND window)
    {
        HWND focused = GetFocus();
        if (!focused || GetParent(focused) != window) return;
        RECT bounds, client;
        GetWindowRect(focused, &bounds);
        MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&bounds), 2);
        GetClientRect(window, &client);
        if (bounds.top < 0) ScrollTo(window, scrollPosition + bounds.top - Scale(8));
        else if (bounds.bottom > client.bottom && bounds.bottom - bounds.top < client.bottom)
            ScrollTo(window, scrollPosition + bounds.bottom - client.bottom + Scale(8));
    }
}

// Global Variables:
HINSTANCE hInst;                                // current instance
WCHAR szTitle[MAX_LOADSTRING];                  // The title bar text
WCHAR szWindowClass[MAX_LOADSTRING];            // the main window class name

// Forward declarations of functions included in this code module:
ATOM                MyRegisterClass(HINSTANCE hInstance);
BOOL                InitInstance(HINSTANCE, int);
LRESULT CALLBACK    WndProc(HWND, UINT, WPARAM, LPARAM);
INT_PTR CALLBACK    About(HWND, UINT, WPARAM, LPARAM);

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
                     _In_opt_ HINSTANCE hPrevInstance,
                     _In_ LPWSTR    lpCmdLine,
                     _In_ int       nCmdShow)
{
    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(lpCmdLine);

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
    {
        MessageBoxW(nullptr, L"Could not parse the application command line.", L"Memory Inspector", MB_OK | MB_ICONERROR);
        return 1;
    }
    // Worker mode runs before GUI initialization: the parent launches this same executable
    // with an isolated report directory and either a single-target or aggregate request.
    if (argc > 1 && wcscmp(argv[1], L"--memory-inspector-worker") == 0)
    {
        if (argc < 3)
        {
            LocalFree(argv);
            return 1;
        }
        inspectorOutputDirectory = std::wstring(argv[2]) + L"\\";
        const int result = argc == 5 && wcscmp(argv[3], L"--process-name") == 0 ?
            RunProcessNameSnapshots(argv[4]) : argc == 4 && wcscmp(argv[3], L"--current-user") == 0 ?
            RunProcessNameSnapshots(L"", true) : MemoryInspectorMain(argc - 2, argv + 2);
        LocalFree(argv);
        return result;
    }
    LocalFree(argv);

    if (!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);

    // Initialize global strings
    LoadStringW(hInstance, IDS_APP_TITLE, szTitle, MAX_LOADSTRING);
    LoadStringW(hInstance, IDC_MEMINSPUI, szWindowClass, MAX_LOADSTRING);
    MyRegisterClass(hInstance);

    // Perform application initialization:
    if (!InitInstance (hInstance, nCmdShow))
    {
        return FALSE;
    }

    HACCEL hAccelTable = LoadAccelerators(hInstance, MAKEINTRESOURCE(IDC_MEMINSPUI));

    MSG msg;

    // Main message loop:
    while (GetMessage(&msg, nullptr, 0, 0))
    {
        HWND root = GetAncestor(msg.hwnd, GA_ROOT);
        if (TranslateAccelerator(msg.hwnd, hAccelTable, &msg)) continue;
        if (IsDialogMessage(root, &msg))
        {
            if (root && GetWindowLongPtrW(root, GWLP_WNDPROC) == reinterpret_cast<LONG_PTR>(WndProc))
                ShowFocusedControl(root);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int) msg.wParam;
}



//
//  FUNCTION: MyRegisterClass()
//
//  PURPOSE: Registers the window class.
//
ATOM MyRegisterClass(HINSTANCE hInstance)
{
    WNDCLASSEXW wcex;

    wcex.cbSize = sizeof(WNDCLASSEX);

    wcex.style          = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc    = WndProc;
    wcex.cbClsExtra     = 0;
    wcex.cbWndExtra     = 0;
    wcex.hInstance      = hInstance;
    wcex.hIcon          = LoadIcon(hInstance, MAKEINTRESOURCE(IDI_MEMINSPUI));
    wcex.hCursor        = LoadCursor(nullptr, IDC_ARROW);
    wcex.hbrBackground  = (HBRUSH)(COLOR_WINDOW+1);
    wcex.lpszMenuName   = MAKEINTRESOURCEW(IDC_MEMINSPUI);
    wcex.lpszClassName  = szWindowClass;
    wcex.hIconSm        = LoadIcon(wcex.hInstance, MAKEINTRESOURCE(IDI_SMALL));

    return RegisterClassExW(&wcex);
}

//
//   FUNCTION: InitInstance(HINSTANCE, int)
//
//   PURPOSE: Saves instance handle and creates main window
//
//   COMMENTS:
//
//        In this function, we save the instance handle in a global variable and
//        create and display the main program window.
//
BOOL InitInstance(HINSTANCE hInstance, int nCmdShow)
{
   hInst = hInstance; // Store instance handle in our global variable

   const UINT dpi = GetDpiForSystem();
   RECT work = {};
   if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0))
       SetRect(&work, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
   const int width = (std::min)(MulDiv(1120, dpi, 96), static_cast<int>(work.right - work.left));
   const int height = (std::min)(MulDiv(860, dpi, 96), static_cast<int>(work.bottom - work.top));
   HWND hWnd = CreateWindowW(szWindowClass, szTitle, WS_OVERLAPPEDWINDOW | WS_VSCROLL,
      CW_USEDEFAULT, CW_USEDEFAULT, width, height, nullptr, nullptr, hInstance, nullptr);

   if (!hWnd)
   {
      return FALSE;
   }

   ShowWindow(hWnd, nCmdShow);
   UpdateWindow(hWnd);

   return TRUE;
}

//
//  FUNCTION: WndProc(HWND, UINT, WPARAM, LPARAM)
//
//  PURPOSE: Processes messages for the main window.
//
//  WM_COMMAND  - process the application menu
//  WM_PAINT    - Paint the main window
//  WM_DESTROY  - post a quit message and return
//
//
LRESULT CALLBACK WndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_CREATE:
        {
            // Initialize theme resources first, then create the window's controls using that palette.
            INITCOMMONCONTROLSEX controls = { sizeof(controls), ICC_PROGRESS_CLASS };
            if (!InitCommonControlsEx(&controls))
            {
                ShowError(hWnd, L"Could not initialize the inspection progress control.");
                return -1;
            }
            InitializeAppearance(hWnd);
            inspectionProgress = CreateWindowExW(0, PROGRESS_CLASSW, L"Inspection in progress",
                WS_CHILD | PBS_MARQUEE, 0, 0, 0, 0, hWnd, nullptr, hInst, nullptr);
            if (!inspectionProgress)
            {
                ShowError(hWnd, ErrorMessage(L"Could not create the inspection progress control", GetLastError()));
                return -1;
            }
            titleLabel = MakeControl(hWnd, L"STATIC", L"Memory Inspector", 0, 0);
            subtitleLabel = MakeControl(hWnd, L"STATIC", L"Inspect a running process or launch an application", 0, 0);
            UseFont(titleLabel, titleFont);
            sourceGroup = MakeControl(hWnd, L"BUTTON", L"Inspection source", BS_GROUPBOX, 0);
            sourceExecutableRadio = MakeControl(hWnd, L"BUTTON", L"Launch executable", WS_TABSTOP | BS_RADIOBUTTON, SourceExecutable);
            sourcePidRadio = MakeControl(hWnd, L"BUTTON", L"Use running process (PID)", WS_TABSTOP | BS_RADIOBUTTON, SourcePid);
            sourceNameRadio = MakeControl(hWnd, L"BUTTON", L"Use process name (snapshot)", WS_TABSTOP | BS_RADIOBUTTON, SourceName);
            sourceCurrentUserRadio = MakeControl(hWnd, L"BUTTON", L"All current-user processes (snapshot)", WS_TABSTOP | BS_RADIOBUTTON, SourceCurrentUser);
            targetEdit = MakeControl(hWnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, TargetPath);
            targetBrowseButton = MakeControl(hWnd, L"BUTTON", L"Browse...", WS_TABSTOP | BS_PUSHBUTTON, BrowseTarget);
            pidEdit = MakeControl(hWnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, TargetPid);
            nameEdit = MakeControl(hWnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, TargetName);
            SendMessageW(sourceExecutableRadio, BM_SETCHECK, BST_CHECKED, 0);
            modeLabel = MakeControl(hWnd, L"STATIC", L"Mode:", 0, 0);
            modeCombo = MakeControl(hWnd, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, Mode);
            SendMessageW(modeCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Snapshot"));
            SendMessageW(modeCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Observe for minutes"));
            SendMessageW(modeCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Observe until target exits"));
            SendMessageW(modeCombo, CB_SETCURSEL, 0, 0);
            minutesLabel = MakeControl(hWnd, L"STATIC", L"Minutes:", 0, 0);
            minutesEdit = MakeControl(hWnd, L"EDIT", L"5", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, Minutes);
            runButton = MakeControl(hWnd, L"BUTTON", L"Inspect", WS_TABSTOP | (highContrast ? BS_PUSHBUTTON : BS_OWNERDRAW), Run);
            UseFont(runButton, headingFont);
            summaryHeading = MakeControl(hWnd, L"STATIC", L"Memory usage", 0, 0);
            UseFont(summaryHeading, headingFont);
            for (size_t i = 0; i < _countof(summary); ++i)
            {
                summary[i].box = MakeControl(hWnd, L"STATIC", L"", WS_BORDER, 0);
                summary[i].label = MakeControl(hWnd, L"STATIC", summary[i].name, 0, 0);
                summary[i].value = MakeControl(hWnd, L"STATIC", L"Not available", 0, 1100 + static_cast<int>(i));
                UseFont(summary[i].value, valueFont);
            }
            reportHeading = MakeControl(hWnd, L"STATIC", L"Inspection report", 0, 0);
            UseFont(reportHeading, headingFont);
            outputEdit = MakeControl(hWnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | WS_VSCROLL | WS_HSCROLL |
                ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL, Output);
            UseFont(outputEdit, reportFont);
            SendMessageW(outputEdit, EM_SETLIMITTEXT, 0x7ffffffe, 0);
            const int editMargin = Scale(6);
            SendMessageW(targetEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(editMargin, editMargin));
            SendMessageW(pidEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(editMargin, editMargin));
            SendMessageW(nameEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(editMargin, editMargin));
            SendMessageW(minutesEdit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(editMargin, editMargin));
            statusText = MakeControl(hWnd, L"STATIC", L"Choose an inspection source to begin.", 0, Status);
            warningsButton = MakeControl(hWnd, L"BUTTON", L"View warnings", WS_TABSTOP | BS_PUSHBUTTON, ViewWarnings);
            EnableWindow(warningsButton, FALSE);
            SetRunning(false);
            ThemeWindowControls(hWnd);
        }
        return 0;
    case WM_SETTINGCHANGE:
    case WM_SYSCOLORCHANGE:
        ApplyTheme(hWnd);
        return 0;
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED && outputEdit) LayoutControls(hWnd);
        return 0;
    case WM_DPICHANGED:
        {
            windowDpi = HIWORD(wParam);
            UpdateFonts();
            const RECT& suggested = *reinterpret_cast<RECT*>(lParam);
            SetWindowPos(hWnd, nullptr, suggested.left, suggested.top, suggested.right - suggested.left,
                suggested.bottom - suggested.top, SWP_NOZORDER | SWP_NOACTIVATE);
            LayoutControls(hWnd);
            InvalidateRect(hWnd, nullptr, TRUE);
        }
        return 0;
    case WM_VSCROLL:
        {
            SCROLLINFO info = { sizeof(info), SIF_TRACKPOS | SIF_PAGE };
            GetScrollInfo(hWnd, SB_VERT, &info);
            int position = scrollPosition;
            switch (LOWORD(wParam))
            {
            case SB_LINEUP: position -= Scale(40); break;
            case SB_LINEDOWN: position += Scale(40); break;
            case SB_PAGEUP: position -= static_cast<int>(info.nPage); break;
            case SB_PAGEDOWN: position += static_cast<int>(info.nPage); break;
            case SB_THUMBTRACK: case SB_THUMBPOSITION: position = info.nTrackPos; break;
            case SB_TOP: position = 0; break;
            case SB_BOTTOM: position = contentHeight; break;
            }
            ScrollTo(hWnd, position);
        }
        return 0;
    case WM_MOUSEWHEEL:
        {
            UINT lines = 3;
            SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0);
            RECT client;
            GetClientRect(hWnd, &client);
            const int step = lines == WHEEL_PAGESCROLL ? client.bottom : Scale(static_cast<int>((std::min)(lines, 100u)) * 20);
            ScrollTo(hWnd, scrollPosition - GET_WHEEL_DELTA_WPARAM(wParam) * step / WHEEL_DELTA);
        }
        return 0;
    case WM_GETMINMAXINFO:
        {
            MINMAXINFO* limits = reinterpret_cast<MINMAXINFO*>(lParam);
            MONITORINFO monitor = { sizeof(monitor) };
            const UINT dpi = GetDpiForWindow(hWnd);
            const int minWidth = MulDiv(450, dpi ? dpi : windowDpi, 96);
            const int minHeight = MulDiv(350, dpi ? dpi : windowDpi, 96);
            if (GetMonitorInfoW(MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST), &monitor))
            {
                limits->ptMinTrackSize.x = (std::min)(minWidth, static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
                limits->ptMinTrackSize.y = (std::min)(minHeight, static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
            }
        }
        return 0;
    case WM_TIMER:
        if (wParam == PollTimer && inspectorProcess) PollInspection(hWnd);
        return 0;
    case WM_CLOSE:
        // Stop an active worker only after confirmation, then apply the normal report-save flow.
        if (inspectorProcess)
        {
            if (MessageBoxW(hWnd, L"An inspection is running. Stop the inspector and close? The current export may be incomplete.",
                L"Memory Inspector", MB_YESNO | MB_ICONWARNING) != IDYES) return 0;
            if (inspectorProcess)
            {
                if (WaitForSingleObject(inspectorProcess, 0) != WAIT_OBJECT_0 &&
                    !TerminateProcess(inspectorProcess, 1))
                {
                    const DWORD error = GetLastError();
                    if (WaitForSingleObject(inspectorProcess, 0) != WAIT_OBJECT_0)
                    {
                        ShowError(hWnd, ErrorMessage(L"Could not stop the inspector", error));
                        return 0;
                    }
                }
                if (WaitForSingleObject(inspectorProcess, INFINITE) != WAIT_OBJECT_0)
                {
                    ShowError(hWnd, ErrorMessage(L"Could not wait for the inspector to stop", GetLastError()));
                    return 0;
                }
                CloseRun(hWnd);
                SetWindowTextW(statusText, L"Inspection stopped. Previous reports are available for this session.");
            }
        }
        if (!FinishSession(hWnd)) return 0;
        DestroyWindow(hWnd);
        return 0;
    case WM_COMMAND:
        {
            int wmId = LOWORD(wParam);
            switch (wmId)
            {
            case BrowseTarget:
                BrowseForExecutable(hWnd, targetEdit, L"Select the executable to launch and inspect");
                break;
            case SourceExecutable:
                if (HIWORD(wParam) == BN_CLICKED) SetSource(InspectionSource::Executable);
                break;
            case SourcePid:
                if (HIWORD(wParam) == BN_CLICKED) SetSource(InspectionSource::Pid);
                break;
            case SourceName:
                if (HIWORD(wParam) == BN_CLICKED) SetSource(InspectionSource::Name);
                break;
            case SourceCurrentUser:
                if (HIWORD(wParam) == BN_CLICKED) SetSource(InspectionSource::CurrentUser);
                break;
            case Run:
                StartInspection(hWnd);
                break;
            case ViewWarnings:
                if (!warningDetails.empty() &&
                    DialogBoxW(hInst, MAKEINTRESOURCEW(IDD_WARNINGS), hWnd, WarningsDialog) == -1)
                    ShowError(hWnd, L"Could not open the warnings window. See the exported report.");
                break;
            case Mode:
                if (HIWORD(wParam) == CBN_SELCHANGE) SetRunning(inspectorProcess != nullptr);
                break;
            case IDM_THEME_SYSTEM:
            case IDM_THEME_LIGHT:
            case IDM_THEME_DARK:
                SelectTheme(hWnd, static_cast<ThemePreference>(wmId - IDM_THEME_SYSTEM));
                break;
            case IDM_ABOUT:
                DialogBox(hInst, MAKEINTRESOURCE(IDD_ABOUTBOX), hWnd, About);
                break;
            case IDM_EXIT:
                SendMessageW(hWnd, WM_CLOSE, 0, 0);
                break;
            default:
                return DefWindowProc(hWnd, message, wParam, lParam);
            }
        }
        break;
    case WM_ERASEBKGND:
        {
            RECT client;
            GetClientRect(hWnd, &client);
            FillRect(reinterpret_cast<HDC>(wParam), &client, backgroundBrush ? backgroundBrush : GetSysColorBrush(COLOR_WINDOW));
            return 1;
        }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        return ThemeControlColor(reinterpret_cast<HDC>(wParam), true, !IsWindowEnabled(reinterpret_cast<HWND>(lParam)));
    case WM_CTLCOLORBTN:
        return ThemeControlColor(reinterpret_cast<HDC>(wParam), false);
    case WM_CTLCOLORSTATIC:
        {
            HDC dc = reinterpret_cast<HDC>(wParam);
            HWND control = reinterpret_cast<HWND>(lParam);
            bool card = control == outputEdit || control == targetEdit || control == pidEdit ||
                control == nameEdit || control == minutesEdit;
            bool value = false;
            for (const auto& item : summary)
            {
                if (control == item.box || control == item.label || control == item.value) card = true;
                if (control == item.value) value = true;
            }
            SetTextColor(dc, value || control == outputEdit || control == titleLabel || control == summaryHeading || control == reportHeading ? textColor : mutedColor);
            SetBkColor(dc, card ? cardColor : backgroundColor);
            return reinterpret_cast<LRESULT>(card ? (cardBrush ? cardBrush : GetSysColorBrush(COLOR_WINDOW)) :
                (backgroundBrush ? backgroundBrush : GetSysColorBrush(COLOR_WINDOW)));
        }
    case WM_DRAWITEM:
        if (wParam == Run)
        {
            const DRAWITEMSTRUCT& item = *reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
            const bool disabled = (item.itemState & ODS_DISABLED) != 0;
            const COLORREF color = disabled ? GetSysColor(COLOR_BTNFACE) :
                (item.itemState & ODS_SELECTED ? RGB(27, 70, 161) : accentColor);
            HBRUSH brush = CreateSolidBrush(color);
            FillRect(item.hDC, &item.rcItem, brush ? brush : GetSysColorBrush(COLOR_BTNFACE));
            if (brush) DeleteObject(brush);
            SetBkMode(item.hDC, TRANSPARENT);
            SetTextColor(item.hDC, disabled ? GetSysColor(COLOR_GRAYTEXT) : RGB(255, 255, 255));
            HFONT previous = static_cast<HFONT>(SelectObject(item.hDC, headingFont ? headingFont : GetStockObject(DEFAULT_GUI_FONT)));
            RECT bounds = item.rcItem;
            DrawTextW(item.hDC, L"Inspect", -1, &bounds, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            if (item.itemState & ODS_FOCUS)
            {
                InflateRect(&bounds, -4, -4);
                DrawFocusRect(item.hDC, &bounds);
            }
            SelectObject(item.hDC, previous);
            return TRUE;
        }
        break;
    case WM_DESTROY:
        if (bodyFont) DeleteObject(bodyFont);
        if (headingFont) DeleteObject(headingFont);
        if (titleFont) DeleteObject(titleFont);
        if (valueFont) DeleteObject(valueFont);
        if (reportFont) DeleteObject(reportFont);
        if (backgroundBrush) DeleteObject(backgroundBrush);
        if (cardBrush) DeleteObject(cardBrush);
        PostQuitMessage(0);
        break;
    default:
        return DefWindowProc(hWnd, message, wParam, lParam);
    }
    return 0;
}

// Message handler for about box.
INT_PTR CALLBACK About(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam)
{
    UNREFERENCED_PARAMETER(lParam);
    switch (message)
    {
    case WM_INITDIALOG:
        ThemeWindowControls(hDlg);
        return (INT_PTR)TRUE;
    case WM_CTLCOLORDLG:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
        return ThemeControlColor(reinterpret_cast<HDC>(wParam), false);

    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_INSPECTOR_LICENSE)
        {
            HRSRC resource = FindResourceW(hInst, MAKEINTRESOURCEW(IDR_INSPECTOR_LICENSE), RT_RCDATA);
            HGLOBAL loaded = resource ? LoadResource(hInst, resource) : nullptr;
            const DWORD size = resource ? SizeofResource(hInst, resource) : 0;
            const char* data = loaded ? static_cast<const char*>(LockResource(loaded)) : nullptr;
            if (!data || !size)
                ShowError(hDlg, L"Could not load the MemoryInspector license.");
            else
            {
                const std::string license(data, size);
                MessageBoxA(hDlg, license.c_str(), "MemoryInspector MIT License", MB_OK | MB_ICONINFORMATION);
            }
            return (INT_PTR)TRUE;
        }
        if (LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL)
        {
            EndDialog(hDlg, LOWORD(wParam));
            return (INT_PTR)TRUE;
        }
        break;
    }
    return (INT_PTR)FALSE;
}
