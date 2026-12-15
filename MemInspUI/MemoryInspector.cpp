#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <WtsApi32.h>

#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "Version.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Wtsapi32.lib")

#include <algorithm>
#include <array>
#include <cstdint>
#include <cwctype>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <locale>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
#ifdef MEMINSPUI_EMBEDDED
    // Bridge state used when the GUI invokes the inspector in-process for each aggregate target.
    struct EmbeddedMeasurements
    {
        std::array<std::optional<std::uint64_t>, 11> values{};
    };

    EmbeddedMeasurements embeddedMeasurements;
    std::wstring* embeddedOutputCapture = nullptr;
    std::wstring embeddedLastError;
    std::wstring embeddedExpectedExecutable;
    std::optional<FILETIME> embeddedExpectedCreationTime;

    std::wstring WidenUtf8(const std::string& text)
    {
        if (text.empty()) return {};
        const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(),
            static_cast<int>(text.size()), nullptr, 0);
        if (!length) return L"Unknown inspection error.";
        std::wstring result(static_cast<size_t>(length), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
            result.data(), length);
        return result;
    }
#endif

    // Minimal RAII wrapper for Win32 HANDLE values used throughout collection.
    struct Handle
    {
        explicit Handle(HANDLE value) : value(value) {}
        ~Handle()
        {
            if (value && value != INVALID_HANDLE_VALUE)
                CloseHandle(value);
        }
        Handle(const Handle&) = delete;
        Handle& operator=(const Handle&) = delete;
        HANDLE value;
    };

    std::wstring ErrorText(const wchar_t* operation, DWORD error)
    {
        return std::wstring(operation) + L" failed (Windows error " + std::to_wstring(error) + L").";
    }

    std::string Utf8(const std::wstring& text)
    {
        if (text.empty())
            return {};
        if (text.size() > static_cast<size_t>((std::numeric_limits<int>::max)()))
            throw std::runtime_error("Text exceeds the Windows conversion limit.");
        const int size = static_cast<int>(text.size());
        const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), size,
            nullptr, 0, nullptr, nullptr);
        if (!required)
            throw std::runtime_error("UTF-8 conversion failed (Windows error " +
                std::to_string(GetLastError()) + ").");
        std::string result(required, '\0');
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), size,
            result.data(), required, nullptr, nullptr))
            throw std::runtime_error("UTF-8 conversion failed (Windows error " +
                std::to_string(GetLastError()) + ").");
        return result;
    }

    [[noreturn]] void Fail(const wchar_t* operation, DWORD error = GetLastError())
    {
        throw std::runtime_error(Utf8(ErrorText(operation, error)));
    }

    // Strict decimal parser so malformed CLI input fails with explicit errors.
    DWORD ParsePid(const std::wstring& text)
    {
        DWORD result = 0;
        if (text.empty())
            throw std::runtime_error("PID must be a positive decimal integer.");
        for (const auto c : text)
        {
            if (c < L'0' || c > L'9')
                throw std::runtime_error("PID must contain decimal digits only.");
            const DWORD digit = static_cast<DWORD>(c - L'0');
            if (result > ((std::numeric_limits<DWORD>::max)() - digit) / 10)
                throw std::runtime_error("PID exceeds the Windows process ID range.");
            result = result * 10 + digit;
        }
        if (!result)
            throw std::runtime_error("PID must be greater than zero.");
        return result;
    }

    // Parse --observe minutes and guard conversions to milliseconds.
    std::uint64_t ParseMinutes(const std::wstring& text)
    {
        if (text.empty())
            throw std::runtime_error("Observation duration must be a positive decimal number of minutes.");
        std::uint64_t result = 0;
        for (const auto c : text)
        {
            if (c < L'0' || c > L'9')
                throw std::runtime_error("Observation duration must contain decimal digits only.");
            const std::uint64_t digit = static_cast<std::uint64_t>(c - L'0');
            if (result > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10)
                throw std::runtime_error("Observation duration exceeds the supported range.");
            result = result * 10 + digit;
        }
        if (!result)
            throw std::runtime_error("Observation duration must be greater than zero minutes.");
        if (result > (std::numeric_limits<std::uint64_t>::max)() / 60000)
            throw std::runtime_error("Observation duration is too large.");
        return result;
    }

    struct TargetExited : std::runtime_error
    {
        TargetExited() : std::runtime_error("The target process exited before diagnostics completed.") {}
    };

    void RequireRunning(HANDLE process, DWORD timeout = 0)
    {
        const DWORD status = WaitForSingleObject(process, timeout);
        if (status == WAIT_FAILED)
            Fail(L"WaitForSingleObject(target)");
        if (status == WAIT_OBJECT_0)
            throw TargetExited();
        if (status != WAIT_TIMEOUT)
            throw std::runtime_error("Unexpected target process wait result.");
    }

    unsigned ProcessArchitecture(HANDLE process)
    {
        BOOL wow64 = FALSE;
        if (!IsWow64Process(process, &wow64))
            Fail(L"IsWow64Process");
        if (wow64)
            return 32;
        SYSTEM_INFO native{};
        GetNativeSystemInfo(&native);
        switch (native.wProcessorArchitecture)
        {
        case PROCESSOR_ARCHITECTURE_INTEL:
        case PROCESSOR_ARCHITECTURE_ARM:
            return 32;
        case PROCESSOR_ARCHITECTURE_AMD64:
        case PROCESSOR_ARCHITECTURE_ARM64:
        case PROCESSOR_ARCHITECTURE_IA64:
            return 64;
        default:
            throw std::runtime_error("Unsupported native processor architecture.");
        }
    }

    std::wstring Mb(std::uint64_t bytes)
    {
        std::wostringstream stream;
        stream.imbue(std::locale::classic());
        stream << std::fixed << std::setprecision(1) << static_cast<double>(bytes) / 1048576.0;
        return stream.str();
    }

    std::wstring Lower(std::wstring value)
    {
        std::transform(value.begin(), value.end(), value.begin(),
            [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return value;
    }

    bool IsBlank(const std::wstring& text)
    {
        return std::all_of(text.begin(), text.end(),
            [](wchar_t c) { return std::iswspace(static_cast<wint_t>(c)) != 0; });
    }

    bool OptionEquals(const wchar_t* actual, const wchar_t* expected)
    {
        return actual && expected && CompareStringOrdinal(actual, -1, expected, -1, TRUE) == CSTR_EQUAL;
    }

    std::wstring FileName(const std::wstring& path)
    {
        const size_t separator = path.find_last_of(L"\\/");
        return separator == std::wstring::npos ? path : path.substr(separator + 1);
    }

    // Compare directory boundaries as well as prefixes so e.g. C:\\Windows-old is not inside C:\\Windows.
    bool IsWithin(const std::wstring& path, std::wstring directory)
    {
        while (!directory.empty() && (directory.back() == L'\\' || directory.back() == L'/'))
            directory.pop_back();
        if (directory.empty() || path.size() < directory.size())
            return false;
        return CompareStringOrdinal(path.data(), static_cast<int>(directory.size()),
            directory.data(), static_cast<int>(directory.size()), TRUE) == CSTR_EQUAL &&
            (path.size() == directory.size() || path[directory.size()] == L'\\' ||
                path[directory.size()] == L'/');
    }

    bool StartsWithInsensitive(const std::wstring& value, const std::wstring& prefix)
    {
        return value.size() >= prefix.size() &&
            CompareStringOrdinal(value.data(), static_cast<int>(prefix.size()),
                prefix.data(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL;
    }

    // Convert NT-style module paths to DOS paths where possible so file APIs can resolve metadata.
    std::wstring NormalizeModulePathForFileApis(const std::wstring& path, const std::wstring& windowsDirectory)
    {
        // Module enumeration may return NT device paths; convert known forms before querying file metadata.
        if (path.empty())
            return path;
        if (StartsWithInsensitive(path, L"\\\\?\\"))
            return path.substr(4);
        if (StartsWithInsensitive(path, L"\\??\\"))
            return path.substr(4);
        constexpr const wchar_t* systemRootPrefix = L"\\SystemRoot\\";
        const size_t systemRootPrefixLength = wcslen(systemRootPrefix);
        if (StartsWithInsensitive(path, systemRootPrefix))
            return windowsDirectory + L"\\" + path.substr(systemRootPrefixLength);
        if (!StartsWithInsensitive(path, L"\\Device\\"))
            return path;

        for (wchar_t drive = L'A'; drive <= L'Z'; ++drive)
        {
            const std::wstring dosDevice = std::wstring(1, drive) + L":";
            wchar_t targets[32768]{};
            const DWORD targetLength = QueryDosDeviceW(dosDevice.c_str(), targets,
                static_cast<DWORD>(std::size(targets)));
            if (!targetLength)
                continue;
            for (const wchar_t* target = targets; *target; target += wcslen(target) + 1)
            {
                const std::wstring devicePath(target);
                if (!StartsWithInsensitive(path, devicePath))
                    continue;
                if (path.size() > devicePath.size() && path[devicePath.size()] != L'\\')
                    continue;
                return dosDevice + path.substr(devicePath.size());
            }
        }

        return path;
    }

    // Some transient modules are reported as baseName_<number>.dll; strip the numeric suffix for fallback probes.
    std::wstring StripNumericDllAliasSuffix(const std::wstring& path)
    {
        const size_t separator = path.find_last_of(L"\\/");
        const size_t extension = path.find_last_of(L'.');
        if (extension == std::wstring::npos || (separator != std::wstring::npos && extension <= separator + 1))
            return {};
        if (CompareStringOrdinal(path.data() + extension, -1, L".dll", -1, TRUE) != CSTR_EQUAL)
            return {};
        const size_t underscore = path.rfind(L'_', extension - 1);
        if (underscore == std::wstring::npos || (separator != std::wstring::npos && underscore <= separator + 1))
            return {};
        if (underscore + 1 >= extension)
            return {};
        if (!std::all_of(path.begin() + static_cast<std::ptrdiff_t>(underscore + 1),
            path.begin() + static_cast<std::ptrdiff_t>(extension),
            [](wchar_t c) { return c >= L'0' && c <= L'9'; }))
            return {};
        return path.substr(0, underscore) + path.substr(extension);
    }

    // Build an ordered set of fallback paths for version-resource lookups.
    // 32-bit runs may need SysWOW64/Sysnative alternatives for System32 modules.
    std::vector<std::wstring> VersionPathCandidates(const std::wstring& path,
        const std::wstring& windowsDirectory, unsigned architecture)
    {
        std::vector<std::wstring> candidates;
        const std::wstring system32 = windowsDirectory + L"\\System32";
        const auto addCandidate = [&](const std::wstring& candidate)
        {
            if (candidate.empty())
                return;
            for (const auto& existing : candidates)
            {
                if (CompareStringOrdinal(existing.c_str(), -1, candidate.c_str(), -1, TRUE) == CSTR_EQUAL)
                    return;
            }
            candidates.push_back(candidate);
        };

        const auto addPathFamily = [&](const std::wstring& candidate)
        {
            addCandidate(candidate);
            const auto stripped = StripNumericDllAliasSuffix(candidate);
            addCandidate(stripped);
            if (architecture == 32 && IsWithin(candidate, system32))
            {
                const std::wstring suffix = candidate.substr(system32.size());
                const std::wstring wow64Path = windowsDirectory + L"\\SysWOW64" + suffix;
                const std::wstring sysnativePath = windowsDirectory + L"\\Sysnative" + suffix;
                addCandidate(wow64Path);
                addCandidate(StripNumericDllAliasSuffix(wow64Path));
                addCandidate(sysnativePath);
                addCandidate(StripNumericDllAliasSuffix(sysnativePath));
            }
        };

        addPathFamily(path);
        return candidates;
    }

    struct Version
    {
        std::wstring company = L"Unavailable";
        std::wstring file = L"Unavailable";
        std::wstring product = L"Unavailable";
    };

    struct Module
    {
        std::wstring name;
        std::wstring path;
        std::uintptr_t base = 0;
        std::optional<DWORD> size;
        std::optional<std::uint64_t> residentBytes;
        std::optional<std::uint64_t> peakResidentBytes;
        Version version;
        std::vector<std::wstring> reasons;
        bool microsoft = false;
        bool hotpatch = false;
    };

    // Probe version metadata through fallback candidates and warn only on unexpected failures.
    Version ReadVersion(const std::wstring& path, const std::wstring& windowsDirectory,
        unsigned architecture, std::vector<std::wstring>& warnings)
    {
        Version result;
        const auto candidates = VersionPathCandidates(path, windowsDirectory, architecture);
        bool noVersionResource = false;
        DWORD firstUnexpectedError = ERROR_SUCCESS;
        const wchar_t* firstUnexpectedOperation = nullptr;

        for (const auto& candidate : candidates)
        {
            DWORD unused = 0;
            const DWORD size = GetFileVersionInfoSizeW(candidate.c_str(), &unused);
            if (!size)
            {
                const DWORD error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
                    continue;
                if (error == ERROR_RESOURCE_DATA_NOT_FOUND || error == ERROR_RESOURCE_TYPE_NOT_FOUND ||
                    error == ERROR_RESOURCE_NAME_NOT_FOUND || error == ERROR_RESOURCE_LANG_NOT_FOUND)
                {
                    noVersionResource = true;
                    continue;
                }
                if (!firstUnexpectedError)
                {
                    firstUnexpectedError = error;
                    firstUnexpectedOperation = L"GetFileVersionInfoSizeW";
                }
                continue;
            }

            std::vector<BYTE> data(size);
            if (!GetFileVersionInfoW(candidate.c_str(), 0, size, data.data()))
            {
                const DWORD error = GetLastError();
                if (!firstUnexpectedError)
                {
                    firstUnexpectedError = error;
                    firstUnexpectedOperation = L"GetFileVersionInfoW";
                }
                continue;
            }

            struct Translation { WORD language; WORD codePage; };
            Translation* translations = nullptr;
            UINT translationSize = 0;
            std::vector<Translation> languages;
            if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation",
                reinterpret_cast<void**>(&translations), &translationSize))
                languages.assign(translations, translations + translationSize / sizeof(Translation));
            languages.push_back({ 0x0409, 0x04b0 });
            languages.push_back({ 0x0409, 0x04e4 });
            const auto read = [&](const wchar_t* key)
            {
                for (const auto& language : languages)
                {
                    wchar_t query[128]{};
                    swprintf_s(query, L"\\StringFileInfo\\%04x%04x\\%s",
                        language.language, language.codePage, key);
                    wchar_t* value = nullptr;
                    UINT length = 0;
                    if (VerQueryValueW(data.data(), query, reinterpret_cast<void**>(&value), &length) &&
                        length > 1 && value[0])
                        return std::wstring(value, wcsnlen_s(value, length));
                }
                return std::wstring(L"Unavailable (field not present)");
            };
            result.company = read(L"CompanyName");
            if (result.company.find(L"Unavailable") == 0 || IsBlank(result.company))
            {
                const auto copyright = read(L"LegalCopyright");
                if (!(copyright.find(L"Unavailable") == 0 || IsBlank(copyright)))
                    result.company = copyright;
            }
            result.product = read(L"ProductName");
            result.file = read(L"FileVersion");
            VS_FIXEDFILEINFO* fixed = nullptr;
            UINT fixedSize = 0;
            if (result.file.find(L"Unavailable") == 0 &&
                VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&fixed), &fixedSize) &&
                fixedSize >= sizeof(VS_FIXEDFILEINFO) && fixed->dwSignature == 0xfeef04bd)
            {
                result.file = std::to_wstring(HIWORD(fixed->dwFileVersionMS)) + L"." +
                    std::to_wstring(LOWORD(fixed->dwFileVersionMS)) + L"." +
                    std::to_wstring(HIWORD(fixed->dwFileVersionLS)) + L"." +
                    std::to_wstring(LOWORD(fixed->dwFileVersionLS));
            }
            return result;
        }

        if (noVersionResource)
            result.company = result.file = result.product = L"Unavailable (no version resource)";
        else if (firstUnexpectedError)
            warnings.push_back(path + L": " + ErrorText(firstUnexpectedOperation, firstUnexpectedError));

        return result;
    }

    // Apply module classification in priority order:
    // 1) Windows hotpatch modules are identified first and excluded from injected heuristics.
    // 2) Remaining modules are evaluated by Rule A/B/C and flagged as potentially injected.
    void Classify(Module& module, const std::wstring& windows, const std::wstring& application)
    {
        // Classification is heuristic metadata, not proof of injection or Microsoft authorship.
        const auto name = Lower(module.name);
        const auto path = Lower(module.path);
        const bool withinWindows = !module.path.empty() && IsWithin(module.path, windows);
        const bool hotpatchSuffix = name.size() >= 13 &&
            name.compare(name.size() - 13, 13, L"_hotpatch.dll") == 0;
        module.hotpatch = hotpatchSuffix || (withinWindows && (
            name.find(L"hotpatch") != std::wstring::npos ||
            path.find(L"\\hotpatch\\") != std::wstring::npos ||
            path.find(L"\\hotpatch-") != std::wstring::npos ||
            path.find(L"\\hotpatch_") != std::wstring::npos));
        const auto company = Lower(module.version.company);
        if (module.hotpatch)
        {
            module.microsoft = company.find(L"microsoft") != std::wstring::npos;
            return;
        }
        if (!module.path.empty() && !IsWithin(module.path, windows) && !IsWithin(module.path, application))
            module.reasons.push_back(L"Rule A: outside Windows and application directories");
        const wchar_t* vendors[] = { L"crowdstrike", L"sentinelone", L"tanium", L"nexthink",
            L"datadog", L"dynatrace", L"appdynamics", L"cisco", L"vmware", L"citrix",
            L"beyondtrust", L"microsoft defender" };
        for (const auto vendor : vendors)
        {
            if (company.find(vendor) != std::wstring::npos)
            {
                module.reasons.push_back(std::wstring(L"Rule B: company contains ") + vendor);
                break;
            }
        }
        const wchar_t* patterns[] = { L"sense", L"crowd", L"falcon", L"sentinel", L"tanium",
            L"dtrace", L"appd", L"ddog", L"nexthink" };
        for (const auto pattern : patterns)
        {
            if (name.find(pattern) != std::wstring::npos)
            {
                module.reasons.push_back(std::wstring(L"Rule C: module name contains ") + pattern);
                break;
            }
        }
        module.microsoft = company.find(L"microsoft") != std::wstring::npos;
    }

    // Estimate a module's resident working-set usage by walking its image range page-by-page.
    // QueryWorkingSetEx reports whether each probed page is currently resident in this process.
    std::optional<std::uint64_t> ReadResidentBytes(HANDLE process, const Module& module,
        DWORD pageSize, std::vector<std::wstring>& warnings, bool reportFailures = true)
    {
        if (!module.size || !*module.size)
            return {};

        const std::uint64_t imageSize = *module.size;
        const std::uint64_t pageCount = (imageSize + pageSize - 1) / pageSize;
        std::uint64_t residentBytes = 0;
        constexpr DWORD batchSize = 1024;

        for (std::uint64_t pageOffset = 0; pageOffset < pageCount; pageOffset += batchSize)
        {
            const DWORD count = static_cast<DWORD>((std::min)(std::uint64_t{batchSize}, pageCount - pageOffset));
            std::vector<PSAPI_WORKING_SET_EX_INFORMATION> pages(count);
            for (DWORD i = 0; i < count; ++i)
            {
                const std::uint64_t byteOffset = (pageOffset + i) * pageSize;
                if (byteOffset > (std::numeric_limits<std::uintptr_t>::max)() - module.base)
                    return {};
                pages[i].VirtualAddress = reinterpret_cast<PVOID>(module.base + byteOffset);
            }

            if (!QueryWorkingSetEx(process, pages.data(), static_cast<DWORD>(pages.size() * sizeof(pages[0]))))
            {
                if (reportFailures)
                    warnings.push_back(module.name + L": " + ErrorText(L"QueryWorkingSetEx", GetLastError()));
                return {};
            }

            for (const auto& page : pages)
                if (page.VirtualAttributes.Valid)
                    residentBytes += pageSize;
        }

        return residentBytes;
    }

    std::vector<Module> ReadModules(HANDLE process, unsigned architecture, const std::wstring& windows,
        const std::wstring& application, std::vector<std::wstring>& warnings, bool& incomplete)
    {
        // A changing module list can cause transient read failures; mark the sample incomplete
        // and let observation mode decide whether to retain the previous complete snapshot.
        incomplete = false;
        bool waitedForExit = false;
        const auto checkReadFailure = [&](DWORD error)
        {
            incomplete = true;
            const bool mayBeExiting = error == ERROR_INVALID_HANDLE || error == ERROR_PARTIAL_COPY;
            const DWORD timeout = mayBeExiting && !waitedForExit ? 100 : 0;
            if (timeout) waitedForExit = true;
            RequireRunning(process, timeout);
        };
        // A module can be unloaded by the target in the brief window between enumerating its
        // handle and reading its details, which surfaces as ERROR_INVALID_HANDLE/PARTIAL_COPY on
        // an otherwise-healthy, still-running process. A couple of immediate retries recovers
        // from that race without masking a handle that is genuinely gone for good.
        constexpr int kModuleReadRetryAttempts = 3;
        const auto isTransientModuleReadError = [](DWORD error)
        {
            return error == ERROR_INVALID_HANDLE || error == ERROR_PARTIAL_COPY;
        };
        std::vector<HMODULE> handles(128);
        DWORD needed = 0;
        bool complete = false;
        bool enumerationFailed = false;
        // Module lists can change while enumerating, so retry with resized buffers until stable.
        for (int attempt = 0; attempt < 8; ++attempt)
        {
            const DWORD capacity = static_cast<DWORD>(handles.size() * sizeof(HMODULE));
            if (!EnumProcessModulesEx(process, handles.data(), capacity, &needed,
                architecture == 32 ? LIST_MODULES_32BIT : LIST_MODULES_64BIT))
            {
                // Follow the same "mark incomplete, don't throw" contract as the per-module
                // read failures below: checkReadFailure() still throws TargetExited if the
                // process has actually exited, but a transient failure on a still-running
                // process must not abort an in-progress observation session (it previously
                // did, via an unconditional Fail() here, discarding any accumulated peak data).
                const DWORD error = GetLastError();
                checkReadFailure(error);
                warnings.push_back(ErrorText(L"EnumProcessModulesEx", error));
                enumerationFailed = true;
                break;
            }
            if (needed <= capacity)
            {
                handles.resize(needed / sizeof(HMODULE));
                complete = true;
                break;
            }
            handles.resize(needed / sizeof(HMODULE) + 32);
        }
        if (enumerationFailed)
            return {};
        if (!complete)
            throw std::runtime_error("The loaded module list did not stabilize after eight attempts.");
        SYSTEM_INFO system{};
        GetSystemInfo(&system);
        std::vector<Module> modules;
        modules.reserve(handles.size());
        for (const auto handle : handles)
        {
            Module module;
            module.base = reinterpret_cast<std::uintptr_t>(handle);
            std::vector<wchar_t> path(32768);
            DWORD length = 0;
            DWORD nameError = ERROR_SUCCESS;
            for (int moduleAttempt = 0; moduleAttempt < kModuleReadRetryAttempts; ++moduleAttempt)
            {
                length = GetModuleFileNameExW(process, handle, path.data(), static_cast<DWORD>(path.size()));
                if (length && length < path.size()) { nameError = ERROR_SUCCESS; break; }
                nameError = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
                if (!isTransientModuleReadError(nameError) || moduleAttempt + 1 >= kModuleReadRetryAttempts) break;
                Sleep(5);
            }
            if (!length || length >= path.size())
            {
                checkReadFailure(nameError);
                warnings.push_back(ErrorText(L"GetModuleFileNameExW", nameError) + L" Base: " +
                    std::to_wstring(module.base));
                module.name = L"Unavailable";
            }
            else
            {
                module.path = NormalizeModulePathForFileApis(std::wstring(path.data(), length), windows);
                module.name = FileName(module.path);
                module.version = ReadVersion(module.path, windows, architecture, warnings);
            }
            MODULEINFO info{};
            DWORD infoError = ERROR_SUCCESS;
            bool infoOk = false;
            for (int moduleAttempt = 0; moduleAttempt < kModuleReadRetryAttempts; ++moduleAttempt)
            {
                infoOk = GetModuleInformation(process, handle, &info, sizeof(info)) != FALSE;
                if (infoOk) break;
                infoError = GetLastError();
                if (!isTransientModuleReadError(infoError) || moduleAttempt + 1 >= kModuleReadRetryAttempts) break;
                Sleep(5);
            }
            if (!infoOk)
            {
                checkReadFailure(infoError);
                warnings.push_back(module.name + L": " + ErrorText(L"GetModuleInformation", infoError));
            }
            else
            {
                module.size = info.SizeOfImage;
                module.residentBytes = ReadResidentBytes(process, module, system.dwPageSize, warnings);
                module.peakResidentBytes = module.residentBytes;
            }
            Classify(module, windows, application);
            modules.push_back(std::move(module));
        }

        RequireRunning(process);
        return modules;
    }

    struct Identity
    {
        std::wstring user;
        std::wstring domain;
        std::wstring integrity;
    };

    std::vector<BYTE> TokenData(HANDLE token, TOKEN_INFORMATION_CLASS type)
    {
        DWORD needed = 0;
        if (GetTokenInformation(token, type, nullptr, 0, &needed) || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            Fail(L"GetTokenInformation(size)");
        std::vector<BYTE> data(needed);
        if (!GetTokenInformation(token, type, data.data(), needed, &needed))
            Fail(L"GetTokenInformation");
        return data;
    }

    Identity ReadIdentity(HANDLE process)
    {
        // Require an exact user-SID match before collecting process details; elevation level may differ.
        HANDLE rawToken = nullptr;
        if (!OpenProcessToken(process, TOKEN_QUERY, &rawToken))
            Fail(L"OpenProcessToken(target)");
        Handle token(rawToken);
        const auto userData = TokenData(token.value, TokenUser);
        const auto user = reinterpret_cast<const TOKEN_USER*>(userData.data());
        HANDLE rawInspectorToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawInspectorToken))
            Fail(L"OpenProcessToken(inspector)");
        Handle inspectorToken(rawInspectorToken);
        const auto inspectorUserData = TokenData(inspectorToken.value, TokenUser);
        const auto inspectorUser = reinterpret_cast<const TOKEN_USER*>(inspectorUserData.data());
        if (!EqualSid(user->User.Sid, inspectorUser->User.Sid))
            throw std::runtime_error("The target process belongs to a different user. Only same-user inspection is supported.");
        DWORD nameSize = 0, domainSize = 0;
        SID_NAME_USE use{};
        if (LookupAccountSidW(nullptr, user->User.Sid, nullptr, &nameSize, nullptr, &domainSize, &use) ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            Fail(L"LookupAccountSidW(size)");
        std::vector<wchar_t> name(nameSize);
        std::vector<wchar_t> domain((std::max)(domainSize, DWORD{ 1 }));
        domainSize = static_cast<DWORD>(domain.size());
        if (!LookupAccountSidW(nullptr, user->User.Sid, name.data(), &nameSize, domain.data(), &domainSize, &use))
            Fail(L"LookupAccountSidW");
        Identity identity{ name.data(), domain.data(), L"" };
        const auto integrityData = TokenData(token.value, TokenIntegrityLevel);
        const auto label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(integrityData.data());
        if (!IsValidSid(label->Label.Sid) || *GetSidSubAuthorityCount(label->Label.Sid) == 0)
            Fail(L"Token integrity SID validation", ERROR_INVALID_SID);
        const DWORD level = *GetSidSubAuthority(label->Label.Sid,
            *GetSidSubAuthorityCount(label->Label.Sid) - 1);
        if (level < SECURITY_MANDATORY_LOW_RID) identity.integrity = L"Untrusted";
        else if (level < SECURITY_MANDATORY_MEDIUM_RID) identity.integrity = L"Low";
        else if (level < SECURITY_MANDATORY_HIGH_RID) identity.integrity = L"Medium";
        else if (level < SECURITY_MANDATORY_SYSTEM_RID) identity.integrity = L"High";
        else if (level < SECURITY_MANDATORY_PROTECTED_PROCESS_RID) identity.integrity = L"System";
        else identity.integrity = L"Protected process";
        identity.integrity += L" (RID " + std::to_wstring(level) + L")";
        return identity;
    }

    BOOL CALLBACK CountPageFiles(LPVOID context, PENUM_PAGE_FILE_INFORMATION info, LPCWSTR)
    {
        *static_cast<std::uint64_t*>(context) += static_cast<std::uint64_t>(info->TotalSize);
        return TRUE;
    }

    struct AddressSpace
    {
        std::uint64_t reserved = 0;
        std::uint64_t committed = 0;
    };

    AddressSpace ReadAddressSpace(HANDLE process, unsigned architecture)
    {
        // Walk virtual regions to sum committed/reserved bytes, stopping at the target's address-space limit.
        AddressSpace result;
        std::uintptr_t address = 0;
        for (;;)
        {
            if (architecture == 32 && static_cast<std::uint64_t>(address) >= (std::uint64_t{ 1 } << 32))
                break;
            MEMORY_BASIC_INFORMATION info{};
            if (!VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info, sizeof(info)))
            {
                const DWORD error = GetLastError();
                if (error == ERROR_INVALID_PARAMETER)
                    break; // The first address beyond the target-accessible address space.
                Fail(L"VirtualQueryEx", error);
            }
            const std::uint64_t regionSize = architecture == 32 ?
                (std::min)(static_cast<std::uint64_t>(info.RegionSize),
                    (std::uint64_t{ 1 } << 32) - static_cast<std::uint64_t>(address)) : info.RegionSize;
            if (info.State == MEM_COMMIT) result.committed += regionSize;
            else if (info.State == MEM_RESERVE) result.reserved += regionSize;
            const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
            if (info.RegionSize > (std::numeric_limits<std::uintptr_t>::max)() - base)
                break;
            const auto next = base + info.RegionSize;
            if (next <= address)
                throw std::runtime_error("VirtualQuery returned a non-advancing region.");
            address = next;
        }
        return result;
    }

    void PrintModule(std::wostream& out, const Module& module, unsigned architecture = sizeof(void*) * 8)
    {
        if (module.hotpatch)
            out << L"*** WINDOWS HOTPATCH ***\n";
        else if (!module.reasons.empty())
            out << L"*** POTENTIALLY INJECTED ***\n";
        out << L"Module Name: " << module.name << L"\nPath: "
            << (module.path.empty() ? L"Unavailable" : module.path) << L"\nBase: 0x"
            << std::hex << std::uppercase << std::setw(architecture / 4) << std::setfill(L'0')
            << module.base << std::dec << std::nouppercase << std::setfill(L' ')
            << L"\nSize: " << (module.size ? Mb(*module.size) + L" MB" : L"Unavailable (see warnings)")
            << L"\nResident In Working Set: " << (module.residentBytes ? Mb(*module.residentBytes) + L" MB" : L"Unavailable (see warnings)")
            << L"\nPeak Resident In Working Set: " << (module.peakResidentBytes ? Mb(*module.peakResidentBytes) + L" MB" : L"Unavailable (see warnings)")
            << L"\nCompany: " << module.version.company
            << L"\nVersion: " << module.version.file << L"\nProduct: " << module.version.product << L"\n";
        for (const auto& reason : module.reasons)
            out << L"Reason: " << reason << L"\n";
        out << L"\n";
    }

    std::wstring CsvField(const std::wstring& text)
    {
        // Escape CSV syntax and prefix spreadsheet formula-like text; numeric report columns bypass this helper.
        const auto first = std::find_if_not(text.begin(), text.end(), [](wchar_t c)
        {
            return c <= L' ' || std::iswspace(c) || c == L'\uFEFF';
        });
        const bool formula = first != text.end() &&
            (*first == L'=' || *first == L'+' || *first == L'-' || *first == L'@');
        const bool leadingControl = !text.empty() && text.front() < L' ';
        std::wstring result = L"\"";
        // CSV quoting alone does not stop spreadsheets from interpreting formulas.
        if (formula || leadingControl) result += L'\'';
        for (const auto c : text)
        {
            if (c == L'\"') result += L'\"';
            result += c;
        }
        return result + L"\"";
    }

    void WriteBytes(HANDLE handle, const std::string& bytes)
    {
        size_t offset = 0;
        while (offset < bytes.size())
        {
            DWORD written = 0;
            const DWORD count = static_cast<DWORD>((std::min)(bytes.size() - offset, size_t{ 1048576 }));
            if (!WriteFile(handle, bytes.data() + offset, count, &written, nullptr))
                Fail(L"WriteFile");
            if (!written)
                Fail(L"WriteFile (zero bytes written)", ERROR_WRITE_FAULT);
            offset += written;
        }
    }

    void PrintConsole(const std::wstring& text)
    {
#ifdef MEMINSPUI_EMBEDDED
        if (embeddedOutputCapture)
        {
            embeddedOutputCapture->append(text);
            return;
        }
#endif
        const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (!GetConsoleMode(output, &mode))
        {
            WriteBytes(output, Utf8(text));
            return;
        }
        size_t offset = 0;
        while (offset < text.size())
        {
            DWORD written = 0;
            const DWORD count = static_cast<DWORD>((std::min)(text.size() - offset, size_t{ 8192 }));
            if (!WriteConsoleW(output, text.data() + offset, count, &written, nullptr))
                Fail(L"WriteConsoleW");
            if (!written)
                Fail(L"WriteConsoleW (zero characters written)", ERROR_WRITE_FAULT);
            offset += written;
        }
    }

    // Write UTF-8 reports with a BOM; CREATE_NEW protects non-overwrite exports from name collisions.
    bool WriteExport(const std::wstring& path, const std::wstring& text, bool overwrite)
    {
        Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            overwrite ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (file.value == INVALID_HANDLE_VALUE)
        {
            const DWORD error = GetLastError();
            if (!overwrite && (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS))
                return false;
            throw std::runtime_error(Utf8(path + L": " + ErrorText(L"CreateFileW", error)));
        }
        WriteBytes(file.value, std::string("\xEF\xBB\xBF") + Utf8(text));
        if (!FlushFileBuffers(file.value))
            Fail(L"FlushFileBuffers");
        return true;
    }

    // Resident-byte total for one module category (injected/hotpatched) across a module list.
    // "available" is false if any contributing module's resident-byte sample could not be read
    // (so the total is a lower bound, not an exact figure); "present" is true if at least one
    // module in this list belongs to the category at all.
    struct ResidentCategoryTotal
    {
        std::uint64_t bytes = 0;
        bool available = true;
        bool present = false;
    };

    // Shared by the initial snapshot, each observation sample, and the final report summary so
    // the injected/hotpatch resident-byte accounting logic exists in exactly one place.
    void AddToResidentCategoryTotal(ResidentCategoryTotal& total, const Module& module)
    {
        total.present = true;
        if (module.residentBytes)
            total.bytes += *module.residentBytes;
        else
            total.available = false;
    }

    struct InjectedHotpatchResidentTotals
    {
        ResidentCategoryTotal injected;
        ResidentCategoryTotal hotpatch;
    };

    InjectedHotpatchResidentTotals SumInjectedAndHotpatchResidentBytes(const std::vector<Module>& modules)
    {
        InjectedHotpatchResidentTotals totals;
        for (const auto& module : modules)
        {
            if (!module.reasons.empty())
                AddToResidentCategoryTotal(totals.injected, module);
            if (module.hotpatch)
                AddToResidentCategoryTotal(totals.hotpatch, module);
        }
        return totals;
    }
}

int wmain(int argc, wchar_t* argv[])
{
    // Collection pipeline: validate options and target identity, sample process/modules,
    // build the text/CSV reports, and stage then commit the exports.
    try
    {
        if (argc == 2 && (OptionEquals(argv[1], L"--help") || OptionEquals(argv[1], L"/?")))
        {
            PrintConsole(L"Usage: MemoryInspector.exe [--pid <PID>] [--observe [<minutes>]]\n"
                L"Default: inspect this process. --pid: inspect a running process owned by the same user.\n"
                L"--observe <minutes> samples until the duration expires; --observe alone samples until the PID exits.\n"
                L"Use the x64 inspector for 64-bit targets. Reports are saved beside MemoryInspector.exe.\n");
            return 0;
        }
        DWORD targetPid = GetCurrentProcessId();
        bool pidSpecified = false;
        bool observeEnabled = false;
        std::optional<std::uint64_t> observeMinutes;
        for (int i = 1; i < argc; ++i)
        {
            if (OptionEquals(argv[i], L"--pid"))
            {
                if (pidSpecified || i + 1 >= argc)
                    throw std::runtime_error("Usage: MemoryInspector.exe [--pid <PID>] [--observe [<minutes>]]. Use --help for details.");
                targetPid = ParsePid(argv[++i]);
                pidSpecified = true;
            }
            else if (OptionEquals(argv[i], L"--observe"))
            {
                if (observeEnabled)
                    throw std::runtime_error("--observe may be specified only once.");
                observeEnabled = true;
                if (i + 1 < argc && !OptionEquals(argv[i + 1], L"--pid") &&
                    std::wstring(argv[i + 1]).find(L"--") != 0)
                    observeMinutes = ParseMinutes(argv[++i]);
            }
            else
            {
                throw std::runtime_error("Usage: MemoryInspector.exe [--pid <PID>] [--observe [<minutes>]]. Use --help for details.");
            }
        }
        if (!pidSpecified && observeEnabled)
            throw std::runtime_error("--observe requires --pid. Use --help for details.");
        if (!pidSpecified)
            targetPid = GetCurrentProcessId();
        Handle target(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, targetPid));
        if (!target.value)
            Fail(L"OpenProcess (target must be running and accessible to this user)");
        RequireRunning(target.value);
#ifdef MEMINSPUI_EMBEDDED
        // Aggregate discovery records process start times so a reused PID is not mistaken for its original target.
        if (embeddedExpectedCreationTime)
        {
            FILETIME created{}, exited{}, kernel{}, user{};
            if (!GetProcessTimes(target.value, &created, &exited, &kernel, &user))
                Fail(L"GetProcessTimes");
            if (CompareFileTime(&created, &*embeddedExpectedCreationTime) != 0)
                throw std::runtime_error("The process ID was reused after enumeration.");
        }
#endif
        // Confirm the target belongs to this user and that its architecture is readable by this build.
        const Identity identity = ReadIdentity(target.value);
        const unsigned architecture = ProcessArchitecture(target.value);
        if (architecture > sizeof(void*) * 8)
            throw std::runtime_error("A 32-bit inspector cannot inspect a 64-bit target. Run the x64 MemoryInspector.exe.");
        std::vector<std::wstring> warnings;
        std::vector<wchar_t> pathBuffer(32768);
        const DWORD pathLength = GetModuleFileNameW(nullptr, pathBuffer.data(), static_cast<DWORD>(pathBuffer.size()));
        if (!pathLength || pathLength >= pathBuffer.size())
            Fail(L"GetModuleFileNameW", pathLength ? ERROR_INSUFFICIENT_BUFFER : GetLastError());
        const std::wstring inspectorPath(pathBuffer.data(), pathLength);
#ifdef MEMINSPUI_EMBEDDED
        const std::wstring outputDirectory = inspectorOutputDirectory.empty() ?
            inspectorPath.substr(0, inspectorPath.find_last_of(L'\\') + 1) : inspectorOutputDirectory;
#else
        const std::wstring outputDirectory = inspectorPath.substr(0, inspectorPath.find_last_of(L'\\') + 1);
#endif
        DWORD executableLength = static_cast<DWORD>(pathBuffer.size());
        if (!QueryFullProcessImageNameW(target.value, 0, pathBuffer.data(), &executableLength))
            Fail(L"QueryFullProcessImageNameW");
        const std::wstring executable(pathBuffer.data(), executableLength);
#ifdef MEMINSPUI_EMBEDDED
        if (!embeddedExpectedExecutable.empty() &&
            CompareStringOrdinal(FileName(executable).c_str(), -1,
                embeddedExpectedExecutable.c_str(), -1, TRUE) != CSTR_EQUAL)
            throw std::runtime_error("The process ID now belongs to a different executable.");
#endif
        const std::wstring application = executable.substr(0, executable.find_last_of(L'\\') + 1);
        const UINT windowsLength = GetWindowsDirectoryW(pathBuffer.data(), static_cast<UINT>(pathBuffer.size()));
        if (!windowsLength || windowsLength >= pathBuffer.size())
            Fail(L"GetWindowsDirectoryW", windowsLength ? ERROR_INSUFFICIENT_BUFFER : GetLastError());
        const std::wstring windows(pathBuffer.data(), windowsLength);
        wchar_t machine[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD machineLength = static_cast<DWORD>(std::size(machine));
        if (!GetComputerNameW(machine, &machineLength))
            Fail(L"GetComputerNameW");
        OSVERSIONINFOEXW os{};
        os.dwOSVersionInfoSize = sizeof(os);
#pragma warning(push)
#pragma warning(disable: 4996)
        const BOOL versionAvailable = GetVersionExW(reinterpret_cast<OSVERSIONINFOW*>(&os));
#pragma warning(pop)
        if (!versionAvailable)
            Fail(L"GetVersionExW");
        MEMORYSTATUSEX memory{};
        memory.dwLength = sizeof(memory);
        if (!GlobalMemoryStatusEx(&memory))
            Fail(L"GlobalMemoryStatusEx");
        SYSTEM_INFO system{};
        GetSystemInfo(&system);
        std::uint64_t pageFilePages = 0;
        const BOOL pageFilesAvailable = EnumPageFilesW(CountPageFiles, &pageFilePages);
        if (!pageFilesAvailable)
            warnings.push_back(ErrorText(L"EnumPageFilesW", GetLastError()));
        PROCESS_MEMORY_COUNTERS_EX counters{};
        counters.cb = sizeof(counters);
        if (!GetProcessMemoryInfo(target.value, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),
            sizeof(counters)))
            Fail(L"GetProcessMemoryInfo");
        const AddressSpace addressSpace = ReadAddressSpace(target.value, architecture);
        bool initialModulesIncomplete = false;
        std::vector<Module> modules = ReadModules(target.value, architecture, windows, application, warnings,
            initialModulesIncomplete);
        if (initialModulesIncomplete)
            warnings.push_back(L"The initial module snapshot is incomplete; some module details are unavailable.");

        const auto initialResidentTotals = SumInjectedAndHotpatchResidentBytes(modules);
        std::uint64_t injectedPeakResidentBytes = initialResidentTotals.injected.bytes;
        std::uint64_t hotpatchPeakResidentBytes = initialResidentTotals.hotpatch.bytes;
        bool injectedPeakResidentAvailable = initialResidentTotals.injected.available;
        bool hotpatchPeakResidentAvailable = initialResidentTotals.hotpatch.available;

        bool targetExited = false;
        bool observationTimedOut = false;
        bool incompleteObservationReported = false;
        std::uint64_t observationSampleCount = observeEnabled ? 1 : 0;
        ULONGLONG observationElapsedMilliseconds = 0;
        const ULONGLONG observationStart = observeEnabled ? GetTickCount64() : 0;
        const ULONGLONG observationDurationMilliseconds = observeMinutes ?
            (*observeMinutes * 60000) : 0;

        if (observeEnabled)
        {
            // Observation mode refreshes modules/resident usage roughly every second
            // until timeout or target exit, carrying peak values across snapshots.
            for (;;)
            {
                const DWORD waitStatus = WaitForSingleObject(target.value, 1000);
                if (waitStatus == WAIT_FAILED)
                    Fail(L"WaitForSingleObject(observation)");
                if (waitStatus == WAIT_OBJECT_0)
                {
                    targetExited = true;
                    warnings.push_back(L"The target process exited during observation. The last available module snapshot is shown.");
                    break;
                }

                observationElapsedMilliseconds = GetTickCount64() - observationStart;
                if (observeMinutes && observationElapsedMilliseconds >= observationDurationMilliseconds)
                {
                    observationTimedOut = true;
                    break;
                }

                std::vector<Module> observed;
                std::vector<std::wstring> sampleWarnings;
                bool incomplete = false;
                try
                {
                    observed = ReadModules(target.value, architecture, windows, application, sampleWarnings, incomplete);
                }
                catch (const TargetExited&)
                {
                    targetExited = true;
                    warnings.push_back(L"The target process exited during observation. The last available module snapshot is shown.");
                    break;
                }
                // Keep the last complete observation instead of replacing it with partial module data.
                if (incomplete)
                {
                    if (!incompleteObservationReported)
                    {
                        warnings.push_back(L"An incomplete module observation was skipped; the previous snapshot was retained. "
                            L"First warning: " + sampleWarnings.front() + L" (" +
                            std::to_wstring(sampleWarnings.size()) + L" warning(s) in this sample). Further incomplete samples are also skipped.");
                        incompleteObservationReported = true;
                    }
                    continue;
                }
                warnings.insert(warnings.end(), sampleWarnings.begin(), sampleWarnings.end());

                for (auto& module : observed)
                {
                    for (const auto& previous : modules)
                    {
                        if (module.base == previous.base && module.path == previous.path)
                        {
                            if (!module.peakResidentBytes ||
                                (previous.peakResidentBytes && *previous.peakResidentBytes > *module.peakResidentBytes))
                                module.peakResidentBytes = previous.peakResidentBytes;
                            break;
                        }
                    }
                }
                modules = std::move(observed);

                const auto sampleResidentTotals = SumInjectedAndHotpatchResidentBytes(modules);
                if (sampleResidentTotals.injected.available &&
                    sampleResidentTotals.injected.bytes > injectedPeakResidentBytes)
                    injectedPeakResidentBytes = sampleResidentTotals.injected.bytes;
                if (sampleResidentTotals.hotpatch.available &&
                    sampleResidentTotals.hotpatch.bytes > hotpatchPeakResidentBytes)
                    hotpatchPeakResidentBytes = sampleResidentTotals.hotpatch.bytes;
                if (!sampleResidentTotals.injected.available)
                    injectedPeakResidentAvailable = false;
                if (!sampleResidentTotals.hotpatch.available)
                    hotpatchPeakResidentAvailable = false;

                ++observationSampleCount;
            }
            observationElapsedMilliseconds = targetExited ? GetTickCount64() - observationStart :
                (observeMinutes ? observationDurationMilliseconds : observationElapsedMilliseconds);
        }
        else
        {
            RequireRunning(target.value);
        }
        // Summarize the final complete module snapshot; observation peaks were accumulated separately.
        const auto microsoftCount = std::count_if(modules.begin(), modules.end(),
            [](const Module& module) { return module.microsoft; });
        const auto injectedCount = std::count_if(modules.begin(), modules.end(),
            [](const Module& module) { return !module.reasons.empty(); });
        const auto hotpatchCount = std::count_if(modules.begin(), modules.end(),
            [](const Module& module) { return module.hotpatch; });

        const auto finalResidentTotals = SumInjectedAndHotpatchResidentBytes(modules);
        const std::uint64_t injectedResidentBytes = finalResidentTotals.injected.bytes;
        const std::uint64_t hotpatchResidentBytes = finalResidentTotals.hotpatch.bytes;
        const bool injectedResidentAvailable = finalResidentTotals.injected.available;
        const bool hotpatchResidentAvailable = finalResidentTotals.hotpatch.available;
        const bool hasInjected = finalResidentTotals.injected.present;
        const bool hasHotpatch = finalResidentTotals.hotpatch.present;

        SYSTEMTIME now{};
        GetLocalTime(&now);
        wchar_t timestamp[32]{};
        swprintf_s(timestamp, L"%04u%02u%02u_%02u%02u%02u", now.wYear, now.wMonth, now.wDay,
            now.wHour, now.wMinute, now.wSecond);
        const std::wstring osName = os.wProductType != VER_NT_WORKSTATION ? L"Windows Server" :
            os.dwBuildNumber >= 22000 ? L"Windows 11" : L"Windows 10";
        const std::wstring osVersion = osName + L" " + std::to_wstring(os.dwMajorVersion) + L"." +
            std::to_wstring(os.dwMinorVersion) + L" (Build " + std::to_wstring(os.dwBuildNumber) + L")";
        const std::wstring account = identity.domain.empty() ? identity.user : identity.domain + L"\\" + identity.user;
        // Keep report values locale-independent so parsers and the GUI summary see stable decimal formatting.
        std::wostringstream report;
        report.imbue(std::locale::classic());
        report << L"Memory Inspector\nCaptured (local time): " << timestamp
            << L"\nScope: " << (targetPid == GetCurrentProcessId() ? L"current process" : L"external same-user process")
            << L"\nInspector Architecture: " << sizeof(void*) * 8 << L"-bit"
            << (observeEnabled ?
                (L"\nObservation Mode: enabled\nObservation Duration: " +
                    (observeMinutes ? std::to_wstring(*observeMinutes) + L" minute(s)" : L"until target exit") +
                    L"\nObservation Status: " +
                    (targetExited ? L"target exited" : (observationTimedOut ? L"duration completed" : L"completed")) +
                    L"\nObservation Samples: " + std::to_wstring(observationSampleCount) +
                    L"\nObservation Elapsed: " + std::to_wstring(observationElapsedMilliseconds / 1000) + L" seconds") :
                L"")
            << L"\n\n"
            << L"Environment\n-----------\nComputer Name: " << machine
            << L"\nUser Name: " << identity.user << L"\nDomain: " << identity.domain
            << L"\nProcess Integrity Level: " << identity.integrity << L"\nOperating System: " << osVersion
            << L"\nOS Build: " << os.dwBuildNumber << L"\nPhysical RAM: " << Mb(memory.ullTotalPhys)
            << L" MB\nPage File Size: "
            << (pageFilesAvailable ? Mb(pageFilePages * system.dwPageSize) + L" MB" : L"Unavailable (see warnings)")
            << L"\nSystem Commit Limit: " << Mb(memory.ullTotalPageFile) << L" MB\n\n"
            << L"Process Information\n-------------------\nName: " << FileName(executable)
            << L"\nPID: " << targetPid << L"\nArchitecture: " << architecture
            << L"-bit\nPath: " << executable << L"\nOperating System: " << osVersion
            << L"\nUser: " << account << L"\n\n"
            << L"Memory Usage\n------------\nWorking Set: " << Mb(counters.WorkingSetSize)
            << L" MB\nPeak Working Set: " << Mb(counters.PeakWorkingSetSize)
            << L" MB\nPrivate Bytes: " << Mb(counters.PrivateUsage)
            << L" MB\nMemory used by Potentially Injected Modules: "
            << (!hasInjected ? L"0.0 MB" : (injectedResidentAvailable ? Mb(injectedResidentBytes) + L" MB" : L"Unavailable (see warnings)"))
            << L"\nMemory used by Windows Hotpatch Modules: "
            << (!hasHotpatch ? L"0.0 MB" : (hotpatchResidentAvailable ? Mb(hotpatchResidentBytes) + L" MB" : L"Unavailable (see warnings)"))
            << L"\nPeak Memory used by Potentially Injected Modules: "
            << (!hasInjected ? L"0.0 MB" : (injectedPeakResidentAvailable ? Mb(injectedPeakResidentBytes) + L" MB" : L"Unavailable (see warnings)"))
            << L"\nPeak Memory used by Windows Hotpatch Modules: "
            << (!hasHotpatch ? L"0.0 MB" : (hotpatchPeakResidentAvailable ? Mb(hotpatchPeakResidentBytes) + L" MB" : L"Unavailable (see warnings)"))
            << L"\nNote: Classification totals use resident working-set bytes and include shared pages; they are not private or exclusive memory.\n"
            << L"Pagefile Usage: " << Mb(counters.PagefileUsage)
            << L" MB\nPeak Pagefile Usage: " << Mb(counters.PeakPagefileUsage)
            << L" MB\nVirtual Size: " << Mb(addressSpace.reserved + addressSpace.committed)
            << L" MB\nVirtual Committed: " << Mb(addressSpace.committed)
            << L" MB\nVirtual Reserved: " << Mb(addressSpace.reserved)
            << L" MB\nPaged Pool: " << Mb(counters.QuotaPagedPoolUsage)
            << L" MB\nNon-Paged Pool: " << Mb(counters.QuotaNonPagedPoolUsage)
            << L" MB\nNote: Pagefile Usage is process commit charge, not bytes physically in the page file.\n"
            << L"Virtual Size is committed + reserved address space, excluding free regions.\n"
            << L"Measurements are sequential snapshots; the target is not suspended.\n"
            << (targetPid == GetCurrentProcessId() ? L"Self-inspection includes this utility's own overhead.\n\n" :
                L"External inspection does not load diagnostic code into the target.\n\n")
            << L"Module Summary\n--------------\nTotal Modules: " << modules.size()
            << L"\nMicrosoft Modules: " << microsoftCount
            << L"\nNon-Microsoft Modules: " << modules.size() - microsoftCount
            << L"\nPotentially Injected: " << injectedCount
            << L"\nWindows Hotpatch Modules: " << hotpatchCount
            << L"\nMicrosoft classification uses CompanyName metadata, not signature verification.\n"
            << L"Non-Microsoft count includes modules with unavailable company metadata.\n\n"
            << L"CLR Detection\n-------------\n";
        bool clrFound = false;
        for (const auto& module : modules)
        {
            const auto name = Lower(module.name);
            if (name == L"clr.dll" || name == L"mscorwks.dll" || name == L"coreclr.dll")
            {
                report << L"CLR Runtime Detected: " << module.name << L"\nCLR Version: " << module.version.file << L"\n";
                clrFound = true;
            }
        }
        if (!clrFound) report << L"No CLR runtime detected.\n";
        report << L"\nFull Module List\n----------------\n";
        for (const auto& module : modules) PrintModule(report, module, architecture);
        report << L"Windows Hotpatch Modules\n-----------------------\n"
            << L"These modules matched Windows hotpatch naming or path indicators and were excluded from injected-module heuristics.\n\n";
        if (!hotpatchCount) report << L"None detected.\n\n";
        for (const auto& module : modules)
            if (module.hotpatch) PrintModule(report, module, architecture);
        report << L"Potentially Injected Modules\n---------------------------\n"
            << L"Heuristics only: flags do not prove injection, malware, or memory-usage causation.\n"
            << L"Legitimate dependencies may be flagged; in-process software may also go undetected.\n\n";
        if (!injectedCount) report << L"None detected by the configured heuristics.\n\n";
        for (const auto& module : modules)
            if (!module.reasons.empty()) PrintModule(report, module, architecture);
        std::vector<const Module*> largest;
        for (const auto& module : modules) largest.push_back(&module);
        std::stable_sort(largest.begin(), largest.end(),
            [](const Module* left, const Module* right)
            {
                if (left->residentBytes && right->residentBytes)
                    return *left->residentBytes > *right->residentBytes;
                if (left->residentBytes)
                    return true;
                if (right->residentBytes)
                    return false;
                return left->size > right->size;
            });
        report << L"Largest Modules By Resident Working Set\n--------------------------------------\nResident pages are physically present in this process working set; shared pages are counted here, and this is not private or exclusive memory usage.\n";
        for (const auto module : largest)
            report << module->name << L" "
                << (module->residentBytes ? Mb(*module->residentBytes) + L" MB resident" : L"Unavailable (see warnings)")
                << L" (" << (module->size ? Mb(*module->size) + L" MB image" : L"Unavailable image") << L")\n";
        report << L"\nWarnings\n--------\n";
        if (warnings.empty()) report << L"None.\n";
        for (const auto& warning : warnings) report << warning << L"\n";
        const std::wstring text = report.str();
        PrintConsole(text);
        // Text metadata uses CsvField; numeric and boolean columns remain plain typed values.
        std::wostringstream csv;
        csv.imbue(std::locale::classic());
        csv << L"ModuleName,SizeMB,ResidentWorkingSetMB,PeakResidentWorkingSetMB,Company,Version,Product,Path,WindowsHotpatch,SuspectedInjected\r\n";
        for (const auto& module : modules)
            csv << CsvField(module.name) << L"," << (module.size ? Mb(*module.size) : L"")
                << L"," << (module.residentBytes ? Mb(*module.residentBytes) : L"")
                << L"," << (module.peakResidentBytes ? Mb(*module.peakResidentBytes) : L"")
                << L"," << CsvField(module.version.company)
                << L"," << CsvField(module.version.file)
                << L"," << CsvField(module.version.product) << L"," << CsvField(module.path) << L","
                << (module.hotpatch ? L"true" : L"false") << L","
                << (module.reasons.empty() ? L"false" : L"true") << L"\r\n";

        const std::wstring reportBase = std::wstring(machine) + L"_" + FileName(executable) + L"_" + std::to_wstring(targetPid);
        const std::wstring csvPath = outputDirectory + reportBase + L".csv";
        const ULONGLONG stagingId = GetTickCount64();
        // Export transaction: stage report/CSV first, then commit both; if CSV commit fails,
        // remove the newly created report to avoid leaving a partial export set.
        std::wstring reportTemp;
        std::wstring csvTemp;
        bool reportStaged = false;
        bool csvStaged = false;
        for (unsigned attempt = 0; attempt < 100; ++attempt)
        {
            reportTemp = outputDirectory + L".MemoryInspectorReport_" +
                std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(stagingId) +
                L"_" + std::to_wstring(attempt) + L".tmp";
            if (WriteExport(reportTemp, text, false))
            {
                reportStaged = true;
                break;
            }
        }
        if (!reportStaged)
            throw std::runtime_error("Cannot create a unique staged report after 100 attempts.");

        for (unsigned attempt = 0; attempt < 100; ++attempt)
        {
            csvTemp = outputDirectory + L".MemoryInspectorModules_" +
                std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(stagingId) +
                L"_" + std::to_wstring(attempt) + L".tmp";
            if (WriteExport(csvTemp, csv.str(), false))
            {
                csvStaged = true;
                break;
            }
        }
        if (!csvStaged)
        {
            DeleteFileW(reportTemp.c_str());
            throw std::runtime_error("Cannot create a unique staged CSV after 100 attempts.");
        }

        const std::wstring reportStem = outputDirectory + reportBase;
        std::wstring reportPath;
        bool reportCommitted = false;
        for (unsigned attempt = 0; attempt < 100; ++attempt)
        {
            reportPath = reportStem + (attempt ? L"_" + std::to_wstring(attempt) : L"") + L".txt";
            if (MoveFileW(reportTemp.c_str(), reportPath.c_str()))
            {
                reportCommitted = true;
                break;
            }
            const DWORD error = GetLastError();
            if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS)
            {
                DeleteFileW(reportTemp.c_str());
                DeleteFileW(csvTemp.c_str());
                throw std::runtime_error(Utf8(reportPath + L": " + ErrorText(L"MoveFileW", error)));
            }
        }
        if (!reportCommitted)
        {
            DeleteFileW(reportTemp.c_str());
            DeleteFileW(csvTemp.c_str());
            throw std::runtime_error("Cannot create a unique report filename after 100 attempts.");
        }

        if (!MoveFileExW(csvTemp.c_str(), csvPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            const DWORD error = GetLastError();
            DeleteFileW(reportPath.c_str());
            DeleteFileW(csvTemp.c_str());
            throw std::runtime_error(Utf8(csvPath + L": " + ErrorText(L"MoveFileExW", error)));
        }

        PrintConsole(L"\nReport exported: " + reportPath + L"\n");
        PrintConsole(L"CSV exported: " + csvPath + L"\n");
#ifdef MEMINSPUI_EMBEDDED
        embeddedMeasurements.values = {
            counters.WorkingSetSize,
            counters.PeakWorkingSetSize,
            counters.PrivateUsage,
            initialModulesIncomplete || (hasInjected && !injectedResidentAvailable) ? std::nullopt : std::optional<std::uint64_t>(hasInjected ? injectedResidentBytes : 0),
            initialModulesIncomplete || (hasHotpatch && !hotpatchResidentAvailable) ? std::nullopt : std::optional<std::uint64_t>(hasHotpatch ? hotpatchResidentBytes : 0),
            initialModulesIncomplete || (hasInjected && !injectedPeakResidentAvailable) ? std::nullopt : std::optional<std::uint64_t>(hasInjected ? injectedPeakResidentBytes : 0),
            initialModulesIncomplete || (hasHotpatch && !hotpatchPeakResidentAvailable) ? std::nullopt : std::optional<std::uint64_t>(hasHotpatch ? hotpatchPeakResidentBytes : 0),
            counters.PagefileUsage,
            counters.PeakPagefileUsage,
            counters.QuotaPagedPoolUsage,
            counters.QuotaNonPagedPoolUsage
        };
#endif
        return warnings.empty() ? 0 : 2;
    }
    catch (const std::exception& error)
    {
#ifdef MEMINSPUI_EMBEDDED
        embeddedLastError = WidenUtf8(error.what());
        if (!embeddedOutputCapture)
            PrintConsole(L"MemoryInspector error: " + embeddedLastError + L"\n");
#else
        std::cerr << "MemoryInspector error: " << error.what() << "\n";
#endif
        return 1;
    }
}

#ifdef MEMINSPUI_EMBEDDED
// Discover matching processes, invoke the normal collector for each PID, and combine measurements.
int RunProcessNameSnapshots(const std::wstring& requestedName, bool allCurrentUser = false)
{
    try
    {
        std::wstring name = requestedName;
        if (!allCurrentUser)
        {
            if (name.empty() || IsBlank(name) || name.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos)
                throw std::runtime_error("Enter an executable name without a path or wildcard.");
            if (name.size() < 4 || CompareStringOrdinal(name.c_str() + name.size() - 4, -1, L".exe", -1, TRUE) != CSTR_EQUAL)
                name += L".exe";
        }

        Handle ownTokenHandle(nullptr);
        HANDLE rawToken = nullptr;
        if (allCurrentUser)
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) Fail(L"OpenProcessToken(inspector)");
            ownTokenHandle.value = rawToken;
        }
        const auto ownTokenData = allCurrentUser ? TokenData(ownTokenHandle.value, TokenUser) : std::vector<BYTE>{};
        const auto ownUser = allCurrentUser ? reinterpret_cast<const TOKEN_USER*>(ownTokenData.data()) : nullptr;
        struct Candidate { DWORD pid; std::optional<FILETIME> created; };
        std::vector<Candidate> pids;
        std::vector<std::wstring> warnings;
        // Current-user discovery is SID-filtered; process-name discovery instead matches executable names.
        if (allCurrentUser)
        {
            // Filter by owner SID before opening candidates, avoiding attempts to inspect other accounts.
            struct ProcessList
            {
                WTS_PROCESS_INFOW* entries = nullptr;
                ~ProcessList() { if (entries) WTSFreeMemory(entries); }
            } processes;
            DWORD count = 0;
            if (!WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &processes.entries, &count))
                Fail(L"WTSEnumerateProcessesW");
            for (DWORD i = 0; i < count; ++i)
            {
                const auto& entry = processes.entries[i];
                if (!entry.pUserSid || !EqualSid(entry.pUserSid, ownUser->User.Sid) ||
                    entry.ProcessId == GetCurrentProcessId())
                    continue;
                const std::wstring prefix = L"PID " + std::to_wstring(entry.ProcessId) + L": ";
                Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.ProcessId));
                if (!process.value)
                {
                    warnings.push_back(prefix + ErrorText(L"OpenProcess(current-user process)", GetLastError()));
                    continue;
                }
                FILETIME created{}, exited{}, kernel{}, userTime{};
                if (!GetProcessTimes(process.value, &created, &exited, &kernel, &userTime))
                {
                    warnings.push_back(prefix + ErrorText(L"GetProcessTimes", GetLastError()));
                    continue;
                }
                pids.push_back({ entry.ProcessId, created });
            }
        }
        else
        {
            Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if (snapshot.value == INVALID_HANDLE_VALUE) Fail(L"CreateToolhelp32Snapshot");
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            if (!Process32FirstW(snapshot.value, &entry)) Fail(L"Process32FirstW");
            do
            {
                if (CompareStringOrdinal(entry.szExeFile, -1, name.c_str(), -1, TRUE) == CSTR_EQUAL)
                    pids.push_back({ entry.th32ProcessID, std::nullopt });
            } while (Process32NextW(snapshot.value, &entry));
            const DWORD enumerationError = GetLastError();
            if (enumerationError != ERROR_NO_MORE_FILES) Fail(L"Process32NextW", enumerationError);
        }
        if (pids.empty())
        {
            std::wstring message = allCurrentUser ? L"No current-user processes could be identified.\n" :
                L"No running processes match the specified executable name.\n";
            for (const auto& warning : warnings) message += warning + L"\n";
            PrintConsole(message);
            return 1;
        }

        const bool incompleteDiscovery = allCurrentUser && !warnings.empty();
        // Keep valid contributions from current-user processes even when another process has an
        // unavailable metric. Process-name snapshots remain all-or-nothing for each metric.
        std::array<std::optional<std::uint64_t>, 11> totals;
        std::array<bool, 11> unavailable{};
        bool partialMeasurements = false;
        std::wostringstream details;
        size_t successes = 0;
        embeddedExpectedExecutable = allCurrentUser ? L"" : name;
        for (const auto& candidate : pids)
        {
            const DWORD pid = candidate.pid;
            embeddedExpectedCreationTime = candidate.created;
            std::wstring pidText = std::to_wstring(pid);
            wchar_t program[] = L"MemoryInspector";
            wchar_t option[] = L"--pid";
            wchar_t* arguments[] = { program, option, pidText.data() };
            std::wstring captured;
            embeddedMeasurements = {};
            embeddedLastError.clear();
            embeddedOutputCapture = &captured;
            const int result = MemoryInspectorMain(3, arguments);
            embeddedOutputCapture = nullptr;
            if (result != 0 && result != 2)
            {
                if (!allCurrentUser) unavailable.fill(true);
                warnings.push_back(L"PID " + pidText + L": " + embeddedLastError);
                continue;
            }
            ++successes;
            if (result == 2)
            {
                const std::wstring heading = L"\nWarnings\n--------\n";
                const size_t start = captured.rfind(heading);
                const size_t end = captured.rfind(L"\nReport exported: ");
                warnings.push_back(L"PID " + pidText + L": " +
                    (start != std::wstring::npos && end != std::wstring::npos && end >= start + heading.size() ?
                        captured.substr(start + heading.size(), end - start - heading.size()) : L"Inspection completed with warnings; see the individual report."));
            }
            for (size_t i = 0; i < totals.size(); ++i)
            {
                if (!embeddedMeasurements.values[i])
                {
                    if (allCurrentUser)
                        partialMeasurements = true;
                    else
                        unavailable[i] = true;
                    continue;
                }
                if (unavailable[i])
                    continue;
                if (!totals[i])
                    totals[i] = embeddedMeasurements.values[i];
                else if (*totals[i] > (std::numeric_limits<std::uint64_t>::max)() - *embeddedMeasurements.values[i])
                {
                    totals[i] = std::nullopt;
                    unavailable[i] = true;
                    warnings.push_back(L"A total exceeded the supported numeric range.");
                }
                else
                    *totals[i] += *embeddedMeasurements.values[i];
            }
            details << L"\n--- PID " << pid << L" ---\n" << captured;
        }
        embeddedExpectedExecutable.clear();
        embeddedExpectedCreationTime.reset();
        if (!successes)
        {
            std::wstring message = L"No matching processes could be inspected.\n";
            for (const auto& warning : warnings) message += warning + L"\n";
            PrintConsole(message);
            return 1;
        }
        // Current-user reports can show partial sums; process-name reports require every matching instance.
        if (successes != pids.size())
            warnings.push_back(allCurrentUser ? L"One or more current-user processes could not be inspected; totals include only successful inspections." :
                L"One or more matched processes could not be inspected; aggregate values are unavailable.");
        for (size_t i = 0; i < totals.size(); ++i)
            if (unavailable[i])
                totals[i] = std::nullopt;
        if (incompleteDiscovery)
            warnings.push_back(L"Some current-user processes could not be queried and were excluded; totals are partial.");
        if (partialMeasurements)
            warnings.push_back(L"Some measurements were unavailable for one or more current-user processes; available values were included and affected totals are partial.");
        for (size_t i = 0; i < totals.size(); ++i)
            if (!totals[i])
            {
                warnings.push_back(L"One or more aggregate measurements are unavailable; see individual reports.");
                break;
            }
        const wchar_t* labels[] = {
            L"Working Set", L"Peak Working Set", L"Private Bytes",
            L"Memory used by Potentially Injected Modules", L"Memory used by Windows Hotpatch Modules",
            L"Peak Memory used by Potentially Injected Modules", L"Peak Memory used by Windows Hotpatch Modules",
            L"Pagefile Usage", L"Peak Pagefile Usage", L"Paged Pool", L"Non-Paged Pool"
        };
        std::wostringstream report;
        report << (allCurrentUser ? L"Current-user process snapshot (inspector worker excluded)" : L"Process name snapshot: " + name)
            << L"\nMatched: " << pids.size() << L"\nInspected: " << successes;
        if (allCurrentUser && (incompleteDiscovery || successes != pids.size()))
            report << L"\nCoverage: incomplete; totals include only successfully inspected processes (see warnings)";
        report << L"\n\nMemory Usage\n------------\n";
        for (size_t i = 0; i < totals.size(); ++i)
            report << labels[i] << L": " << (totals[i] ? Mb(*totals[i]) + L" MB" : L"Unavailable (see warnings)") << L"\n";
        report << L"\nSnapshots are sequential. Shared pages may be counted multiple times. "
            L"Peak totals are sums of individual peaks, not simultaneous combined peaks.\n"
            << details.str() << L"\nWarnings\n--------\n";
        if (warnings.empty()) report << L"None.\n";
        for (const auto& warning : warnings) report << warning << L"\n";
        const std::wstring text = report.str();
        std::wstring path;
        bool written = false;
        const ULONGLONG id = GetTickCount64();
        for (unsigned attempt = 0; attempt < 100; ++attempt)
        {
            path = inspectorOutputDirectory + L"MemoryReport_Total_" + std::to_wstring(id + attempt) + L".txt";
            if (WriteExport(path, text, false)) { written = true; break; }
        }
        if (!written) throw std::runtime_error("Cannot create a unique aggregate report filename.");
        PrintConsole(text + L"\nReport exported: " + path + L"\n");
        return warnings.empty() ? 0 : 2;
    }
    catch (const std::exception& error)
    {
        embeddedOutputCapture = nullptr;
        embeddedExpectedExecutable.clear();
        embeddedExpectedCreationTime.reset();
        PrintConsole(L"MemoryInspector error: " + WidenUtf8(error.what()) + L"\n");
        return 1;
    }
}
#endif
