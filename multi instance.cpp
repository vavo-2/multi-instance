#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <vector>
#include <string>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")

constexpr ULONG SystemExtendedHandleInformation = 64;
constexpr ULONG ObjectNameInformation = 1;
constexpr ULONG ObjectTypeInformation = 2;
constexpr NTSTATUS STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, * PUNICODE_STRING;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, * PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX, * PSYSTEM_HANDLE_INFORMATION_EX;

typedef struct _OBJECT_TYPE_INFORMATION {
    UNICODE_STRING TypeName;
} OBJECT_TYPE_INFORMATION, * POBJECT_TYPE_INFORMATION;

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

extern "C" NTSTATUS NTAPI NtQueryObject(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

std::string WideToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    std::string res(size, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), &res[0], size, nullptr, nullptr);
    return res;
}

bool EnableDebugPrivilege() {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    LUID luid;
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && (err == ERROR_SUCCESS);
}

std::vector<DWORD> GetRobloxPIDs() {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"RobloxPlayerBeta.exe") == 0) {
                pids.push_back(pe.th32ProcessID);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

bool CloseSingletonHandles(DWORD pid) {
    HANDLE hProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (!hProc) {
        std::cout << "[-] Failed to open PID " << pid << " (err " << GetLastError() << "). Run as admin.\n";
        return false;
    }

    ULONG bufSize = 0x20000;
    std::vector<BYTE> buf(bufSize);
    NTSTATUS status;

    while ((status = NtQuerySystemInformation(
        SystemExtendedHandleInformation,
        buf.data(),
        bufSize,
        &bufSize)) == STATUS_INFO_LENGTH_MISMATCH) {
        buf.resize(bufSize + 0x20000);
    }

    if (status < 0) {
        CloseHandle(hProc);
        return false;
    }

    auto info = reinterpret_cast<PSYSTEM_HANDLE_INFORMATION_EX>(buf.data());
    bool closed = false;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId != pid) continue;

        HANDLE dup = nullptr;
        if (!DuplicateHandle(
            hProc,
            reinterpret_cast<HANDLE>(h.HandleValue),
            GetCurrentProcess(),
            &dup,
            0,
            FALSE,
            DUPLICATE_SAME_ACCESS)) {
            continue;
        }

        BYTE typeBuf[1024]{};
        if (NtQueryObject(dup, ObjectTypeInformation, typeBuf, sizeof(typeBuf), nullptr) >= 0) {
            auto typeInfo = reinterpret_cast<POBJECT_TYPE_INFORMATION>(typeBuf);
            if (typeInfo->TypeName.Buffer) {
                std::wstring typeName(typeInfo->TypeName.Buffer, typeInfo->TypeName.Length / sizeof(wchar_t));

                if (typeName == L"Event" || typeName == L"Mutant") {
                    BYTE nameBuf[2048]{};
                    if (NtQueryObject(dup, ObjectNameInformation, nameBuf, sizeof(nameBuf), nullptr) >= 0) {
                        auto nameInfo = reinterpret_cast<PUNICODE_STRING>(nameBuf);
                        if (nameInfo->Buffer) {
                            std::wstring objName(nameInfo->Buffer, nameInfo->Length / sizeof(wchar_t));

                            if (objName.find(L"ROBLOX_singleton") != std::wstring::npos) {
                                CloseHandle(dup);
                                dup = nullptr;

                                HANDLE tmp = nullptr;
                                if (DuplicateHandle(
                                    hProc,
                                    reinterpret_cast<HANDLE>(h.HandleValue),
                                    GetCurrentProcess(),
                                    &tmp,
                                    0,
                                    FALSE,
                                    DUPLICATE_CLOSE_SOURCE)) {
                                    if (tmp) CloseHandle(tmp);
                                    std::cout << "[+] Closed " << WideToUtf8(typeName) << " (" << WideToUtf8(objName) << ") in PID " << pid << "\n";
                                    closed = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (dup) CloseHandle(dup);
    }

    CloseHandle(hProc);
    return closed;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);

    if (!EnableDebugPrivilege()) {
        std::cout << "[!] Could not enable SeDebugPrivilege. Make sure to run as admin.\n";
    }

    std::cout << "[*] Watching for RobloxPlayerBeta.exe...\n";

    while (true) {
        for (DWORD pid : GetRobloxPIDs()) {
            CloseSingletonHandles(pid);
        }
        Sleep(1500);
    }

    return 0;
}
