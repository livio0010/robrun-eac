#include <windows.h>
#include <stdio.h>
#include <wchar.h>

static int inject_dll(HANDLE proc, const wchar_t *dll_path)
{
    SIZE_T sz = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    void *remote = VirtualAllocEx(proc, NULL, sz, MEM_COMMIT, PAGE_READWRITE);
    if (!remote) return 0;
    if (!WriteProcessMemory(proc, remote, dll_path, sz, NULL)) return 0;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    void *load = (void *)GetProcAddress(k32, "LoadLibraryW");
    HANDLE th = CreateRemoteThread(proc, NULL, 0,
                                   (LPTHREAD_START_ROUTINE)load, remote, 0, NULL);
    if (!th) return 0;
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    return 1;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 3) {
        wprintf(L"usage: launcher.exe <game.exe> <proxy.dll>\n");
        return 2;
    }

    /* Optional: try without this line if the game bails before our hook fires */
    system("sc stop EasyAntiCheat_EOS >nul 2>&1");

    wchar_t dll[MAX_PATH];
    GetFullPathNameW(argv[2], MAX_PATH, dll, NULL);

    /* Build a proper command line for the game */
    wchar_t cmdline[MAX_PATH * 2];
    swprintf_s(cmdline, MAX_PATH * 2, L"\"%s\"", argv[1]);

    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;

    if (!CreateProcessW(argv[1], cmdline, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        wprintf(L"[-] CreateProcess failed: %lu\n", GetLastError());
        return 1;
    }

    if (!inject_dll(pi.hProcess, dll)) {
        wprintf(L"[-] injection failed\n");
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    wprintf(L"[+] game exited with %lu\n", exit_code);
    return (int)exit_code;
}