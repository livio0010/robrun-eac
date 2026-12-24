#include "eac_emu.h"
#include <stdio.h>

/* ---------- generic inline hook ---------- */
typedef struct {
    void   *target;
    void   *detour;
    BYTE    saved[14];
    int     installed;
} InlineHook;

static int install_hook(InlineHook *h, void *target, void *detour)
{
    h->target = target;
    h->detour = detour;
    DWORD old;
    if (!VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(h->saved, target, 14);
    BYTE stub[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
    *(uint64_t *)(stub + 6) = (uint64_t)detour;
    memcpy(target, stub, 14);
    VirtualProtect(target, 14, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 14);
    h->installed = 1;
    return 1;
}

static void remove_hook(InlineHook *h)
{
    if (!h->installed) return;
    DWORD old;
    VirtualProtect(h->target, 14, PAGE_EXECUTE_READWRITE, &old);
    memcpy(h->target, h->saved, 14);
    VirtualProtect(h->target, 14, old, &old);
    FlushInstructionCache(GetCurrentProcess(), h->target, 14);
    h->installed = 0;
}

/* ---------- raw syscall stub (fixes infinite recursion) ---------- */
typedef NTSTATUS (NTAPI *pNtDeviceIoControlFile)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
    PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);

static BYTE *g_syscall_stub;
static DWORD g_syscall_num;

/* Build: mov r10, rcx | mov eax, <num> | syscall | ret */
static int build_syscall_stub(void *nt_func)
{
    BYTE *p = (BYTE *)nt_func;
    /* Standard Win10/11 prologue: 4C 8B D1 B8 <u32> */
    if (p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1 || p[3] != 0xB8) {
        /* Try alternate: 4C 8B D1 B8 is the norm; if not, bail */
        wprintf(L"[!] unexpected NtDeviceIoControlFile prologue\n");
        return 0;
    }
    g_syscall_num = *(DWORD *)(p + 4);

    BYTE code[11] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    *(DWORD *)(code + 4) = g_syscall_num;

    g_syscall_stub = VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
    if (!g_syscall_stub) return 0;
    memcpy(g_syscall_stub, code, sizeof(code));
    return 1;
}

static InlineHook g_ioctl_hook;
static int g_captured;

NTSTATUS NTAPI detour_ioctl(
    HANDLE dev, HANDLE ev, PIO_APC_ROUTINE apc, PVOID actx,
    PIO_STATUS_BLOCK iosb, ULONG code, PVOID in, ULONG inl,
    PVOID out, ULONG outl)
{
    if (code == IOCTL_HANDSHAKE) {
        if (iosb) { iosb->Status = 0; iosb->Information = 4; }
        return 0;
    }

    if (code == IOCTL_LOAD && in && inl >= HDR_SIZE) {
        if (!g_captured) {
            g_captured = 1;
            FILE *f = fopen("cap_enc.bin", "wb");
            if (f) { fwrite(in, 1, inl, f); fclose(f); }

            uint32_t k[4];
            xxtea_key((uint8_t *)in, k);
            xxtea_dec((uint32_t *)in, HDR_SIZE / 4, k);

            f = fopen("cap_dec.bin", "wb");
            if (f) { fwrite(in, 1, inl, f); fclose(f); }

            xxtea_enc((uint32_t *)in, HDR_SIZE / 4, k);
        }
        if (iosb) { iosb->Status = 0; iosb->Information = 0; }
        return 0;
    }

    /* Non-EAC IOCTL: forward via direct syscall stub (no recursion) */
    if (!g_syscall_stub) return (NTSTATUS)0xC0000001;
    return ((pNtDeviceIoControlFile)g_syscall_stub)(
        dev, ev, apc, actx, iosb, code, in, inl, out, outl);
}

/* ---------- EOS anti-cheat hooks ---------- */
typedef int (EOSCALL *pBeginSession)(void *);
typedef int (EOSCALL *pReceiveMsg)(void *, const void *, uint32_t);
typedef int (EOSCALL *pEndSession)(void *);

static InlineHook g_begin_hook, g_receive_hook, g_end_hook;

static int EOSCALL detour_begin(void *iface) { (void)iface; return 0; }
static int EOSCALL detour_receive(void *i, const void *d, uint32_t s) {
    (void)i; (void)d; (void)s; return 0;
}
static int EOSCALL detour_end(void *iface) { (void)iface; return 0; }

static void hook_eos_module(void)
{
    HMODULE eos = GetModuleHandleW(L"EOSSDK-Win64-Shipping.dll");
    if (!eos) return;

    void *p;
    p = (void *)GetProcAddress(eos, "EOS_AntiCheatClient_BeginSession");
    if (p && !g_begin_hook.installed)
        install_hook(&g_begin_hook, p, (void *)detour_begin);

    p = (void *)GetProcAddress(eos, "EOS_AntiCheatClient_ReceiveMessageFromServer");
    if (p && !g_receive_hook.installed)
        install_hook(&g_receive_hook, p, (void *)detour_receive);

    p = (void *)GetProcAddress(eos, "EOS_AntiCheatClient_EndSession");
    if (p && !g_end_hook.installed)
        install_hook(&g_end_hook, p, (void *)detour_end);
}

static DWORD WINAPI eos_watcher(LPVOID unused)
{
    (void)unused;
    for (int i = 0; i < 6000; i++) { /* up to 10 minutes */
        hook_eos_module();
        if (g_begin_hook.installed && g_receive_hook.installed &&
            g_end_hook.installed)
            break;
        Sleep(100);
    }
    return 0;
}

/* ---------- public API ---------- */
int hook_install(void)
{
    void *nt = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                      "NtDeviceIoControlFile");
    if (!nt) return 0;

    if (!build_syscall_stub(nt)) return 0;
    install_hook(&g_ioctl_hook, nt, (void *)detour_ioctl);

    /* EOSSDK loads after DllMain, so poll for it */
    CreateThread(NULL, 0, eos_watcher, NULL, 0, NULL);
    return 1;
}

void hook_remove(void)
{
    remove_hook(&g_ioctl_hook);
    remove_hook(&g_begin_hook);
    remove_hook(&g_receive_hook);
    remove_hook(&g_end_hook);
}