#include "eac_emu.h"

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        hook_install();
    }
    if (reason == DLL_PROCESS_DETACH) {
        hook_remove();
    }
    return TRUE;
}