#include "hooks.h"
#include <Library/BaseLib.h>

static BOOLEAN g_WP;

VOID DisableWriteProtect(VOID)
{
    UINT64 Cr0 = AsmReadCr0();
    g_WP = (Cr0 & BIT16) != 0;
    if (g_WP)
        AsmWriteCr0(Cr0 & ~BIT16);
}

VOID RestoreWriteProtect(VOID)
{
    if (g_WP)
        AsmWriteCr0(AsmReadCr0() | BIT16);
}

VOID remove_hook(VOID* target, UINT8 backup[12])
{
    DisableWriteProtect();
    UINT8* dst = (UINT8*)target;
    for (int i = 0; i < 12; i++)
        dst[i] = backup[i];
    RestoreWriteProtect();
}

VOID hook_jmp64_indirect(VOID* target, VOID* hook, UINT8 backup[12])
{
    DisableWriteProtect();
    UINT8* src = (UINT8*)target;
    UINT8 code[12] = {
        0x48, 0xB8,
        0, 0, 0, 0, 0, 0, 0, 0,
        0xFF, 0xE0
    };
    UINT64 addr = (UINT64)hook;

    for (int i = 0; i < 12; i++)
        backup[i] = src[i];

    for (int i = 0; i < 8; i++)
        code[i + 2] = (UINT8)(addr >> (i * 8));

    for (int i = 0; i < 12; i++)
        src[i] = code[i];
    RestoreWriteProtect();
}
