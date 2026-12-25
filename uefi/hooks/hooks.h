#pragma once
#include <Uefi.h>

VOID DisableWriteProtect(void);
VOID RestoreWriteProtect(void);
VOID remove_hook(void* target, UINT8 backup[12]);
VOID hook_jmp64_indirect(void* target, void* hook, UINT8 backup[12]);
