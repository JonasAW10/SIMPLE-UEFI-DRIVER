#pragma once
#include <Uefi.h>

void DisableWriteProtect(void);
void RestoreWriteProtect(void);
void remove_hook(void* target, UINT8 backup[12]);
void hook_jmp64_indirect(void* target, void* hook, UINT8 backup[12]);
