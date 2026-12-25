#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/BaseLib.h>
#include <Guid/EventGroup.h>
#include "hooks.h"

static EFI_GET_VARIABLE  gOrigGetVariable;
static VOID             *gHookFn;
static UINT8             gBackup[12];
static EFI_EVENT         gVamEvent;

static EFI_STATUS EFIAPI
HookedGetVariable (
    IN     CHAR16    *VariableName,
    IN     EFI_GUID  *VendorGuid,
    OUT    UINT32    *Attributes    OPTIONAL,
    IN OUT UINTN     *DataSize,
    OUT    VOID      *Data          OPTIONAL
    )
{
    remove_hook((VOID*)gOrigGetVariable, gBackup);
    EFI_STATUS Status = gOrigGetVariable (VariableName, VendorGuid, Attributes, DataSize, Data);
    hook_jmp64_indirect ((VOID*)gOrigGetVariable, gHookFn, gBackup);
    return Status;
}

static VOID EFIAPI
VirtualAddressMapChangeEvent (
    IN EFI_EVENT  Event,
    IN VOID       *Context
    )
{
    remove_hook((VOID*)gOrigGetVariable, gBackup);

    gRT->ConvertPointer(0, (VOID**)&gOrigGetVariable);
    gRT->ConvertPointer(0, &gHookFn);

    hook_jmp64_indirect ((VOID*)gOrigGetVariable, gHookFn, gBackup);
}

EFI_STATUS EFIAPI
RuntimeDriverEntry (
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE  *SystemTable
    )
{
    gOrigGetVariable = gRT->GetVariable;
    gHookFn          = (VOID *)HookedGetVariable;

    hook_jmp64_indirect((VOID*)gOrigGetVariable, gHookFn, gBackup);

    gBS->CreateEventEx(
        EVT_NOTIFY_SIGNAL,
        TPL_NOTIFY,
        VirtualAddressMapChangeEvent,
        NULL,
        &gEfiEventVirtualAddressChangeGuid,
        &gVamEvent);

    return EFI_SUCCESS;
}
