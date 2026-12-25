#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Guid/EventGroup.h>
#include "hooks.h"

#define CMD_MAGIC       0x12345678
#define CMD_GET_ROUTINE 1

typedef VOID * (* GET_SYSTEM_ROUTINE)(IN VOID *Name);

typedef struct {
    UINT32  Magic;
    UINT32  Command;
    UINT64  Data[4];
} COMMAND;

static EFI_GET_VARIABLE     gOrigGetVariable;
static VOID                *gHookFn;
static UINT8                gBackup[12];
static EFI_EVENT            gVamEvent;
static GET_SYSTEM_ROUTINE   gMmGetSystemRoutineAddress;

static EFI_STATUS EFIAPI
HookedGetVariable (
    IN     CHAR16    *VariableName,
    IN     EFI_GUID  *VendorGuid,
    OUT    UINT32    *Attributes    OPTIONAL,
    IN OUT UINTN     *DataSize,
    OUT    VOID      *Data          OPTIONAL
    )
{
    if (VariableName != NULL && Data != NULL &&
        *DataSize == sizeof(COMMAND))
    {
        COMMAND *Cmd = (COMMAND *)Data;
        if (Cmd->Magic == CMD_MAGIC)
        {
            switch (Cmd->Command)
            {
            // Client sends MmGetSystemRoutineAddress pointer
            case CMD_GET_ROUTINE:
                gMmGetSystemRoutineAddress = (GET_SYSTEM_ROUTINE)Cmd->Data[0];
                Cmd->Data[3] = 1;  // ack
                return EFI_SUCCESS;
            }
        }
    }

    remove_hook ((VOID *)gOrigGetVariable, gBackup);
    EFI_STATUS Status = gOrigGetVariable (VariableName, VendorGuid, Attributes, DataSize, Data);
    hook_jmp64_indirect ((VOID *)gOrigGetVariable, gHookFn, gBackup);
    return Status;
}

static VOID EFIAPI
VirtualAddressMapChangeEvent (
    IN EFI_EVENT  Event,
    IN VOID       *Context
    )
{
    remove_hook ((VOID *)gOrigGetVariable, gBackup);

    gRT->ConvertPointer (0, (VOID **)&gOrigGetVariable);
    gRT->ConvertPointer (0, &gHookFn);

    hook_jmp64_indirect ((VOID *)gOrigGetVariable, gHookFn, gBackup);
}

EFI_STATUS EFIAPI
RuntimeDriverEntry (
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE  *SystemTable
    )
{
    gOrigGetVariable = gRT->GetVariable;
    gHookFn          = (VOID *)HookedGetVariable;

    hook_jmp64_indirect ((VOID *)gOrigGetVariable, gHookFn, gBackup);

    gBS->CreateEventEx (
        EVT_NOTIFY_SIGNAL,
        TPL_NOTIFY,
        VirtualAddressMapChangeEvent,
        NULL,
        &gEfiEventVirtualAddressChangeGuid,
        &gVamEvent);

    return EFI_SUCCESS;
}
