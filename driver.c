#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/BaseLib.h>
#include <Guid/EventGroup.h>
#define CMD_MAGIC   0x12345678
#define MAX_ARGS    8

typedef UINT64 (EFIAPI *GENERIC_FN)();
typedef VOID * (EFIAPI *MM_GET_SYSTEM_ROUTINE_ADDRESS)(IN VOID *Name);

typedef struct {
    UINT32   Magic;
    CHAR16   FunctionName[64];
    UINT32   ArgCount;
    UINT64   Args[MAX_ARGS];
    UINT64   ReturnValue;
    UINT32   Status;
} CALL_COMMAND;

static EFI_GET_VARIABLE              gOrigGetVariable;
static EFI_SET_VARIABLE              gOrigSetVariable;
static EFI_GET_NEXT_VARIABLE_NAME    gOrigGetNextVariableName;
static EFI_QUERY_VARIABLE_INFO       gOrigQueryVariableInfo;
static EFI_EVENT                     gVamEvent;
static MM_GET_SYSTEM_ROUTINE_ADDRESS gMmGetSystemRoutineAddress;

static UINT64
DispatchCall (GENERIC_FN Fn, UINT32 Count, UINT64 *A)
{
    switch (Count) {
    case 0:  return Fn();
    case 1:  return Fn(A[0]);
    case 2:  return Fn(A[0],A[1]);
    case 3:  return Fn(A[0],A[1],A[2]);
    case 4:  return Fn(A[0],A[1],A[2],A[3]);
    case 5:  return Fn(A[0],A[1],A[2],A[3],A[4]);
    case 6:  return Fn(A[0],A[1],A[2],A[3],A[4],A[5]);
    case 7:  return Fn(A[0],A[1],A[2],A[3],A[4],A[5],A[6]);
    case 8:  return Fn(A[0],A[1],A[2],A[3],A[4],A[5],A[6],A[7]);
    default: return 0;
    }
}

static EFI_STATUS EFIAPI
HookedGetVariable (
    IN     CHAR16    *VariableName,
    IN     EFI_GUID  *VendorGuid,
    OUT    UINT32    *Attributes    OPTIONAL,
    IN OUT UINTN     *DataSize,
    OUT    VOID      *Data          OPTIONAL
    )
{
    DisableInterrupts();

    if (VariableName != NULL && Data != NULL &&
        *DataSize >= sizeof(CALL_COMMAND))
    {
        CALL_COMMAND *Cmd = (CALL_COMMAND *)Data;

        if (Cmd->Magic == CMD_MAGIC && Cmd->Status == 0)
        {
            if (gMmGetSystemRoutineAddress == NULL)
            {
                if (Cmd->ArgCount == 0 && Cmd->FunctionName[0] == L'!')
                {
                    gMmGetSystemRoutineAddress =
                        (MM_GET_SYSTEM_ROUTINE_ADDRESS)Cmd->Args[0];
                    Cmd->Status = 1;
                    EnableInterrupts();
                    return EFI_SUCCESS;
                }
                Cmd->Status = 2;
                EnableInterrupts();
                return EFI_SUCCESS;
            }

            VOID *Addr = gMmGetSystemRoutineAddress(Cmd->FunctionName);
            if (Addr == NULL)
            {
                Cmd->Status = 2;
                EnableInterrupts();
                return EFI_SUCCESS;
            }

            if (Cmd->ArgCount > MAX_ARGS)
                Cmd->ArgCount = MAX_ARGS;

            Cmd->ReturnValue = DispatchCall(
                                   (GENERIC_FN)Addr,
                                   Cmd->ArgCount,
                                   Cmd->Args);
            Cmd->Status = 1;
            EnableInterrupts();
            return EFI_SUCCESS;
        }
    }

    EFI_STATUS Status = gOrigGetVariable(VariableName, VendorGuid, Attributes, DataSize, Data);
    EnableInterrupts();
    return Status;
}

static EFI_STATUS EFIAPI
HookedSetVariable (
    IN CHAR16    *VariableName,
    IN EFI_GUID  *VendorGuid,
    IN UINT32     Attributes,
    IN UINTN      DataSize,
    IN VOID      *Data
    )
{
    return gOrigSetVariable(VariableName, VendorGuid, Attributes, DataSize, Data);
}

static EFI_STATUS EFIAPI
HookedGetNextVariableName (
    IN OUT UINTN     *VariableNameSize,
    IN OUT CHAR16    *VariableName,
    IN OUT EFI_GUID  *VendorGuid
    )
{
    return gOrigGetNextVariableName(VariableNameSize, VariableName, VendorGuid);
}

static EFI_STATUS EFIAPI
HookedQueryVariableInfo (
    IN  UINT32   Attributes,
    OUT UINT64  *MaximumVariableStorageSize,
    OUT UINT64  *RemainingVariableStorageSize,
    OUT UINT64  *MaximumVariableSize
    )
{
    return gOrigQueryVariableInfo(Attributes, MaximumVariableStorageSize,
                                  RemainingVariableStorageSize, MaximumVariableSize);
}

static VOID EFIAPI
VirtualAddressMapChangeEvent (
    IN EFI_EVENT  Event,
    IN VOID       *Context
    )
{
    gRT->ConvertPointer(0, (VOID **)&gOrigGetVariable);
    gRT->ConvertPointer(0, (VOID **)&gOrigSetVariable);
    gRT->ConvertPointer(0, (VOID **)&gOrigGetNextVariableName);
    gRT->ConvertPointer(0, (VOID **)&gOrigQueryVariableInfo);
    gRT->ConvertPointer(0, (VOID **)&gMmGetSystemRoutineAddress);
}

EFI_STATUS EFIAPI
RuntimeDriverEntry (
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE  *SystemTable
    )
{
    gOrigGetVariable         = gRT->GetVariable;
    gOrigSetVariable         = gRT->SetVariable;
    gOrigGetNextVariableName = gRT->GetNextVariableName;
    gOrigQueryVariableInfo   = gRT->QueryVariableInfo;

    gRT->GetVariable         = HookedGetVariable;
    gRT->SetVariable         = HookedSetVariable;
    gRT->GetNextVariableName = HookedGetNextVariableName;
    gRT->QueryVariableInfo   = HookedQueryVariableInfo;

    gRT->Hdr.CRC32 = 0;
    gBS->CalculateCrc32((UINT8 *)gRT, gRT->Hdr.HeaderSize, &gRT->Hdr.CRC32);

    gBS->CreateEventEx(
        EVT_NOTIFY_SIGNAL,
        TPL_NOTIFY,
        VirtualAddressMapChangeEvent,
        NULL,
        &gEfiEventVirtualAddressChangeGuid,
        &gVamEvent);
    
    return EFI_SUCCESS;
}
