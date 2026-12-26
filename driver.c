#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>

#define CMD_MAGIC   0x12345678
#define MAX_ARGS    8

typedef UINT64 (EFIAPI *GENERIC_FN)();
typedef VOID * (EFIAPI *MM_GET_SYSTEM_ROUTINE_ADDRESS)(IN VOID *Name);
typedef VOID   (EFIAPI *COPY_MEM_FN)(OUT VOID *Dest, IN VOID *Src, IN UINTN Length);

typedef struct {
    UINT32   Magic;
    CHAR16   FunctionName[64];
    UINT32   ArgCount;
    UINT64   Args[MAX_ARGS];
    UINT64   ReturnValue;
    UINT32   Status;
} CALL_COMMAND;

static COPY_MEM_FN                   gOrigCopyMem;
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

static VOID EFIAPI
HookedCopyMem (
    OUT VOID   *Dest,
    IN  VOID   *Src,
    IN  UINTN   Length
    )
{
    if (Dest != NULL && Length >= sizeof(CALL_COMMAND))
    {
        CALL_COMMAND *Cmd = (CALL_COMMAND *)Dest;

        if (Cmd->Magic == CMD_MAGIC && Cmd->Status == 0)
        {
            if (gMmGetSystemRoutineAddress == NULL)
            {
                if (Cmd->ArgCount == 0 && Cmd->FunctionName[0] == L'!')
                {
                    gMmGetSystemRoutineAddress =
                        (MM_GET_SYSTEM_ROUTINE_ADDRESS)Cmd->Args[0];
                    Cmd->Status = 1;
                    return;
                }
                Cmd->Status = 2;
                return;
            }

            VOID *Addr = gMmGetSystemRoutineAddress(Cmd->FunctionName);
            if (Addr == NULL)
            {
                Cmd->Status = 2;
                return;
            }

            if (Cmd->ArgCount > MAX_ARGS)
                Cmd->ArgCount = MAX_ARGS;

            Cmd->ReturnValue = DispatchCall(
                                   (GENERIC_FN)Addr,
                                   Cmd->ArgCount,
                                   Cmd->Args);
            Cmd->Status = 1;
            return;
        }
    }

    gOrigCopyMem(Dest, Src, Length);
}

static BOOLEAN
PatchCopyMemCall (VOID)
{
    UINT8 *Scan = (UINT8 *)gRT->GetVariable;

    for (UINTN i = 0; i < 0x300; i++) {
        if (Scan[i] != 0xE8)
            continue;

        INT32 Rel = *(INT32 *)&Scan[i + 1];
        UINT8 *Target = &Scan[i + 5] + Rel;

        for (UINTN j = 0; j < 0x40; j++) {
            if (Target[j] == 0xF3 &&
               (Target[j+1] == 0xA4 ||
               (Target[j+1] == 0x48 && Target[j+2] == 0xA5)))
            {
                gOrigCopyMem = (COPY_MEM_FN)Target;

                INT32 NewRel = (INT32)((UINT8 *)HookedCopyMem - &Scan[i + 5]);
                *(INT32 *)&Scan[i + 1] = NewRel;

                return TRUE;
            }
        }
    }

    return FALSE;
}

EFI_STATUS EFIAPI
RuntimeDriverEntry (
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE  *SystemTable
    )
{
    if (!PatchCopyMemCall()) {
        return EFI_NOT_FOUND;
    }

    return EFI_SUCCESS;
}
