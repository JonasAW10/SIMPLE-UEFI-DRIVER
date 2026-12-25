#include <windows.h>
#include <winternl.h>
#include <stdio.h>

#pragma comment(lib, "ntdll.lib")

#define CMD_MAGIC       0x12345678
#define CMD_GET_ROUTINE 1

#define EFI_VARIABLE_NON_VOLATILE                 0x00000001
#define EFI_VARIABLE_BOOTSERVICE_ACCESS           0x00000002
#define EFI_VARIABLE_RUNTIME_ACCESS               0x00000004
#define ATTRIBUTES (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

typedef struct {
    unsigned int   Magic;
    unsigned int   Command;
    unsigned long long Data[4];
} COMMAND;

/* ntoskrnl module info */

#define SystemModuleInformation 11

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE  Section;
    PVOID   MappedBase;
    PVOID   ImageBase;
    ULONG   ImageSize;
    ULONG   Flags;
    USHORT  LoadOrderIndex;
    USHORT  InitOrderIndex;
    USHORT  LoadCount;
    USHORT  OffsetToFileName;
    UCHAR   FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES;

extern NTSTATUS NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
extern NTSTATUS NTAPI NtSetSystemEnvironmentValueEx(PUNICODE_STRING, LPGUID, PVOID, ULONG, ULONG);
extern NTSTATUS NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);

static GUID DummyGuid = { 0xDEADBEEF, 0x1234, 0x5678, {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11} };

/* Get kernel base of ntoskrnl */
static ULONG_PTR GetNtoskrnlBase(void)
{
    ULONG size = 0;
    NtQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    if (!size) return 0;

    RTL_PROCESS_MODULES *mods = (RTL_PROCESS_MODULES *)malloc(size);
    if (NtQuerySystemInformation(SystemModuleInformation, mods, size, &size) < 0) {
        free(mods);
        return 0;
    }

    ULONG_PTR base = (ULONG_PTR)mods->Modules[0].ImageBase;  // ntoskrnl is always first
    free(mods);
    return base;
}

/* Resolve exported function from ntoskrnl on disk */
static ULONG_PTR GetKernelExport(ULONG_PTR kernelBase, const char *funcName)
{
    HMODULE ntk = LoadLibraryExA("ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!ntk) return 0;

    ULONG_PTR offset = (ULONG_PTR)GetProcAddress(ntk, funcName) - (ULONG_PTR)ntk;
    FreeLibrary(ntk);
    return kernelBase + offset;
}

/* Send command through GetVariable hook */
static void SendCommand(COMMAND *cmd)
{
    BOOLEAN wasEnabled;
    RtlAdjustPrivilege(22, TRUE, FALSE, &wasEnabled);  // SE_SYSTEM_ENVIRONMENT_PRIVILEGE

    UNICODE_STRING name;
    name.Buffer = L"HookVar";
    name.Length = 14;         // 7 chars * 2
    name.MaximumLength = 16;

    NtSetSystemEnvironmentValueEx(&name, &DummyGuid, cmd, sizeof(*cmd), ATTRIBUTES);
}

int main(void)
{
    ULONG_PTR base = GetNtoskrnlBase();
    if (!base) {
        printf("Failed to get ntoskrnl base\n");
        return 1;
    }
    printf("ntoskrnl base: %llx\n", (unsigned long long)base);

    ULONG_PTR mmGet = GetKernelExport(base, "MmGetSystemRoutineAddress");
    if (!mmGet) {
        printf("Failed to resolve MmGetSystemRoutineAddress\n");
        return 1;
    }
    printf("MmGetSystemRoutineAddress: %llx\n", (unsigned long long)mmGet);

    // Send it to the EFI driver
    COMMAND cmd = {0};
    cmd.Magic   = CMD_MAGIC;
    cmd.Command = CMD_GET_ROUTINE;
    cmd.Data[0] = mmGet;

    SendCommand(&cmd);

    if (cmd.Data[3] == 1)
        printf("Driver ack'd - MmGetSystemRoutineAddress is set\n");
    else
        printf("No ack from driver\n");

    return 0;
}
