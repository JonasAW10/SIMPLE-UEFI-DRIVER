#include <windows.h>
#include <winternl.h>
#include <stdio.h>

#pragma comment(lib, "ntdll.lib")

#define CMD_MAGIC   0x12345678
#define MAX_ARGS    8

typedef struct {
    unsigned int    Magic;
    wchar_t         FunctionName[64];
    unsigned int    ArgCount;
    unsigned long long Args[MAX_ARGS];
    unsigned long long ReturnValue;
    unsigned int    Status;
} CALL_COMMAND;

#define SystemModuleInformation 11

typedef struct {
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
} MODULE_INFO;

typedef struct {
    ULONG       NumberOfModules;
    MODULE_INFO Modules[1];
} MODULE_LIST;

extern NTSTATUS NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
extern NTSTATUS NTAPI NtQuerySystemEnvironmentValueEx(PUNICODE_STRING, LPGUID, PVOID, PULONG, PULONG);
extern NTSTATUS NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);

static GUID DummyGuid = {
    0xDEADBEEF, 0x1234, 0x5678,
    {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11}
};

static void EnablePrivilege(void)
{
    BOOLEAN was;
    RtlAdjustPrivilege(10, TRUE, FALSE, &was);
    RtlAdjustPrivilege(22, TRUE, FALSE, &was);
}

static ULONG_PTR GetNtoskrnlBase(void)
{
    ULONG size = 0;
    NTSTATUS st = NtQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    printf("[*] Size query: NTSTATUS=0x%08lX, size=%lu\n", (unsigned long)st, size);
    if (!size) return 0;

    MODULE_LIST *list = (MODULE_LIST *)malloc(size);
    if (!list) return 0;

    st = NtQuerySystemInformation(SystemModuleInformation, list, size, &size);
    printf("[*] Data query: NTSTATUS=0x%08lX\n", (unsigned long)st);
    if (st < 0) {
        free(list);
        return 0;
    }

    printf("[*] NumberOfModules: %lu\n", list->NumberOfModules);
    printf("[*] First module: %s @ %p\n", list->Modules[0].FullPathName, list->Modules[0].ImageBase);

    ULONG_PTR base = (ULONG_PTR)list->Modules[0].ImageBase;
    free(list);
    return base;
}

static ULONG_PTR GetKernelExport(ULONG_PTR base, const char *name)
{
    HMODULE ntk = LoadLibraryExA("ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!ntk) return 0;
    ULONG_PTR rva = (ULONG_PTR)GetProcAddress(ntk, name) - (ULONG_PTR)ntk;
    FreeLibrary(ntk);
    return base + rva;
}

static void SendCall(CALL_COMMAND *cmd)
{
    UNICODE_STRING name;
    WCHAR buf[] = L"HookVar";
    name.Buffer = (PWSTR)buf;
    name.Length = 14;
    name.MaximumLength = 16;

    ULONG len = sizeof(*cmd);
    ULONG attr = 0;

    NtQuerySystemEnvironmentValueEx(
        &name, &DummyGuid, cmd, &len, &attr);
}

static int InitDriver(void)
{
    ULONG_PTR base = GetNtoskrnlBase();
    if (!base) {
        printf("[-] Failed to get ntoskrnl base\n");
        return 0;
    }

    ULONG_PTR mmGet = GetKernelExport(base, "MmGetSystemRoutineAddress");
    if (!mmGet) {
        printf("[-] Failed to resolve MmGetSystemRoutineAddress\n");
        return 0;
    }

    printf("[+] MmGetSystemRoutineAddress: %llx\n", (unsigned long long)mmGet);

    CALL_COMMAND cmd = {0};
    cmd.Magic = CMD_MAGIC;
    cmd.FunctionName[0] = L'!';
    cmd.FunctionName[1] = 0;
    cmd.ArgCount = 0;
    cmd.Args[0] = mmGet;
    cmd.Status = 0;

    SendCall(&cmd);
    return cmd.Status == 1;
}

static unsigned long long CallKernel(
    const wchar_t *funcName,
    unsigned int   argCount,
    unsigned long long *args,
    unsigned int  *outStatus)
{
    CALL_COMMAND cmd = {0};
    cmd.Magic = CMD_MAGIC;
    cmd.Status = 0;
    cmd.ArgCount = argCount;

    for (int i = 0; i < 63 && funcName[i]; i++)
        cmd.FunctionName[i] = funcName[i];

    for (unsigned int i = 0; i < argCount && i < MAX_ARGS; i++)
        cmd.Args[i] = args[i];

    SendCall(&cmd);

    if (outStatus) *outStatus = cmd.Status;
    return cmd.ReturnValue;
}

int main(void)
{
    EnablePrivilege();

    if (!InitDriver()) {
        printf("[-] Driver init failed\n");
        return 1;
    }
    printf("[+] Driver initialized\n\n");

    unsigned int status = 0;
    unsigned long long pid = CallKernel(L"PsGetCurrentProcessId", 0, NULL, &status);
    printf("[*] PsGetCurrentProcessId() = %llu (status: %u)\n", pid, status);

    unsigned long long eprocess = 0;
    unsigned long long args2[] = { pid, (unsigned long long)&eprocess };
    unsigned long long ntstatus = CallKernel(L"PsLookupProcessByProcessId", 2, args2, &status);
    printf("[*] PsLookupProcessByProcessId(%llu) = 0x%llx, EPROCESS = %llx\n",
           pid, ntstatus, eprocess);

    return 0;
}
