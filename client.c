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

extern NTSTATUS NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
extern NTSTATUS NTAPI NtSetSystemEnvironmentValueEx(PUNICODE_STRING, LPGUID, PVOID, ULONG, ULONG);

static GUID DummyGuid = {
    0xDEADBEEF, 0x1234, 0x5678,
    {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11}
};

static void EnablePrivilege(void)
{
    BOOLEAN was;
    RtlAdjustPrivilege(22, TRUE, FALSE, &was);
}

static void SendCall(CALL_COMMAND *cmd)
{
    UNICODE_STRING name;
    WCHAR buf[] = L"HookVar";
    name.Buffer = (PWSTR)buf;
    name.Length = 14;
    name.MaximumLength = 16;

    NtSetSystemEnvironmentValueEx(
        &name, &DummyGuid, cmd, sizeof(*cmd), 7);
}

static int InitDriver(void)
{
    CALL_COMMAND cmd = {0};
    cmd.Magic = CMD_MAGIC;
    cmd.FunctionName[0] = L'!';
    cmd.FunctionName[1] = 0;
    cmd.ArgCount = 0;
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
    printf("[+] Driver initialized (ntoskrnl found by EFI driver)\n\n");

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
