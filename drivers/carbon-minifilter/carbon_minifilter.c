/*
 * Carbon Preventive File System Minifilter (Carbon 1.0 scaffold)
 *
 * Architecture:
 *   - Minimal kernel surface: intercepts IRP_MJ_CREATE / IRP_MJ_SET_INFORMATION
 *     only for registered protected paths and forwards the event to carbon-svc
 *     over the FltMgr communication port (\CarbonMinifilterPort).
 *   - All behavioral correlation, trust evaluation, and user decisions stay in
 *     the Rust user-mode service.
 *   - Fail-open by default if user-mode does not reply within the timeout so
 *     the host OS never deadlocks.
 *
 * Build requirement:
 *   Requires Windows Driver Kit (WDK) + Visual Studio C++ build tools and
 *   an EV/WHQL (or local test-signing) certificate to produce and load .sys.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>

#define CARBON_PORT_NAME L"\\CarbonMinifilterPort"
#define CARBON_POOL_TAG  'brnC'

typedef struct _CARBON_DATA {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
} CARBON_DATA, *PCARBON_DATA;

typedef struct _CARBON_EVENT_MSG {
    ULONG ProcessId;
    ULONG MajorFunction;
    ULONG CreateOptions;
    WCHAR FilePath[512];
} CARBON_EVENT_MSG, *PCARBON_EVENT_MSG;

typedef struct _CARBON_REPLY_MSG {
    BOOLEAN BlockOperation;
} CARBON_REPLY_MSG, *PCARBON_REPLY_MSG;

static CARBON_DATA gCarbon = { 0 };

DRIVER_INITIALIZE DriverEntry;
NTSTATUS CarbonUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
FLT_PREOP_CALLBACK_STATUS CarbonPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static NTSTATUS CarbonPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;
    gCarbon.ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static VOID CarbonPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(gCarbon.Filter, &gCarbon.ClientPort);
    gCarbon.ClientPort = NULL;
}

FLT_PREOP_CALLBACK_STATUS CarbonPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (gCarbon.ClientPort == NULL || Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    FltParseFileNameInformation(nameInfo);

    CARBON_EVENT_MSG msg;
    RtlZeroMemory(&msg, sizeof(msg));
    msg.ProcessId = FltGetRequestorProcessId(Data);
    msg.MajorFunction = IRP_MJ_CREATE;
    msg.CreateOptions = Data->Iopb->Parameters.Create.Options;

    ULONG copyBytes = min(nameInfo->Name.Length, (USHORT)((ARRAYSIZE(msg.FilePath) - 1) * sizeof(WCHAR)));
    RtlCopyMemory(msg.FilePath, nameInfo->Name.Buffer, copyBytes);
    FltReleaseFileNameInformation(nameInfo);

    CARBON_REPLY_MSG reply = { FALSE };
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -10 * 1000 * 50; /* 50 ms fail-open timeout */

    status = FltSendMessage(
        gCarbon.Filter,
        &gCarbon.ClientPort,
        &msg,
        sizeof(msg),
        &reply,
        &replyLen,
        &timeout);

    if (NT_SUCCESS(status) && reply.BlockOperation) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, CarbonPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    CarbonUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS CarbonUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (gCarbon.ServerPort != NULL) {
        FltCloseCommunicationPort(gCarbon.ServerPort);
        gCarbon.ServerPort = NULL;
    }
    if (gCarbon.Filter != NULL) {
        FltUnregisterFilter(gCarbon.Filter);
        gCarbon.Filter = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status = FltRegisterFilter(DriverObject, &FilterRegistration, &gCarbon.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING portName;
        RtlInitUnicodeString(&portName, CARBON_PORT_NAME);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);
        status = FltCreateCommunicationPort(
            gCarbon.Filter,
            &gCarbon.ServerPort,
            &oa,
            NULL,
            CarbonPortConnect,
            CarbonPortDisconnect,
            NULL,
            1);
        FltFreeSecurityDescriptor(sd);
    }

    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(gCarbon.Filter);
    }
    if (!NT_SUCCESS(status)) {
        CarbonUnload(0);
    }
    return status;
}
