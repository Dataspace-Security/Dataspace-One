/*
 * driver.c -- registration, the communication port, and unload.
 *
 * SOURCE BUILT UNSIGNED WITH THE WDK IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
 */
#include "dssone_minifilter.h"

DS_GLOBALS g_Ds;

static NTSTATUS FLTAPI DsPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie);
static VOID FLTAPI DsPortDisconnect(_In_opt_ PVOID ConnectionCookie);
static BOOLEAN IsLocalSystem(VOID);
static NTSTATUS FLTAPI DsPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength);

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, DsUnload)
#pragma alloc_text(PAGE, DsPortConnect)
#pragma alloc_text(PAGE, DsPortDisconnect)
#pragma alloc_text(PAGE, DsPortMessage)
#pragma alloc_text(PAGE, IsLocalSystem)
#endif

static const FLT_CONTEXT_REGISTRATION DsContexts[] = {
    { FLT_INSTANCE_CONTEXT, 0, DsInstanceContextCleanup, sizeof(DS_INSTANCE_CONTEXT), DS_TAG_CONTEXT },
    { FLT_STREAMHANDLE_CONTEXT, 0, NULL, sizeof(DS_HANDLE_CONTEXT), DS_TAG_CONTEXT },
    { FLT_CONTEXT_END }
};

/*
 * Paging I/O is skipped at registration for writes and set-information: it is
 * the memory manager flushing pages of a file somebody already opened (and
 * that open was gated), it can arrive at APC_LEVEL holding locks the agent may
 * need, and it is the classic deadlock in a filter that waits on user mode.
 */
static const FLT_OPERATION_REGISTRATION DsCallbacks[] = {
    { IRP_MJ_CREATE, 0, DsPreCreate, DsPostCreate },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, DsPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, DsPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION DsRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,                       /* Flags */
    DsContexts,
    DsCallbacks,
    DsUnload,
    DsInstanceSetup,
    DsInstanceQueryTeardown,
    NULL,                    /* InstanceTeardownStart */
    NULL,                    /* InstanceTeardownComplete */
    NULL,                    /* GenerateFileName */
    NULL,                    /* NormalizeNameComponent */
    NULL,                    /* NormalizeContextCleanup */
    /* Remaining members (transaction, NormalizeNameComponentEx, section
     * notification) are zero. */
};

/*
 * DriverEntry registers the filter, creates the port, and starts filtering.
 *
 * The service is demand-start (StartType 3 in the INF). The agent loads it
 * with FilterLoad, and only in enforce mode, so: a monitor-mode machine never
 * has this driver in its kernel; safe mode, where the agent service does not
 * start, boots without it; and `fltmc unload dssonefilter` (an administrator,
 * no agent needed) removes it at any time. That is ADR-0004 control 4's kill
 * switch as far as the driver can provide it.
 */
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    RtlZeroMemory(&g_Ds, sizeof(g_Ds));

    status = FltRegisterFilter(DriverObject, &DsRegistration, &g_Ds.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* SYSTEM and Administrators only. DsPortConnect narrows it to SYSTEM. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    RtlInitUnicodeString(&portName, DSSONE_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);

    status = FltCreateCommunicationPort(g_Ds.Filter, &g_Ds.ServerPort, &oa, NULL,
                                        DsPortConnect, DsPortDisconnect, DsPortMessage,
                                        DSSONE_PORT_MAX_CONNECTIONS);
    FltFreeSecurityDescriptor(sd);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

#ifdef DSSONE_ENABLE_WFP
    /* The callout is optional and must not cost the file-system half: if it
     * cannot register, the minifilter runs without it. */
    (void)DsWfpStart(DriverObject);
#endif

    status = FltStartFiltering(g_Ds.Filter);
    if (!NT_SUCCESS(status)) {
#ifdef DSSONE_ENABLE_WFP
        DsWfpStop();
#endif
        FltCloseCommunicationPort(g_Ds.ServerPort);
        goto fail;
    }
    return STATUS_SUCCESS;

fail:
    FltUnregisterFilter(g_Ds.Filter);
    g_Ds.Filter = NULL;
    return status;
}

/*
 * Unload is always permitted, mandatory or not. Refusing it would make the
 * driver harder to remove for exactly the person who needs to remove it: an
 * administrator responding to a misbehaving build (ADR-0004 control 4).
 * Tamper resistance against a local administrator is not something a filter
 * can provide and is not attempted.
 */
NTSTATUS FLTAPI DsUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();

#ifdef DSSONE_ENABLE_WFP
    DsWfpStop();
#endif
    /* Closing the server port stops new connections. FltUnregisterFilter
     * then disconnects the agent (DsPortDisconnect closes the client port),
     * fails any FltSendMessage still waiting -- which this driver treats as
     * ALLOW -- and waits for every callback in flight to return. */
    FltCloseCommunicationPort(g_Ds.ServerPort);
    FltUnregisterFilter(g_Ds.Filter);
    return STATUS_SUCCESS;
}

/* IsLocalSystem reports whether the current process runs as LocalSystem. */
static BOOLEAN IsLocalSystem(VOID)
{
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    BOOLEAN system = FALSE;

    PAGED_CODE();

    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (token == NULL) {
        return FALSE;
    }
    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID *)&user)) && user != NULL) {
        system = RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid);
        ExFreePool(user);
    }
    PsDereferencePrimaryToken(token);
    return system;
}

/*
 * One connection, from a LocalSystem process: the agent service. The port's
 * security descriptor already keeps out everyone but SYSTEM and
 * Administrators; this keeps out an interactive administrator's tool too, so
 * nothing but the service can become the thing that answers.
 */
static NTSTATUS FLTAPI DsPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    PAGED_CODE();

    *ConnectionPortCookie = NULL;
    if (!IsLocalSystem()) {
        return STATUS_ACCESS_DENIED;
    }

    /* Process first, so no request from the agent itself can be sent to the
     * agent in the window before both are set. */
    InterlockedExchangePointer((PVOID volatile *)&g_Ds.ClientProcess, PsGetCurrentProcess());
    InterlockedExchange((LONG volatile *)&g_Ds.ClientPid, (LONG)HandleToULong(PsGetCurrentProcessId()));
    InterlockedExchangePointer((PVOID volatile *)&g_Ds.ClientPort, ClientPort);
    return STATUS_SUCCESS;
}

static VOID FLTAPI DsPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    PAGED_CODE();

    /* Sets g_Ds.ClientPort to NULL, synchronised with FltSendMessage. */
    FltCloseClientPort(g_Ds.Filter, &g_Ds.ClientPort);
    InterlockedExchange((LONG volatile *)&g_Ds.ClientPid, 0);
    InterlockedExchangePointer((PVOID volatile *)&g_Ds.ClientProcess, NULL);
}

static LONG64 Read64(_In_ volatile LONG64 *v)
{
    /* An atomic read on 32-bit x86 too. */
    return InterlockedCompareExchange64(v, 0, 0);
}

/*
 * Control messages from the agent. InputBuffer and OutputBuffer are the
 * caller's user-mode buffers: the filter manager has probed them, but the
 * caller can still unmap or reprotect them under us, so every access is a
 * single copy inside __try. Nothing is read from InputBuffer twice.
 */
static NTSTATUS FLTAPI DsPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    dsmf_request req;
    dsmf_stats stats;

    UNREFERENCED_PARAMETER(PortCookie);
    PAGED_CODE();

    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(req)) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(&req, InputBuffer, sizeof(req));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (req.magic != DSMF_MAGIC || req.version != DSMF_VERSION) {
        return STATUS_INVALID_PARAMETER;
    }

    switch (req.command) {
    case DSMF_CMD_STATS:
        if (OutputBuffer == NULL || OutputBufferLength < sizeof(stats)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlZeroMemory(&stats, sizeof(stats));
        stats.magic = DSMF_MAGIC;
        stats.version = DSMF_VERSION;
        stats.asked = (uint64_t)Read64(&g_Ds.Asked);
        stats.denied = (uint64_t)Read64(&g_Ds.Denied);
        stats.timeouts = (uint64_t)Read64(&g_Ds.Timeouts);
        stats.errors = (uint64_t)Read64(&g_Ds.Errors);
        stats.no_client = (uint64_t)Read64(&g_Ds.NoClient);
        stats.skipped = (uint64_t)Read64(&g_Ds.Skipped);
        __try {
            RtlCopyMemory(OutputBuffer, &stats, sizeof(stats));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
        *ReturnOutputBufferLength = sizeof(stats);
        return STATUS_SUCCESS;

    default:
        return STATUS_INVALID_PARAMETER;
    }
}
