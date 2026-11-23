/*
 * dssone_wfp.c -- WFP callout: ask the agent before a user-mode process opens
 * an SMB (TCP 445) connection.
 *
 * SKELETON. SOURCE WRITTEN, NEVER COMPILED, NEVER SIGNED, NEVER LOADED.
 * Compiled into dssonefilter.sys only with DSSONE_ENABLE_WFP. Read README.md
 * in this directory first: today the agent permits every request this sends
 * (it has no rule shape for a connection), so building this changes nothing
 * a user can see.
 *
 * Scope, and why it is this narrow:
 *   - Layer ALE_AUTH_CONNECT_V4/V6, remote port 445 only.
 *   - Only connections owned by a user-mode process. Explorer, copy, robocopy
 *     and every ordinary program reach a share through the SMB redirector,
 *     whose connections belong to the System process (pid 4) and whose file
 *     I/O the minifilter already gates on the MUP volume. What is left for
 *     this callout is a program that speaks SMB itself (an smbclient port, a
 *     scripted impacket) and so never touches the redirector.
 *   - The callout carries no allow-list. "Non-allow-listed host" is a policy
 *     decision and lives in the agent with every other one; the callout asks
 *     about every such connection and applies the answer.
 *
 * Mechanism: the documented pend-and-reauthorize pattern for ALE connect.
 * classify pends the operation (FwpsPendOperation0) and blocks-and-absorbs;
 * a work item at PASSIVE_LEVEL asks the agent through the minifilter's port;
 * FwpsCompleteOperation0 makes WFP reauthorize the connection, and the
 * reauthorization classify applies the stored answer. Any failure on the way
 * permits.
 */
#include <ntddk.h>
#pragma warning(push)
#pragma warning(disable : 4201) /* nameless struct/union in the WFP headers */
#include <fwpsk.h>
#pragma warning(pop)
#include <fwpmk.h>
#include <ntstrsafe.h>

#include "dssone_wfp.h"

#define DS_WFP_TAG 'wSsD'
#define DS_SMB_PORT 445
/* A decided entry whose reauthorization never came (the connect was
 * abandoned) is dropped after this long. */
#define DS_WFP_STALE_100NS (30LL * 1000 * 1000 * 10)

/* {6F0C2B7A-58D4-4E39-9A1E-3C7B5D2E8F41} */
static const GUID DS_WFP_CALLOUT_V4 =
    { 0x6f0c2b7a, 0x58d4, 0x4e39, { 0x9a, 0x1e, 0x3c, 0x7b, 0x5d, 0x2e, 0x8f, 0x41 } };
/* {0B9E7D13-2A66-4C8F-B5D0-91E4F7A3C652} */
static const GUID DS_WFP_CALLOUT_V6 =
    { 0x0b9e7d13, 0x2a66, 0x4c8f, { 0xb5, 0xd0, 0x91, 0xe4, 0xf7, 0xa3, 0xc6, 0x52 } };
/* {C47A1E08-9D3B-4F25-8E6C-5A0B2D9F7E13} */
static const GUID DS_WFP_SUBLAYER =
    { 0xc47a1e08, 0x9d3b, 0x4f25, { 0x8e, 0x6c, 0x5a, 0x0b, 0x2d, 0x9f, 0x7e, 0x13 } };

typedef struct _DS_WFP_PENDING {
    LIST_ENTRY   Link;
    ULONG        Pid;
    BOOLEAN      V6;
    UCHAR        Remote[16]; /* network byte order; first 4 bytes for IPv4 */
    USHORT       RemotePort;
    USHORT       LocalPort;
    HANDLE       CompletionContext;
    LONGLONG     CreatedAt;  /* KeQueryInterruptTime */
    BOOLEAN      Decided;
    BOOLEAN      Denied;
    PIO_WORKITEM WorkItem;
} DS_WFP_PENDING, *PDS_WFP_PENDING;

static struct {
    PDEVICE_OBJECT  Device;
    HANDLE          Engine;
    UINT32          CalloutIdV4;
    UINT32          CalloutIdV6;
    KSPIN_LOCK      Lock;
    LIST_ENTRY      Pending;
    EX_RUNDOWN_REF  Rundown;
    BOOLEAN         Started;
} g_Wfp;

static IO_WORKITEM_ROUTINE DsWfpWorker;

/* ---- matching a reauthorization to its pended connect ------------------ */

static BOOLEAN DsWfpSame(_In_ const DS_WFP_PENDING *a, _In_ const DS_WFP_PENDING *b)
{
    return a->Pid == b->Pid && a->V6 == b->V6 && a->RemotePort == b->RemotePort &&
           a->LocalPort == b->LocalPort && RtlEqualMemory(a->Remote, b->Remote, sizeof(a->Remote));
}

/* Called with g_Wfp.Lock held. */
static VOID DsWfpPurgeStale(VOID)
{
    LONGLONG now = (LONGLONG)KeQueryInterruptTime();
    PLIST_ENTRY e = g_Wfp.Pending.Flink;

    while (e != &g_Wfp.Pending) {
        PDS_WFP_PENDING p = CONTAINING_RECORD(e, DS_WFP_PENDING, Link);
        e = e->Flink;
        if (p->Decided && now - p->CreatedAt > DS_WFP_STALE_100NS) {
            RemoveEntryList(&p->Link);
            ExFreePoolWithTag(p, DS_WFP_TAG);
        }
    }
}

/* Fill the connection tuple from the layer's fixed values. */
static VOID DsWfpKey(_In_ const FWPS_INCOMING_VALUES0 *In, _Out_ PDS_WFP_PENDING Key, _Out_ UINT32 *Flags)
{
    RtlZeroMemory(Key, sizeof(*Key));
    if (In->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4) {
        UINT32 a = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32; /* host order */
        Key->Remote[0] = (UCHAR)(a >> 24);
        Key->Remote[1] = (UCHAR)(a >> 16);
        Key->Remote[2] = (UCHAR)(a >> 8);
        Key->Remote[3] = (UCHAR)(a);
        Key->RemotePort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        Key->LocalPort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        *Flags = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS].value.uint32;
    } else {
        const FWP_BYTE_ARRAY16 *a = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        Key->V6 = TRUE;
        if (a != NULL) {
            RtlCopyMemory(Key->Remote, a->byteArray16, 16);
        }
        Key->RemotePort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        Key->LocalPort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        *Flags = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS].value.uint32;
    }
}

/* ---- classify: IRQL <= DISPATCH_LEVEL ----------------------------------- */

static VOID NTAPI DsWfpClassify(
    _In_ const FWPS_INCOMING_VALUES0 *InFixed,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *InMeta,
    _Inout_opt_ VOID *LayerData,
    _In_opt_ const VOID *ClassifyContext,
    _In_ const FWPS_FILTER2 *Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    DS_WFP_PENDING key;
    PDS_WFP_PENDING entry = NULL;
    UINT32 flags = 0;
    KIRQL irql;
    NTSTATUS status;
    PLIST_ENTRY e;

    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    /* A higher-weight filter has already decided; do not touch it. */
    if (!FlagOn(ClassifyOut->rights, FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    ClassifyOut->actionType = FWP_ACTION_PERMIT;

    if (!FWPS_IS_METADATA_FIELD_PRESENT(InMeta, FWPS_METADATA_FIELD_PROCESS_ID)) {
        return;
    }
    DsWfpKey(InFixed, &key, &flags);
    key.Pid = (ULONG)InMeta->processId;

    /* Reauthorization after our FwpsCompleteOperation0: apply the answer. */
    if (FlagOn(flags, FWP_CONDITION_FLAG_IS_REAUTHORIZE)) {
        KeAcquireSpinLock(&g_Wfp.Lock, &irql);
        for (e = g_Wfp.Pending.Flink; e != &g_Wfp.Pending; e = e->Flink) {
            PDS_WFP_PENDING p = CONTAINING_RECORD(e, DS_WFP_PENDING, Link);
            if (p->Decided && DsWfpSame(p, &key)) {
                RemoveEntryList(&p->Link);
                entry = p;
                break;
            }
        }
        KeReleaseSpinLock(&g_Wfp.Lock, irql);
        if (entry != NULL) {
            if (entry->Denied) {
                ClassifyOut->actionType = FWP_ACTION_BLOCK;
                ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            }
            ExFreePoolWithTag(entry, DS_WFP_TAG);
        }
        /* No entry: a reauthorization for some other reason (a policy
         * change, an interface change). Permit. */
        return;
    }

    /* The redirector (System), the agent itself, and "nobody to ask". */
    if (key.Pid == 0 || key.Pid == 4 || key.Pid == DsBridgeAgentPid() || !DsBridgeAgentConnected()) {
        return;
    }
    if (!FWPS_IS_METADATA_FIELD_PRESENT(InMeta, FWPS_METADATA_FIELD_COMPLETION_HANDLE)) {
        return;
    }
    if (!ExAcquireRundownProtection(&g_Wfp.Rundown)) {
        return; /* stopping */
    }

    entry = (PDS_WFP_PENDING)ExAllocatePoolZero(NonPagedPoolNx, sizeof(*entry), DS_WFP_TAG);
    if (entry == NULL) {
        ExReleaseRundownProtection(&g_Wfp.Rundown);
        return;
    }
    *entry = key;
    InitializeListHead(&entry->Link);
    entry->CreatedAt = (LONGLONG)KeQueryInterruptTime();
    entry->WorkItem = IoAllocateWorkItem(g_Wfp.Device);
    if (entry->WorkItem == NULL) {
        ExFreePoolWithTag(entry, DS_WFP_TAG);
        ExReleaseRundownProtection(&g_Wfp.Rundown);
        return;
    }

    status = FwpsPendOperation0(InMeta->completionHandle, &entry->CompletionContext);
    if (!NT_SUCCESS(status)) {
        IoFreeWorkItem(entry->WorkItem);
        ExFreePoolWithTag(entry, DS_WFP_TAG);
        ExReleaseRundownProtection(&g_Wfp.Rundown);
        return;
    }

    KeAcquireSpinLock(&g_Wfp.Lock, &irql);
    DsWfpPurgeStale();
    InsertTailList(&g_Wfp.Pending, &entry->Link);
    KeReleaseSpinLock(&g_Wfp.Lock, irql);

    IoQueueWorkItem(entry->WorkItem, DsWfpWorker, DelayedWorkQueue, entry);

    /* Held until the worker completes the pend. */
    ClassifyOut->actionType = FWP_ACTION_BLOCK;
    ClassifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
    ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

static NTSTATUS NTAPI DsWfpNotify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    _In_ const GUID *FilterKey,
    _Inout_ FWPS_FILTER2 *Filter)
{
    UNREFERENCED_PARAMETER(NotifyType);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

/* ---- the question: PASSIVE_LEVEL ---------------------------------------- */

static dsvr_str DsWfpStr(_In_opt_ const char *s, _In_ ULONG n)
{
    dsvr_str out;
    out.data = s;
    out.len = (s == NULL) ? 0 : n;
    return out;
}

static VOID DsWfpWorker(_In_ PDEVICE_OBJECT Device, _In_opt_ PVOID Context)
{
    PDS_WFP_PENDING p = (PDS_WFP_PENDING)Context;
    PIO_WORKITEM item;
    CHAR host[64];
    size_t hostLen = 0;
    PCHAR sid = NULL, image = NULL;
    ULONG sidLen = 0, imageLen = 0;
    dsvr_str strs[DSVR_STR_DEST_SERIAL + 1];
    UCHAR decision = DSVR_DECISION_ALLOW;
    KIRQL irql;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Device);
    if (p == NULL) {
        return;
    }
    item = p->WorkItem;

    if (p->V6) {
        const UCHAR *a = p->Remote;
        status = RtlStringCbPrintfA(host, sizeof(host), "\\\\%x:%x:%x:%x:%x:%x:%x:%x",
                                    (a[0] << 8) | a[1], (a[2] << 8) | a[3], (a[4] << 8) | a[5], (a[6] << 8) | a[7],
                                    (a[8] << 8) | a[9], (a[10] << 8) | a[11], (a[12] << 8) | a[13], (a[14] << 8) | a[15]);
    } else {
        status = RtlStringCbPrintfA(host, sizeof(host), "\\\\%u.%u.%u.%u",
                                    p->Remote[0], p->Remote[1], p->Remote[2], p->Remote[3]);
    }
    if (NT_SUCCESS(status)) {
        status = RtlStringCbLengthA(host, sizeof(host), &hostLen);
    }

    if (NT_SUCCESS(status)) {
        DsBridgeProcessFacts(ULongToHandle(p->Pid), &sid, &sidLen, &image, &imageLen);

        /*
         * channel network_share, operation "connect", destination kind
         * "share", and the remote host as both the path and the volume.
         *
         * "connect" is not in the agent's operation vocabulary
         * (internal/agent/collector) and the decision loop skips an
         * observation with no file content, so today every one of these is
         * answered ALLOW. See README.md, "What is left".
         */
        strs[DSVR_STR_SID] = DsWfpStr(sid, sidLen);
        strs[DSVR_STR_CHANNEL] = DsWfpStr("network_share", 13);
        strs[DSVR_STR_OPERATION] = DsWfpStr("connect", 7);
        strs[DSVR_STR_USER] = DsWfpStr(NULL, 0);
        strs[DSVR_STR_PROCESS] = DsWfpStr(image, imageLen);
        strs[DSVR_STR_PATH] = DsWfpStr(host, (ULONG)hostLen);
        strs[DSVR_STR_DEST_KIND] = DsWfpStr("share", 5);
        strs[DSVR_STR_DEST_VOLUME] = DsWfpStr(host, (ULONG)hostLen);
        strs[DSVR_STR_DEST_SERIAL] = DsWfpStr(NULL, 0);

        decision = DsBridgeAsk(strs, p->Pid, 0);

        DsBridgeFree(sid);
        DsBridgeFree(image);
    }

    KeAcquireSpinLock(&g_Wfp.Lock, &irql);
    p->Denied = (decision == DSVR_DECISION_DENY);
    p->Decided = TRUE;
    p->WorkItem = NULL;
    KeReleaseSpinLock(&g_Wfp.Lock, irql);

    /* After this call the reauthorization classify may run -- possibly
     * before it returns -- and free p. p is not touched again. */
    FwpsCompleteOperation0(p->CompletionContext, NULL);

    IoFreeWorkItem(item);
    ExReleaseRundownProtection(&g_Wfp.Rundown);
}

/* ---- registration ------------------------------------------------------- */

static NTSTATUS DsWfpRegisterCallout(_In_ const GUID *Key, _Out_ UINT32 *Id)
{
    FWPS_CALLOUT2 c;

    RtlZeroMemory(&c, sizeof(c));
    c.calloutKey = *Key;
    c.classifyFn = DsWfpClassify;
    c.notifyFn = DsWfpNotify;
    c.flowDeleteFn = NULL;
    return FwpsCalloutRegister2(g_Wfp.Device, &c, Id);
}

static NTSTATUS DsWfpAddFilter(_In_ const GUID *Layer, _In_ const GUID *Callout, _In_ PWSTR Name)
{
    FWPM_CALLOUT0 mc;
    FWPM_FILTER0 f;
    FWPM_FILTER_CONDITION0 cond;
    NTSTATUS status;

    RtlZeroMemory(&mc, sizeof(mc));
    mc.calloutKey = *Callout;
    mc.displayData.name = Name;
    mc.applicableLayer = *Layer;
    status = FwpmCalloutAdd0(g_Wfp.Engine, &mc, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_UINT16;
    cond.conditionValue.uint16 = DS_SMB_PORT;

    RtlZeroMemory(&f, sizeof(f));
    f.layerKey = *Layer;
    f.subLayerKey = DS_WFP_SUBLAYER;
    f.displayData.name = Name;
    f.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    f.action.calloutKey = *Callout;
    f.filterCondition = &cond;
    f.numFilterConditions = 1;
    f.weight.type = FWP_EMPTY; /* let BFE assign it */
    return FwpmFilterAdd0(g_Wfp.Engine, &f, NULL, NULL);
}

NTSTATUS DsWfpStart(_In_ PDRIVER_OBJECT DriverObject)
{
    FWPM_SESSION0 session;
    FWPM_SUBLAYER0 sub;
    NTSTATUS status;
    BOOLEAN inTxn = FALSE;

    RtlZeroMemory(&g_Wfp, sizeof(g_Wfp));
    KeInitializeSpinLock(&g_Wfp.Lock);
    InitializeListHead(&g_Wfp.Pending);
    ExInitializeRundownProtection(&g_Wfp.Rundown);
    g_Wfp.Started = TRUE;

    /* FwpsCalloutRegister needs a device object; an unnamed one nobody can
     * open. */
    status = IoCreateDevice(DriverObject, 0, NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_Wfp.Device);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    status = DsWfpRegisterCallout(&DS_WFP_CALLOUT_V4, &g_Wfp.CalloutIdV4);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = DsWfpRegisterCallout(&DS_WFP_CALLOUT_V6, &g_Wfp.CalloutIdV6);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    /* Dynamic: every filter, callout and sublayer added in this session is
     * removed when the engine handle closes (DsWfpStop), or if the driver
     * dies without closing it. Nothing persists across a reboot. */
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Wfp.Engine);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    status = FwpmTransactionBegin0(g_Wfp.Engine, 0);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    inTxn = TRUE;

    RtlZeroMemory(&sub, sizeof(sub));
    sub.subLayerKey = DS_WFP_SUBLAYER;
    sub.displayData.name = L"DSS ONE enforcement";
    sub.weight = 0x100;
    status = FwpmSubLayerAdd0(g_Wfp.Engine, &sub, NULL);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = DsWfpAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &DS_WFP_CALLOUT_V4, L"DSS ONE SMB connect (IPv4)");
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = DsWfpAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, &DS_WFP_CALLOUT_V6, L"DSS ONE SMB connect (IPv6)");
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    status = FwpmTransactionCommit0(g_Wfp.Engine);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    return STATUS_SUCCESS;

fail:
    if (inTxn && g_Wfp.Engine != NULL) {
        (void)FwpmTransactionAbort0(g_Wfp.Engine);
    }
    DsWfpStop();
    return status;
}

VOID DsWfpStop(VOID)
{
    PDS_WFP_PENDING p;
    KIRQL irql;

    if (!g_Wfp.Started) {
        return;
    }

    /* Removes our filters: no new classify will pend. */
    if (g_Wfp.Engine != NULL) {
        (void)FwpmEngineClose0(g_Wfp.Engine);
        g_Wfp.Engine = NULL;
    }

    /* Every queued worker finishes (asking at most DSVR_SHIM_TIMEOUT_MS) and
     * completes its pend; no new one can start. */
    ExWaitForRundownProtectionRelease(&g_Wfp.Rundown);

    if (g_Wfp.CalloutIdV4 != 0) {
        (void)FwpsCalloutUnregisterById0(g_Wfp.CalloutIdV4);
        g_Wfp.CalloutIdV4 = 0;
    }
    if (g_Wfp.CalloutIdV6 != 0) {
        (void)FwpsCalloutUnregisterById0(g_Wfp.CalloutIdV6);
        g_Wfp.CalloutIdV6 = 0;
    }

    /* Decided entries whose reauthorization never arrived. */
    KeAcquireSpinLock(&g_Wfp.Lock, &irql);
    while (!IsListEmpty(&g_Wfp.Pending)) {
        p = CONTAINING_RECORD(RemoveHeadList(&g_Wfp.Pending), DS_WFP_PENDING, Link);
        ExFreePoolWithTag(p, DS_WFP_TAG);
    }
    KeReleaseSpinLock(&g_Wfp.Lock, irql);

    if (g_Wfp.Device != NULL) {
        IoDeleteDevice(g_Wfp.Device);
        g_Wfp.Device = NULL;
    }
    g_Wfp.Started = FALSE;
}
