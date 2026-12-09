/*
 * request.c -- gathering the facts for one question and asking the agent.
 *
 * SOURCE BUILT UNSIGNED WITH THE WDK IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
 *
 * The facts are the ones the kernel is the only trustworthy source of: who
 * (the requestor's SID and image), what (the file's NT name), where (the
 * volume's NT name and storage serial). Turning them into what a policy is
 * written against -- drive letters, DOMAIN\user, \\server\share -- is the
 * agent's job (internal/agent/verdict/enrich.go), so nothing here can block
 * on a domain controller or a directory service.
 */
#include "dssone_minifilter.h"

static VOID DsSidFromToken(_In_opt_ PACCESS_TOKEN Token, _Out_ PUNICODE_STRING Sid);

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, DsUtf8FromUnicode)
#pragma alloc_text(PAGE, DsFreeUtf8)
#pragma alloc_text(PAGE, DsGetRequestor)
#pragma alloc_text(PAGE, DsFreeRequestor)
#pragma alloc_text(PAGE, DsSidFromToken)
#pragma alloc_text(PAGE, DsAskStrings)
#pragma alloc_text(PAGE, DsAskAgent)
#endif

/*
 * UTF-16 to UTF-8, into a fresh paged-pool buffer.
 *
 * One UTF-16 code unit becomes at most three UTF-8 bytes (a surrogate pair,
 * two units, becomes four; an unpaired surrogate becomes U+FFFD, three), so
 * three bytes per unit is a hard upper bound and one pass suffices.
 */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS DsUtf8FromUnicode(_In_opt_ PCUNICODE_STRING Source, _Out_ PDS_UTF8 Out)
{
    ULONG units, cap, actual = 0;
    NTSTATUS status;

    PAGED_CODE();

    Out->Buffer = NULL;
    Out->Length = 0;
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0) {
        return STATUS_SUCCESS;
    }

    units = Source->Length / sizeof(WCHAR);
    cap = units * 3; /* Length is a USHORT, so this cannot overflow a ULONG */

    Out->Buffer = (PCHAR)ExAllocatePoolZero(PagedPool, cap, DS_TAG_STRING);
    if (Out->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* STATUS_SOME_NOT_MAPPED (a success code) means an unpaired surrogate
     * was replaced; the result is still valid UTF-8. */
    status = RtlUnicodeToUTF8N(Out->Buffer, cap, &actual, Source->Buffer, units * sizeof(WCHAR));
    if (!NT_SUCCESS(status) || actual > cap) {
        DsFreeUtf8(Out);
        return NT_SUCCESS(status) ? STATUS_INTERNAL_ERROR : status;
    }
    Out->Length = actual;
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(APC_LEVEL)
VOID DsFreeUtf8(_Inout_ PDS_UTF8 S)
{
    PAGED_CODE();
    if (S->Buffer != NULL) {
        ExFreePoolWithTag(S->Buffer, DS_TAG_STRING);
    }
    S->Buffer = NULL;
    S->Length = 0;
}

/* The agent's own I/O, which must never wait on the agent. Pointer
 * comparison only; ClientProcess is never dereferenced. */
BOOLEAN DsIsAgentRequest(_In_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS agent = (PEPROCESS)ReadPointerAcquire((PVOID volatile *)&g_Ds.ClientProcess);
    return agent != NULL && FltGetRequestorProcess(Data) == agent;
}

static VOID DsSidFromToken(_In_opt_ PACCESS_TOKEN Token, _Out_ PUNICODE_STRING Sid)
{
    PTOKEN_USER user = NULL;

    PAGED_CODE();

    Sid->Buffer = NULL;
    Sid->Length = 0;
    Sid->MaximumLength = 0;
    if (Token == NULL) {
        return;
    }
    if (NT_SUCCESS(SeQueryInformationToken(Token, TokenUser, (PVOID *)&user)) && user != NULL) {
        if (!NT_SUCCESS(RtlConvertSidToUnicodeString(Sid, user->User.Sid, TRUE))) {
            Sid->Buffer = NULL;
            Sid->Length = 0;
            Sid->MaximumLength = 0;
        }
        ExFreePool(user);
    }
}

/*
 * Who is asking. For a create, the subject context the I/O manager captured
 * for the access check is the authoritative identity (it honours
 * impersonation, which is how a file server or an elevated helper acts for a
 * user). For any other operation the current thread's context is captured.
 *
 * Both outputs may come back empty; an empty SID or image is sent as an
 * empty string and the agent decides with what it has.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID DsGetRequestor(
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING Sid,
    _Outptr_result_maybenull_ PUNICODE_STRING *Image)
{
    PEPROCESS process;

    PAGED_CODE();

    *Image = NULL;
    Sid->Buffer = NULL;
    Sid->Length = 0;
    Sid->MaximumLength = 0;

    process = FltGetRequestorProcess(Data);
    if (process != NULL) {
        /* Allocates *Image; freed with ExFreePool. */
        if (!NT_SUCCESS(SeLocateProcessImageName(process, Image))) {
            *Image = NULL;
        }
    }

    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE &&
        Data->Iopb->Parameters.Create.SecurityContext != NULL &&
        Data->Iopb->Parameters.Create.SecurityContext->AccessState != NULL) {
        PSECURITY_SUBJECT_CONTEXT sc =
            &Data->Iopb->Parameters.Create.SecurityContext->AccessState->SubjectSecurityContext;
        SeLockSubjectContext(sc);
        DsSidFromToken(SeQuerySubjectContextToken(sc), Sid);
        SeUnlockSubjectContext(sc);
    } else {
        SECURITY_SUBJECT_CONTEXT sc;
        SeCaptureSubjectContext(&sc);
        SeLockSubjectContext(&sc);
        DsSidFromToken(SeQuerySubjectContextToken(&sc), Sid);
        SeUnlockSubjectContext(&sc);
        SeReleaseSubjectContext(&sc);
    }
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID DsFreeRequestor(_Inout_ PUNICODE_STRING Sid, _In_opt_ PUNICODE_STRING Image)
{
    PAGED_CODE();
    if (Sid->Buffer != NULL) {
        RtlFreeUnicodeString(Sid);
    }
    if (Image != NULL) {
        ExFreePool(Image);
    }
}

/* A short ASCII literal from this file. */
static dsvr_str Lit(_In_z_ PCSTR s)
{
    dsvr_str out;
    uint32_t n = 0;
    while (s[n] != '\0' && n < 64) {
        n++;
    }
    out.data = s;
    out.len = n;
    return out;
}

static dsvr_str FromUtf8(_In_ const DS_UTF8 *s)
{
    dsvr_str out;
    out.data = s->Buffer;
    out.len = s->Length;
    return out;
}

/*
 * Send one frame built from strs (DSVR_STR_* order) and wait at most
 * DSVR_SHIM_TIMEOUT_MS. Returns DSVR_DECISION_DENY only for a reply that
 * validates and says DENY; every other outcome is ALLOW and is counted.
 *
 * Caller rules: PASSIVE_LEVEL; no locks held that the agent could need to
 * take while deciding (the callers in operations.c hold none of their own,
 * and skip paging I/O, where the file system's would be held).
 */
_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsAskStrings(_In_reads_(DSVR_STR_COUNT) const dsvr_str *Strs, _In_ ULONG Pid, _In_ LONGLONG Size)
{
    PUCHAR frame = NULL;
    PUCHAR reply = NULL;
    ULONG replyLength = DSVR_RESPONSE_BYTES;
    size_t need, written;
    LARGE_INTEGER timeout;
    UINT64 id;
    UCHAR decision = DSVR_DECISION_ALLOW;
    UCHAR reason = DSVR_REASON_UNAVAILABLE;
    NTSTATUS status;

    PAGED_CODE();

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        InterlockedIncrement64(&g_Ds.Skipped);
        return DSVR_DECISION_ALLOW;
    }
    if (ReadPointerAcquire((PVOID volatile *)&g_Ds.ClientPort) == NULL) {
        InterlockedIncrement64(&g_Ds.NoClient);
        return DSVR_DECISION_ALLOW;
    }

    need = dsvr_frame_size(Strs, DSVR_STR_COUNT);
    if (need == 0) {
        /* Over DSVR_MAX_FRAME_BYTES: allowed without asking, and counted. */
        InterlockedIncrement64(&g_Ds.Skipped);
        return DSVR_DECISION_ALLOW;
    }

    frame = (PUCHAR)ExAllocatePoolZero(NonPagedPoolNx, need, DS_TAG_FRAME);
    reply = (PUCHAR)ExAllocatePoolZero(NonPagedPoolNx, DSVR_RESPONSE_BYTES, DS_TAG_FRAME);
    if (frame == NULL || reply == NULL) {
        InterlockedIncrement64(&g_Ds.Errors);
        goto out;
    }

    id = (UINT64)InterlockedIncrement64(&g_Ds.NextId);
    written = dsvr_frame_write(frame, need, id, Pid, Size, Strs, DSVR_STR_COUNT);
    if (written == 0) {
        InterlockedIncrement64(&g_Ds.Errors);
        goto out;
    }

    /* Relative, in 100 ns units. */
    timeout.QuadPart = -((LONGLONG)DSVR_SHIM_TIMEOUT_MS * 10 * 1000);

    InterlockedIncrement64(&g_Ds.Asked);
    status = FltSendMessage(g_Ds.Filter, &g_Ds.ClientPort,
                            frame, (ULONG)written,
                            reply, &replyLength, &timeout);

    /* STATUS_TIMEOUT is a SUCCESS code (0x00000102): NT_SUCCESS() is TRUE
     * for it. It must be tested first, or a timed-out send would go on to
     * read a reply buffer nobody wrote. */
    if (status == STATUS_TIMEOUT) {
        InterlockedIncrement64(&g_Ds.Timeouts);
        goto out;
    }
    if (!NT_SUCCESS(status)) {
        /* STATUS_PORT_DISCONNECTED (the agent went away), resources, ... */
        InterlockedIncrement64(&g_Ds.Errors);
        goto out;
    }

    /* reason is logging-only and never changes what is applied. */
    decision = dsvr_response_decision(reply, replyLength, id, &reason);
    UNREFERENCED_PARAMETER(reason);
    if (decision == DSVR_DECISION_DENY) {
        InterlockedIncrement64(&g_Ds.Denied);
    } else if (replyLength < DSVR_RESPONSE_BYTES) {
        InterlockedIncrement64(&g_Ds.Errors);
    }

out:
    if (frame != NULL) {
        ExFreePoolWithTag(frame, DS_TAG_FRAME);
    }
    if (reply != NULL) {
        ExFreePoolWithTag(reply, DS_TAG_FRAME);
    }
    return decision;
}

/*
 * Ask about one file operation: convert the kernel's UTF-16 facts, fill the
 * strings in DSVR_STR_* order in the agent's own vocabulary
 * (internal/agent/collector channels, policy.DestinationKinds), and send.
 */
_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsAskAgent(_In_ const DS_ASK *Ask)
{
    DS_UTF8 path = { NULL, 0 }, sid = { NULL, 0 }, process = { NULL, 0 };
    static const DS_UTF8 empty = { NULL, 0 };
    dsvr_str strs[DSVR_STR_COUNT];
    UCHAR decision = DSVR_DECISION_ALLOW;
    BOOLEAN network;

    PAGED_CODE();

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Ask->Volume == NULL || Ask->Path == NULL) {
        InterlockedIncrement64(&g_Ds.Skipped);
        return DSVR_DECISION_ALLOW;
    }

    if (!NT_SUCCESS(DsUtf8FromUnicode(Ask->Path, &path)) || path.Length == 0 ||
        !NT_SUCCESS(DsUtf8FromUnicode(Ask->Sid, &sid)) ||
        !NT_SUCCESS(DsUtf8FromUnicode(Ask->Process, &process))) {
        InterlockedIncrement64(&g_Ds.Skipped);
        goto out;
    }

    network = (Ask->Volume->Kind == DsVolumeNetwork);

    strs[DSVR_STR_SID] = FromUtf8(&sid);
    strs[DSVR_STR_CHANNEL] = Lit(network ? "network_share" : "usb");
    strs[DSVR_STR_OPERATION] = Lit(Ask->Operation);
    strs[DSVR_STR_USER] = FromUtf8(&empty); /* the agent resolves it from the SID */
    strs[DSVR_STR_PROCESS] = FromUtf8(&process);
    strs[DSVR_STR_PATH] = FromUtf8(&path);
    strs[DSVR_STR_DEST_KIND] = Lit(network ? "share" : "removable");
    strs[DSVR_STR_DEST_VOLUME] = FromUtf8(&Ask->Volume->VolumeName);
    strs[DSVR_STR_DEST_SERIAL] = FromUtf8(&Ask->Volume->Serial);

    decision = DsAskStrings(strs, Ask->Pid, Ask->Size);

out:
    DsFreeUtf8(&path);
    DsFreeUtf8(&sid);
    DsFreeUtf8(&process);
    return decision;
}

#ifdef DSSONE_ENABLE_WFP
/*
 * Bridge for wfp/dssone_wfp.c, which is compiled without fltKernel.h (it
 * needs ndis.h and the WFP headers instead) and so cannot see DS_GLOBALS.
 */
BOOLEAN DsBridgeAgentConnected(VOID)
{
    return ReadPointerAcquire((PVOID volatile *)&g_Ds.ClientPort) != NULL;
}

ULONG DsBridgeAgentPid(VOID)
{
    return (ULONG)ReadULongAcquire((ULONG volatile *)&g_Ds.ClientPid);
}

_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsBridgeAsk(_In_reads_(DSVR_STR_COUNT) const dsvr_str *Strs, _In_ ULONG Pid, _In_ LONGLONG Size)
{
    return DsAskStrings(Strs, Pid, Size);
}

/* SID and image of a process, as UTF-8 in paged pool (DsBridgeFree). Either
 * may come back NULL with length 0. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID DsBridgeProcessFacts(
    _In_ HANDLE Pid,
    _Out_ PCHAR *Sid, _Out_ PULONG SidLength,
    _Out_ PCHAR *Image, _Out_ PULONG ImageLength)
{
    PEPROCESS process = NULL;
    PACCESS_TOKEN token;
    UNICODE_STRING sidW;
    PUNICODE_STRING imageW = NULL;
    DS_UTF8 sid = { NULL, 0 }, image = { NULL, 0 };

    PAGED_CODE();

    *Sid = NULL;
    *SidLength = 0;
    *Image = NULL;
    *ImageLength = 0;

    if (!NT_SUCCESS(PsLookupProcessByProcessId(Pid, &process))) {
        return;
    }
    token = PsReferencePrimaryToken(process);
    DsSidFromToken(token, &sidW);
    if (token != NULL) {
        PsDereferencePrimaryToken(token);
    }
    if (!NT_SUCCESS(SeLocateProcessImageName(process, &imageW))) {
        imageW = NULL;
    }
    ObDereferenceObject(process);

    if (NT_SUCCESS(DsUtf8FromUnicode(&sidW, &sid))) {
        *Sid = sid.Buffer;
        *SidLength = sid.Length;
    }
    if (NT_SUCCESS(DsUtf8FromUnicode(imageW, &image))) {
        *Image = image.Buffer;
        *ImageLength = image.Length;
    }
    DsFreeRequestor(&sidW, imageW);
}

VOID DsBridgeFree(_In_opt_ PVOID P)
{
    if (P != NULL) {
        ExFreePoolWithTag(P, DS_TAG_STRING);
    }
}
#endif /* DSSONE_ENABLE_WFP */
