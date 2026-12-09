/*
 * operations.c -- the three places the driver asks.
 *
 * SOURCE BUILT UNSIGNED WITH THE WDK IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
 *
 *   IRP_MJ_CREATE with write intent    -> operation "write"  (the copy to a
 *                                         stick or share starts here; the
 *                                         file is empty, so this is a
 *                                         device-control decision, not a
 *                                         content one)
 *   IRP_MJ_WRITE on a handle with no   -> operation "write"  (a handle that
 *   context from us                       was opened before this instance
 *                                         attached or before the agent
 *                                         connected; asked once, answer kept
 *                                         on the handle)
 *   IRP_MJ_SET_INFORMATION rename      -> operation "rename" (the file now
 *                                         has its content, which the agent
 *                                         can inspect: the "write to a temp
 *                                         name, rename into place" pattern
 *                                         Office and most editors use)
 *
 * Instances exist only on removable and network volumes (instance.c), so
 * every callback here is already scoped to them.
 *
 * None of these functions is in a pageable section: write and
 * set-information pre-callbacks can run at APC_LEVEL. Everything that has to
 * run at PASSIVE_LEVEL is behind an explicit KeGetCurrentIrql() check that
 * allows when it fails.
 */
#include "dssone_minifilter.h"

/* Write intent, from what the I/O manager has already validated. */
static BOOLEAN DsCreateWantsWrite(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PFLT_PARAMETERS p = &Data->Iopb->Parameters;
    ACCESS_MASK access;
    ULONG disposition;

    if (Data->RequestorMode == KernelMode) {
        return FALSE;
    }
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE | SL_OPEN_TARGET_DIRECTORY)) {
        /* SL_OPEN_TARGET_DIRECTORY is the parent-directory open a rename
         * performs; the rename itself is gated in DsPreSetInformation. */
        return FALSE;
    }
    if (FltObjects->FileObject != NULL && FlagOn(FltObjects->FileObject->Flags, FO_VOLUME_OPEN)) {
        return FALSE;
    }
    if (FlagOn(p->Create.Options, FILE_DIRECTORY_FILE)) {
        return FALSE;
    }
    if (p->Create.SecurityContext == NULL) {
        return FALSE;
    }

    /* MAXIMUM_ALLOWED is deliberately not write intent: Explorer and many
     * tools open that way just to read. If such a handle does write, it has
     * no context from us and DsPreWrite asks then. */
    access = p->Create.SecurityContext->DesiredAccess;
    if (FlagOn(access, FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL)) {
        return TRUE;
    }
    /* Truncating an existing file destroys data even with no write access
     * requested. */
    disposition = (p->Create.Options >> 24) & 0xFF;
    return disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF;
}

/* Common gate: the cheap reasons to allow without asking. Counts NoClient
 * and Skipped. Returns TRUE when the caller should go on to ask. */
static BOOLEAN DsShouldAsk(_In_ PFLT_CALLBACK_DATA Data)
{
    if (DsIsAgentRequest(Data)) {
        return FALSE;
    }
    if (ReadPointerAcquire((PVOID volatile *)&g_Ds.ClientPort) == NULL) {
        InterlockedIncrement64(&g_Ds.NoClient);
        return FALSE;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        InterlockedIncrement64(&g_Ds.Skipped);
        return FALSE;
    }
    return TRUE;
}

/*
 * Gather the facts and ask. Returns DSVR_DECISION_ALLOW on any failure to
 * gather them. NameOptions are FLT_FILE_NAME_OPENED: normalising a name in a
 * pre-create is expensive and can recurse into the file system, and the
 * agent rewrites the name it gets anyway.
 */
static UCHAR DsAsk(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_z_ PCSTR Operation,
    _In_ LONGLONG Size)
{
    PDS_INSTANCE_CONTEXT vol = NULL;
    PFLT_FILE_NAME_INFORMATION name = NULL;
    UNICODE_STRING sid;
    PUNICODE_STRING image = NULL;
    DS_ASK ask;
    UCHAR decision = DSVR_DECISION_ALLOW;

    if (!NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance, (PFLT_CONTEXT *)&vol))) {
        InterlockedIncrement64(&g_Ds.Skipped);
        return DSVR_DECISION_ALLOW;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &name))) {
        InterlockedIncrement64(&g_Ds.Skipped);
        FltReleaseContext(vol);
        return DSVR_DECISION_ALLOW;
    }

    DsGetRequestor(Data, &sid, &image);

    RtlZeroMemory(&ask, sizeof(ask));
    ask.Operation = Operation;
    ask.Path = &name->Name;
    ask.Size = Size;
    ask.Pid = (ULONG)FltGetRequestorProcessId(Data);
    ask.Sid = &sid;
    ask.Process = image;
    ask.Volume = vol;

    decision = DsAskAgent(&ask);

    DsFreeRequestor(&sid, image);
    FltReleaseFileNameInformation(name);
    FltReleaseContext(vol);
    return decision;
}

static FLT_PREOP_CALLBACK_STATUS DsDeny(_Inout_ PFLT_CALLBACK_DATA Data)
{
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

/* Record the answer on the handle so DsPreWrite does not ask again. Failure
 * is harmless: the next write asks, and asking fails open. */
static VOID DsRememberHandle(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ BOOLEAN Denied)
{
    PDS_HANDLE_CONTEXT ctx = NULL;

    if (FltObjects->FileObject == NULL || !FltSupportsStreamHandleContexts(FltObjects->FileObject)) {
        return;
    }
    if (!NT_SUCCESS(FltAllocateContext(g_Ds.Filter, FLT_STREAMHANDLE_CONTEXT, sizeof(DS_HANDLE_CONTEXT),
                                       NonPagedPoolNx, (PFLT_CONTEXT *)&ctx))) {
        return;
    }
    ctx->Denied = Denied;
    (void)FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                    FLT_SET_CONTEXT_KEEP_IF_EXISTS, ctx, NULL);
    FltReleaseContext(ctx);
}

FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;

    if (!DsCreateWantsWrite(Data, FltObjects) || !DsShouldAsk(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Size 0: the file may not exist yet, and the agent's write rules do not
     * read it. */
    if (DsAsk(Data, FltObjects, "write", 0) == DSVR_DECISION_DENY) {
        return DsDeny(Data);
    }
    /* Allowed: the post-create marks the handle as decided. */
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS FLTAPI DsPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    /* Post-create runs at PASSIVE_LEVEL. When the instance is being torn
     * down (draining) there is no file object worth decorating. */
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    DsRememberHandle(FltObjects, FALSE);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PDS_HANDLE_CONTEXT ctx = NULL;
    BOOLEAN denied;
    UCHAR decision;

    *CompletionContext = NULL;

    /* Paging I/O is already excluded at registration; this is belt and
     * braces for a file system that sets the flag without the registration
     * filter seeing it. */
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) || Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* Without stream-handle contexts we could not remember an answer, and
     * would ask on every write. The create gate covers these handles. */
    if (FltObjects->FileObject == NULL || !FltSupportsStreamHandleContexts(FltObjects->FileObject)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT *)&ctx))) {
        denied = ctx->Denied;
        FltReleaseContext(ctx);
        if (!denied) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        /* Fast I/O cannot be completed with a status; send it down the IRP
         * path, where it comes back here and is refused. */
        if (FLT_IS_FASTIO_OPERATION(Data)) {
            return FLT_PREOP_DISALLOW_FASTIO;
        }
        return DsDeny(Data);
    }

    /* No answer on this handle yet. */
    if (!DsShouldAsk(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    decision = DsAsk(Data, FltObjects, "write", 0);
    DsRememberHandle(FltObjects, decision == DSVR_DECISION_DENY);
    if (decision == DSVR_DECISION_DENY) {
        return DsDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    FILE_STANDARD_INFORMATION std;
    LONGLONG size = 0;

    *CompletionContext = NULL;

    if (cls != FileRenameInformation
#if (NTDDI_VERSION >= NTDDI_WIN10_RS1)
        && cls != FileRenameInformationEx
#endif
    ) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode == KernelMode || FltObjects->FileObject == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!DsShouldAsk(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /*
     * The rename buffer (FILE_RENAME_INFORMATION) is deliberately not read:
     * the destination is on this same volume by construction -- the I/O
     * manager fails a cross-volume rename with STATUS_NOT_SAME_DEVICE before
     * it reaches the file system -- and the wire format has no field for the
     * new name. Not parsing a caller-supplied buffer is the cheapest way to
     * validate it.
     *
     * The size is what lets the agent inspect: its read path skips empty
     * files. A failure leaves 0, which the agent treats as nothing to
     * inspect, so a rename it cannot size is decided on metadata alone.
     */
    if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &std, sizeof(std),
                                           FileStandardInformation, NULL))) {
        if (std.Directory) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        size = std.EndOfFile.QuadPart;
    }

    if (DsAsk(Data, FltObjects, "rename", size) == DSVR_DECISION_DENY) {
        return DsDeny(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
