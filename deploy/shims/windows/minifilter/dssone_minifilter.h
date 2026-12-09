/*
 * dssone_minifilter.h -- internal declarations for dssonefilter.sys.
 *
 * SOURCE BUILT UNSIGNED WITH THE WDK IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
 * Read README.md in this directory before building anything from it.
 *
 * The driver is the dumb half of ADR-0004: it notices a write-intent open,
 * a first write on a handle it has not seen, or a rename, on a removable or
 * network volume; it asks the agent through a filter communication port; it
 * applies the answer. It parses no content, matches no policy and keeps no
 * list. Every failure -- no agent, a timeout, a malformed reply, a name it
 * cannot get, the wrong IRQL -- is ALLOW.
 */
#ifndef DSSONE_MINIFILTER_H
#define DSSONE_MINIFILTER_H

/* ExAllocatePoolZero on Windows versions before ExAllocatePool2 existed.
 * Requires ExInitializeDriverRuntime(DrvRtPoolNxOptIn) in DriverEntry. */
#define POOL_ZERO_DOWN_LEVEL_SUPPORT
#define POOL_NX_OPTIN 1

#include <fltKernel.h>
#include <dontuse.h>

#include "dsvr_frame.h"
#include "dssone_port.h"

/* Every request carries all nine strings dssone_verdict.h defines. */
#define DSVR_STR_COUNT (DSVR_STR_DEST_SERIAL + 1)

/* Pool tags, written backwards so they read DsSc, DsSs, DsSf, DsSt in a pool
 * dump (!pool, poolmon). */
#define DS_TAG_CONTEXT 'cSsD'
#define DS_TAG_STRING  'sSsD'
#define DS_TAG_FRAME   'fSsD'
#define DS_TAG_STORAGE 'tSsD'

/* What kind of volume an instance is attached to. Only these two exist: the
 * instance-setup callback refuses every other volume, so the system disk is
 * never filtered at all. */
typedef enum _DS_VOLUME_KIND {
    DsVolumeRemovable = 1, /* USB, SD/MMC, 1394, or media the stack marks removable */
    DsVolumeNetwork   = 2  /* anything behind MUP: SMB, WebDAV, RDP drive redirection */
} DS_VOLUME_KIND;

/* A UTF-8 string in paged pool. Buffer is NULL when Length is 0. */
typedef struct _DS_UTF8 {
    PCHAR Buffer;
    ULONG Length;
} DS_UTF8, *PDS_UTF8;

/* Instance context: the facts about a volume, gathered once at attach. */
typedef struct _DS_INSTANCE_CONTEXT {
    DS_VOLUME_KIND Kind;
    DS_UTF8        VolumeName; /* NT name, e.g. \Device\HarddiskVolume9 or \Device\Mup */
    DS_UTF8        Serial;     /* storage serial number; empty for network volumes */
} DS_INSTANCE_CONTEXT, *PDS_INSTANCE_CONTEXT;

/* Stream-handle context: set on a handle once its write intent has been
 * decided, so the write path asks at most once per handle. Only the answer
 * is cached, and only for the handle's lifetime. */
typedef struct _DS_HANDLE_CONTEXT {
    BOOLEAN Denied; /* writes through this handle are refused */
} DS_HANDLE_CONTEXT, *PDS_HANDLE_CONTEXT;

typedef struct _DS_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT   ServerPort;
    /* Set in DsPortConnect and closed in DsPortDisconnect. Always passed to
     * FltSendMessage by address: the filter manager synchronises the send
     * with FltCloseClientPort through that indirection. */
    PFLT_PORT   ClientPort;
    /* The agent's process. Its own I/O is never gated: the agent opening a
     * file to inspect it must not wait on the agent. Compared, never
     * dereferenced. */
    PEPROCESS   ClientProcess;
    /* Its process id, for the WFP callout, which classifies at DISPATCH_LEVEL
     * and compares ids rather than process objects. */
    volatile ULONG ClientPid;

    volatile LONG64 NextId;

    /* Counters reported through DSMF_CMD_STATS. */
    volatile LONG64 Asked;
    volatile LONG64 Denied;
    volatile LONG64 Timeouts;
    volatile LONG64 Errors;
    volatile LONG64 NoClient;
    volatile LONG64 Skipped;
} DS_GLOBALS;

extern DS_GLOBALS g_Ds;

/* What one question to the agent is about. */
typedef struct _DS_ASK {
    PCSTR                Operation; /* "write" or "rename": internal/agent/collector vocabulary */
    PCUNICODE_STRING     Path;      /* NT path of the file */
    LONGLONG             Size;      /* bytes in the file, 0 when unknown */
    ULONG                Pid;
    PCUNICODE_STRING     Sid;       /* may be NULL or empty */
    PCUNICODE_STRING     Process;   /* NT path of the image; may be NULL */
    PDS_INSTANCE_CONTEXT Volume;
} DS_ASK, *PDS_ASK;

/* driver.c */
DRIVER_INITIALIZE DriverEntry;
NTSTATUS FLTAPI DsUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

/* instance.c */
NTSTATUS FLTAPI DsInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
NTSTATUS FLTAPI DsInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);
VOID FLTAPI DsInstanceContextCleanup(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType);

/* operations.c */
FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_POSTOP_CALLBACK_STATUS FLTAPI DsPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags);
FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS FLTAPI DsPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

/* request.c */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS DsUtf8FromUnicode(_In_opt_ PCUNICODE_STRING Source, _Out_ PDS_UTF8 Out);
_IRQL_requires_max_(APC_LEVEL)
VOID DsFreeUtf8(_Inout_ PDS_UTF8 S);

BOOLEAN DsIsAgentRequest(_In_ PFLT_CALLBACK_DATA Data);

_IRQL_requires_(PASSIVE_LEVEL)
VOID DsGetRequestor(
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING Sid,
    _Outptr_result_maybenull_ PUNICODE_STRING *Image);
_IRQL_requires_(PASSIVE_LEVEL)
VOID DsFreeRequestor(_Inout_ PUNICODE_STRING Sid, _In_opt_ PUNICODE_STRING Image);

_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsAskStrings(_In_reads_(DSVR_STR_COUNT) const dsvr_str *Strs, _In_ ULONG Pid, _In_ LONGLONG Size);
_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsAskAgent(_In_ const DS_ASK *Ask);

/* wfp/dssone_wfp.c, linked only when DSSONE_ENABLE_WFP is defined. */
#ifdef DSSONE_ENABLE_WFP
#include "..\wfp\dssone_wfp.h"
#endif

#endif /* DSSONE_MINIFILTER_H */
