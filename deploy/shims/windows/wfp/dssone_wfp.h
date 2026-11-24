/*
 * dssone_wfp.h -- the optional WFP callout half of dssonefilter.sys.
 *
 * SKELETON. SOURCE WRITTEN, NEVER COMPILED, NEVER SIGNED, NEVER LOADED.
 * Compiled into the minifilter only with DSSONE_ENABLE_WFP
 * (msbuild ... /p:DssOneEnableWfp=true). See README.md in this directory for
 * what it does, what it deliberately does not do, and what is left.
 *
 * It lives in the minifilter's image, not a driver of its own, because it
 * asks the agent through the minifilter's filter communication port: a port
 * belongs to a filter (FltCreateCommunicationPort takes a PFLT_FILTER), so a
 * separate callout driver would need a second port, a second connection in
 * the agent and a second thing to sign. dssone_wfp.c is compiled without
 * fltKernel.h (it needs ndis.h and the WFP headers instead) and reaches the
 * port through the DsBridge* functions in ../minifilter/request.c.
 */
#ifndef DSSONE_WFP_H
#define DSSONE_WFP_H

#include "../minifilter/dsvr_frame.h"

/* Registers the callouts and filters. Failure leaves the minifilter running
 * without them. */
NTSTATUS DsWfpStart(_In_ PDRIVER_OBJECT DriverObject);
/* Removes them, completes every pended connection as PERMIT, and waits for
 * outstanding work. Safe to call when DsWfpStart failed or never ran. */
VOID DsWfpStop(VOID);

/* Bridge to the minifilter half (../minifilter/request.c). */
BOOLEAN DsBridgeAgentConnected(VOID);
ULONG DsBridgeAgentPid(VOID);
_IRQL_requires_(PASSIVE_LEVEL)
UCHAR DsBridgeAsk(_In_reads_(DSVR_STR_DEST_SERIAL + 1) const dsvr_str *Strs, _In_ ULONG Pid, _In_ LONGLONG Size);
_IRQL_requires_(PASSIVE_LEVEL)
VOID DsBridgeProcessFacts(
    _In_ HANDLE Pid,
    _Out_ PCHAR *Sid, _Out_ PULONG SidLength,
    _Out_ PCHAR *Image, _Out_ PULONG ImageLength);
VOID DsBridgeFree(_In_opt_ PVOID P);

#endif /* DSSONE_WFP_H */
