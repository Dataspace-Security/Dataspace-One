/*
 * processor.c -- DSS ONE print processor entry points.
 *
 * SOURCE WRITTEN, NEVER BUILT, NEVER SIGNED, NEVER LOADED.
 *
 * A real print processor must call through to the next processor / port after
 * stamping. This skeleton shows where the mark is drawn and where the ACK is
 * sent; it is not a drop-in replacement for the Windows print processor.
 */
#include "dssone_printstamp.h"

#include <windows.h>
#include <winspool.h>

/* Declared in stamp.c / ack.c. */
BOOL DssStampPage(HDC hdc, const char *line);
BOOL DssAckStamp(DWORD job_id, const char *printer, const char *document,
    const char *user, const char *line, BOOL ok, const char *detail);

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)h;
    (void)reserved;
    return reason == DLL_PROCESS_ATTACH || reason == DLL_PROCESS_DETACH ||
           reason == DLL_THREAD_ATTACH || reason == DLL_THREAD_DETACH;
}

/* The remaining PrintProcessor exports (EnumPrintProcessorDatatypes,
 * OpenPrintProcessor, PrintDocumentOnPrintProcessor, ClosePrintProcessor,
 * ControlPrintProcessor, GetPrintProcessorCapabilities) belong here once this
 * is built against the Windows SDK print-processor headers. Until then the
 * agent treats every job as unstamped. */
