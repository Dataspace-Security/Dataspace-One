/*
 * processor.c -- DSS ONE print processor (R3).
 *
 * Plays each EMF page of a spooled job to the printer, draws the stamp line
 * over it, and reports the result to the agent over the stamp pipe. RAW jobs
 * cannot be drawn on: they are passed through unchanged and reported as not
 * stamped, so the agent never claims a watermark that is not on the paper.
 *
 * Compiled with mingw-w64 (see Makefile); not yet loaded by a spooler or
 * signed. Every failure prints the job: stamping must never stop printing.
 */
#include "dssone_printstamp.h"

#include <windows.h>
#include <winspool.h>
#include <wchar.h>
#include <stdlib.h>

/* stamp.c / ack.c */
BOOL DssStampPage(HDC hdc, const wchar_t *line);
BOOL DssAckStamp(DWORD job_id, const wchar_t *printer, const wchar_t *document,
    const wchar_t *user, const wchar_t *line, BOOL ok, const char *detail);

/* From winsplp.h; declared here so only the base SDK headers are needed. */
typedef struct _DSS_PRINTPROCESSOROPENDATA {
    PDEVMODEW pDevMode;
    LPWSTR pDatatype;
    LPWSTR pParameters;
    LPWSTR pDocumentName;
    DWORD JobId;
    LPWSTR pOutputFile;
    LPWSTR pPrinterName;
} DSS_PRINTPROCESSOROPENDATA;

#ifndef JOB_CONTROL_PAUSE
#define JOB_CONTROL_PAUSE 1
#define JOB_CONTROL_RESUME 2
#define JOB_CONTROL_CANCEL 3
#endif
#ifndef JOB_CONTROL_DELETE
#define JOB_CONTROL_DELETE 5
#endif

static const wchar_t DT_EMF[] = L"NT EMF 1.008";
static const wchar_t DT_RAW[] = L"RAW";

/* GDI's EMF spool playback (gdi32.dll, documented in winppi.h). Loaded at
 * run time so the DLL links against the standard import libraries. */
typedef HANDLE (WINAPI *PFN_GetSpool)(LPWSTR, LPDEVMODEW, LPWSTR);
typedef BOOL (WINAPI *PFN_Handle)(HANDLE);
typedef DWORD (WINAPI *PFN_PageCount)(HANDLE);
typedef HDC (WINAPI *PFN_GetDC)(HANDLE);
typedef HANDLE (WINAPI *PFN_PageHandle)(HANDLE, DWORD, LPDWORD);
typedef BOOL (WINAPI *PFN_StartDoc)(HANDLE, DOCINFOW *);
typedef BOOL (WINAPI *PFN_PlayPage)(HANDLE, HANDLE, RECT *, RECT *, RECT *);
typedef BOOL (WINAPI *PFN_EndPage)(HANDLE, DWORD);

static struct {
    PFN_GetSpool GetSpoolFileHandle;
    PFN_Handle DeleteSpoolFileHandle;
    PFN_PageCount GetPageCount;
    PFN_GetDC GetDC;
    PFN_PageHandle GetPageHandle;
    PFN_StartDoc StartDocEMF;
    PFN_Handle StartPageEMF;
    PFN_PlayPage PlayPageEMF;
    PFN_EndPage EndPageEMF;
    PFN_Handle EndDocEMF;
    BOOL ok;
} gdi;

static BOOL load_gdi(void)
{
    HMODULE m;
    if (gdi.ok) {
        return TRUE;
    }
    m = GetModuleHandleW(L"gdi32.dll");
    if (!m) {
        m = LoadLibraryW(L"gdi32.dll");
    }
    if (!m) {
        return FALSE;
    }
#define LOAD(field, name) gdi.field = (void *)GetProcAddress(m, name); if (!gdi.field) return FALSE
    LOAD(GetSpoolFileHandle, "GdiGetSpoolFileHandle");
    LOAD(DeleteSpoolFileHandle, "GdiDeleteSpoolFileHandle");
    LOAD(GetPageCount, "GdiGetPageCount");
    LOAD(GetDC, "GdiGetDC");
    LOAD(GetPageHandle, "GdiGetPageHandle");
    LOAD(StartDocEMF, "GdiStartDocEMF");
    LOAD(StartPageEMF, "GdiStartPageEMF");
    LOAD(PlayPageEMF, "GdiPlayPageEMF");
    LOAD(EndPageEMF, "GdiEndPageEMF");
    LOAD(EndDocEMF, "GdiEndDocEMF");
#undef LOAD
    gdi.ok = TRUE;
    return TRUE;
}

#define DSS_SIG 0x44535350u /* "DSSP" */

typedef struct {
    DWORD sig;
    DWORD job;
    wchar_t *printer;
    wchar_t *datatype;
    wchar_t *document;
    wchar_t *output;
    DEVMODEW *devmode;
    HANDLE hPrinter;
    HANDLE resume; /* signalled unless paused */
    volatile LONG cancelled;
} DSS_PROC;

static wchar_t *dup(const wchar_t *s)
{
    size_t n;
    wchar_t *d;
    if (!s) {
        return NULL;
    }
    n = wcslen(s) + 1;
    d = (wchar_t *)malloc(n * sizeof(wchar_t));
    if (d) {
        memcpy(d, s, n * sizeof(wchar_t));
    }
    return d;
}

static void free_proc(DSS_PROC *p)
{
    if (!p) {
        return;
    }
    if (p->hPrinter) {
        ClosePrinter(p->hPrinter);
    }
    if (p->resume) {
        CloseHandle(p->resume);
    }
    free(p->printer);
    free(p->datatype);
    free(p->document);
    free(p->output);
    free(p->devmode);
    p->sig = 0;
    free(p);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
    }
    return TRUE;
}

BOOL WINAPI EnumPrintProcessorDatatypesW(LPWSTR pName, LPWSTR pPrintProcessorName,
    DWORD Level, LPBYTE pDatatypes, DWORD cbBuf, LPDWORD pcbNeeded, LPDWORD pcReturned)
{
    const wchar_t *types[] = { DT_EMF, DT_RAW };
    DWORD need = 0, i;
    DATATYPES_INFO_1W *out = (DATATYPES_INFO_1W *)pDatatypes;
    wchar_t *strings;
    (void)pName;
    (void)pPrintProcessorName;
    if (Level != 1 || !pcbNeeded || !pcReturned) {
        SetLastError(ERROR_INVALID_LEVEL);
        return FALSE;
    }
    *pcReturned = 0;
    for (i = 0; i < 2; i++) {
        need += sizeof(DATATYPES_INFO_1W) + (DWORD)((wcslen(types[i]) + 1) * sizeof(wchar_t));
    }
    *pcbNeeded = need;
    if (!pDatatypes || cbBuf < need) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    strings = (wchar_t *)(pDatatypes + 2 * sizeof(DATATYPES_INFO_1W));
    for (i = 0; i < 2; i++) {
        size_t n = wcslen(types[i]) + 1;
        memcpy(strings, types[i], n * sizeof(wchar_t));
        out[i].pName = strings;
        strings += n;
    }
    *pcReturned = 2;
    return TRUE;
}

HANDLE WINAPI OpenPrintProcessor(LPWSTR pPrinterName, DSS_PRINTPROCESSOROPENDATA *open)
{
    DSS_PROC *p;
    if (!pPrinterName || !open || !open->pDatatype) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (_wcsicmp(open->pDatatype, DT_EMF) != 0 && _wcsicmp(open->pDatatype, DT_RAW) != 0) {
        SetLastError(ERROR_INVALID_DATATYPE);
        return NULL;
    }
    p = (DSS_PROC *)calloc(1, sizeof(*p));
    if (!p) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    p->sig = DSS_SIG;
    p->job = open->JobId;
    p->printer = dup(pPrinterName);
    p->datatype = dup(open->pDatatype);
    p->document = dup(open->pDocumentName);
    p->output = dup(open->pOutputFile);
    if (open->pDevMode) {
        DWORD n = open->pDevMode->dmSize + open->pDevMode->dmDriverExtra;
        p->devmode = (DEVMODEW *)malloc(n);
        if (p->devmode) {
            memcpy(p->devmode, open->pDevMode, n);
        }
    }
    p->resume = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (!p->printer || !p->datatype || !p->resume || !OpenPrinterW(p->printer, &p->hPrinter, NULL)) {
        free_proc(p);
        return NULL;
    }
    return (HANDLE)p;
}

static DSS_PROC *proc_of(HANDLE h)
{
    DSS_PROC *p = (DSS_PROC *)h;
    if (!p || p->sig != DSS_SIG) {
        SetLastError(ERROR_INVALID_HANDLE);
        return NULL;
    }
    return p;
}

/* The job's user and machine, for the stamp. */
static void job_owner(DSS_PROC *p, wchar_t *user, size_t ucap, wchar_t *machine, size_t mcap)
{
    DWORD need = 0;
    JOB_INFO_1W *ji;
    user[0] = machine[0] = 0;
    GetJobW(p->hPrinter, p->job, 1, NULL, 0, &need);
    if (!need) {
        return;
    }
    ji = (JOB_INFO_1W *)malloc(need);
    if (!ji) {
        return;
    }
    if (GetJobW(p->hPrinter, p->job, 1, (LPBYTE)ji, need, &need)) {
        if (ji->pUserName) {
            wcsncpy(user, ji->pUserName, ucap - 1);
            user[ucap - 1] = 0;
        }
        if (ji->pMachineName) {
            const wchar_t *m = ji->pMachineName;
            while (*m == L'\\') {
                m++;
            }
            wcsncpy(machine, m, mcap - 1);
            machine[mcap - 1] = 0;
        }
    }
    free(ji);
}

static BOOL wait_unless_cancelled(DSS_PROC *p)
{
    WaitForSingleObject(p->resume, INFINITE);
    return !p->cancelled;
}

static BOOL print_emf(DSS_PROC *p, const wchar_t *line, BOOL *all_stamped)
{
    HANDLE spool;
    HDC hdc;
    DWORD pages, i, type;
    DOCINFOW di;
    RECT r;
    BOOL ok = TRUE;

    *all_stamped = FALSE;
    if (!load_gdi()) {
        return FALSE;
    }
    spool = gdi.GetSpoolFileHandle(p->printer, p->devmode, p->document);
    if (!spool) {
        return FALSE;
    }
    hdc = gdi.GetDC(spool);
    pages = gdi.GetPageCount(spool);
    ZeroMemory(&di, sizeof di);
    di.cbSize = sizeof di;
    di.lpszDocName = p->document;
    di.lpszOutput = p->output;
    if (!hdc || !gdi.StartDocEMF(spool, &di)) {
        gdi.DeleteSpoolFileHandle(spool);
        return FALSE;
    }
    *all_stamped = pages > 0;
    for (i = 1; i <= pages && ok; i++) {
        HANDLE page;
        if (!wait_unless_cancelled(p)) {
            ok = FALSE;
            break;
        }
        page = gdi.GetPageHandle(spool, i, &type);
        if (!page || !gdi.StartPageEMF(spool)) {
            ok = FALSE;
            break;
        }
        r.left = 0;
        r.top = 0;
        r.right = GetDeviceCaps(hdc, HORZRES);
        r.bottom = GetDeviceCaps(hdc, VERTRES);
        if (!gdi.PlayPageEMF(spool, page, &r, NULL, NULL)) {
            ok = FALSE;
        }
        /* The stamp is drawn after the page, so it is on top of it. */
        if (!DssStampPage(hdc, line)) {
            *all_stamped = FALSE;
        }
        if (!gdi.EndPageEMF(spool, 0)) {
            ok = FALSE;
        }
    }
    gdi.EndDocEMF(spool);
    gdi.DeleteSpoolFileHandle(spool);
    if (!ok) {
        *all_stamped = FALSE;
    }
    return ok;
}

/* RAW is printer language the processor cannot draw on: pass it through. */
static BOOL print_raw(DSS_PROC *p)
{
    wchar_t name[512];
    HANDLE job = NULL;
    DOC_INFO_1W di;
    BYTE buf[16384];
    DWORD got, put;
    BOOL ok = TRUE;

    _snwprintf(name, 511, L"%ls, Job %lu", p->printer, (unsigned long)p->job);
    name[511] = 0;
    if (!OpenPrinterW(name, &job, NULL)) {
        return FALSE;
    }
    di.pDocName = p->document;
    di.pOutputFile = p->output;
    di.pDatatype = p->datatype;
    if (!StartDocPrinterW(p->hPrinter, 1, (LPBYTE)&di)) {
        ClosePrinter(job);
        return FALSE;
    }
    while (ok && wait_unless_cancelled(p) && ReadPrinter(job, buf, sizeof buf, &got) && got > 0) {
        ok = WritePrinter(p->hPrinter, buf, got, &put) && put == got;
    }
    EndDocPrinter(p->hPrinter);
    ClosePrinter(job);
    return ok && !p->cancelled;
}

BOOL WINAPI PrintDocumentOnPrintProcessor(HANDLE hPrintProcessor, LPWSTR pDocumentName)
{
    DSS_PROC *p = proc_of(hPrintProcessor);
    wchar_t user[256], machine[256], line[640];
    SYSTEMTIME t;
    BOOL ok, stamped = FALSE;
    (void)pDocumentName;
    if (!p) {
        return FALSE;
    }
    job_owner(p, user, 256, machine, 256);
    GetLocalTime(&t);
    _snwprintf(line, 639, L"%ls \x00B7 %ls \x00B7 %04u-%02u-%02u %02u:%02u \x00B7 job %lu",
        user[0] ? user : L"unknown user", machine[0] ? machine : L"this computer",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, (unsigned long)p->job);
    line[639] = 0;

    if (_wcsicmp(p->datatype, DT_EMF) == 0) {
        ok = print_emf(p, line, &stamped);
        DssAckStamp(p->job, p->printer, p->document, user, line, stamped,
            stamped ? "" : (ok ? "a page could not be stamped" : "EMF playback failed"));
    } else {
        ok = print_raw(p);
        DssAckStamp(p->job, p->printer, p->document, user, line, FALSE,
            "RAW job: printer language cannot be stamped");
    }
    return ok;
}

BOOL WINAPI ControlPrintProcessor(HANDLE hPrintProcessor, DWORD Command)
{
    DSS_PROC *p = proc_of(hPrintProcessor);
    if (!p) {
        return FALSE;
    }
    switch (Command) {
    case JOB_CONTROL_PAUSE:
        ResetEvent(p->resume);
        return TRUE;
    case JOB_CONTROL_RESUME:
        SetEvent(p->resume);
        return TRUE;
    case JOB_CONTROL_CANCEL:
    case JOB_CONTROL_DELETE:
        InterlockedExchange(&p->cancelled, 1);
        SetEvent(p->resume);
        return TRUE;
    }
    return FALSE;
}

BOOL WINAPI ClosePrintProcessor(HANDLE hPrintProcessor)
{
    DSS_PROC *p = proc_of(hPrintProcessor);
    if (!p) {
        return FALSE;
    }
    free_proc(p);
    return TRUE;
}

/* PRINTPROCESSOR_CAPS_1: one page per sheet, normal order, one copy. */
DWORD WINAPI GetPrintProcessorCapabilities(LPWSTR pValueName, DWORD dwAttributes,
    LPBYTE pData, DWORD nSize, LPDWORD pcbNeeded)
{
    DWORD caps[4] = { 1, 1, 1 /* NORMAL_PRINT */, 1 };
    (void)pValueName;
    (void)dwAttributes;
    if (!pcbNeeded) {
        return ERROR_INVALID_PARAMETER;
    }
    *pcbNeeded = sizeof caps;
    if (!pData || nSize < sizeof caps) {
        return ERROR_MORE_DATA;
    }
    memcpy(pData, caps, sizeof caps);
    return ERROR_SUCCESS;
}
