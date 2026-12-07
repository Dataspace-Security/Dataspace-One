/*
 * ack.c -- write one stamp ACK to the agent named pipe.
 *
 * Strings arrive as UTF-16 from the spooler and leave as UTF-8 JSON.
 */
#include "dssone_printstamp.h"

#include <stdio.h>
#include <wchar.h>
#include <string.h>
#include <windows.h>

/* Escape a string for JSON. Out must hold at least 2*in_len+1. */
static void json_escape(char *out, size_t out_len, const char *in)
{
    size_t o = 0;
    if (!in) in = "";
    for (; *in && o + 2 < out_len; ++in) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            /* drop control chars */
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
}

static void utf8(char *out, size_t cap, const wchar_t *in)
{
    out[0] = 0;
    if (in && !WideCharToMultiByte(CP_UTF8, 0, in, -1, out, (int)cap, NULL, NULL)) {
        out[0] = 0;
    }
    out[cap - 1] = 0;
}

BOOL DssAckStamp(
    DWORD job_id,
    const wchar_t *wprinter,
    const wchar_t *wdocument,
    const wchar_t *wuser,
    const wchar_t *wline,
    BOOL ok,
    const char *detail)
{
    char printer[256], document[256], user[128], line[256];
    char ep[512], ed[512], eu[256], el[512], edet[256];
    char body[DSSONE_PRINTSTAMP_ACK_MAX];
    HANDLE pipe;
    DWORD written;
    int n;

    utf8(printer, sizeof printer, wprinter);
    utf8(document, sizeof document, wdocument);
    utf8(user, sizeof user, wuser);
    utf8(line, sizeof line, wline);

    json_escape(ep, sizeof ep, printer);
    json_escape(ed, sizeof ed, document);
    json_escape(eu, sizeof eu, user);
    json_escape(el, sizeof el, line);
    json_escape(edet, sizeof edet, detail ? detail : "");

    n = _snprintf(body, sizeof body - 1,
        "{\"v\":%d,\"job_id\":%lu,\"printer\":\"%s\",\"document\":\"%s\","
        "\"user\":\"%s\",\"line\":\"%s\",\"ok\":%s,\"detail\":\"%s\"}\n",
        DSSONE_PRINTSTAMP_ACK_VERSION,
        (unsigned long)job_id,
        ep, ed, eu, el,
        ok ? "true" : "false",
        edet);
    body[sizeof body - 1] = 0;
    if (n <= 0) {
        return FALSE;
    }

    pipe = CreateFileW(
        DSSONE_PRINTSTAMP_PIPE,
        GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    if (!WriteFile(pipe, body, (DWORD)strlen(body), &written, NULL)) {
        CloseHandle(pipe);
        return FALSE;
    }
    CloseHandle(pipe);
    return TRUE;
}
