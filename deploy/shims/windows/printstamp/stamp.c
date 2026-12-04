/*
 * stamp.c -- draw the MarkPrint line onto one EMF page.
 *
 * SOURCE WRITTEN, NEVER BUILT, NEVER SIGNED, NEVER LOADED.
 *
 * Uses GDI TextOutA at the bottom margin. A production build should use
 * wide APIs and the job's actual page size; this is the minimal overlay the
 * protocol expects.
 */
#include <windows.h>

BOOL DssStampPage(HDC hdc, const char *line)
{
    TEXTMETRIC tm;
    int y;
    if (!hdc || !line || !line[0]) {
        return FALSE;
    }
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(128, 128, 128));
    if (!GetTextMetrics(hdc, &tm)) {
        return FALSE;
    }
    y = GetDeviceCaps(hdc, VERTRES) - (tm.tmHeight * 2);
    if (y < 0) {
        y = 0;
    }
    return TextOutA(hdc, tm.tmAveCharWidth * 2, y, line, (int)lstrlenA(line)) != 0;
}
