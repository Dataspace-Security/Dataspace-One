/*
 * stamp.c -- draw the stamp line along the bottom of one page.
 *
 * Wide GDI, a small grey font sized from the device's resolution, drawn in
 * the printable area so a printer with a hardware margin still shows it.
 */
#include <windows.h>
#include <wchar.h>

BOOL DssStampPage(HDC hdc, const wchar_t *line)
{
    HFONT font, old;
    int dpi, height, x, y;
    BOOL ok;
    if (!hdc || !line || !line[0]) {
        return FALSE;
    }
    dpi = GetDeviceCaps(hdc, LOGPIXELSY);
    if (dpi <= 0) {
        dpi = 300;
    }
    height = -MulDiv(7, dpi, 72); /* 7 pt */
    font = CreateFontW(height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
    if (!font) {
        return FALSE;
    }
    old = (HFONT)SelectObject(hdc, font);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(110, 110, 110));
    SetTextAlign(hdc, TA_LEFT | TA_BOTTOM);
    x = dpi / 4;                                   /* quarter inch in */
    y = GetDeviceCaps(hdc, VERTRES) - dpi / 6;     /* just above the bottom */
    if (y < 0) {
        y = 0;
    }
    ok = TextOutW(hdc, x, y, line, (int)wcslen(line));
    SelectObject(hdc, old);
    DeleteObject(font);
    return ok;
}
