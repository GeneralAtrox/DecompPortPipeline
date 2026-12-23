"""Names from the compiler's and the system's own headers, which a header tree uses but does not
define: how a text of its own can declare them."""
from __future__ import annotations

_PLAIN = {
    "INT8": "signed char", "UINT8": "unsigned char", "INT16": "short", "UINT16": "unsigned short",
    "INT32": "int", "UINT32": "unsigned int", "INT64": "__int64", "UINT64": "unsigned __int64",
    "BYTE": "unsigned char", "WORD": "unsigned short", "DWORD": "unsigned long", "BOOL": "int",
    "UINT": "unsigned int", "INT": "int", "LONG": "long", "ULONG": "unsigned long", "CHAR": "char",
    "TCHAR": "char",
    "SHORT": "short", "USHORT": "unsigned short", "UCHAR": "unsigned char", "FLOAT": "float",
    "WCHAR": "wchar_t", "VOID": "void", "HRESULT": "long", "COLORREF": "unsigned long",
    "WPARAM": "unsigned int", "LPARAM": "long", "LRESULT": "long", "HANDLE": "void*",
    "LPVOID": "void*", "LPCVOID": "const void*", "LPSTR": "char*", "LPCSTR": "const char*",
    "LPDWORD": "unsigned long*", "LPLONG": "long*", "LPBYTE": "unsigned char*",
    "D3DVALUE": "float", "D3DCOLOR": "unsigned long",
}  # fmt: skip
_HANDLES = "HWND HDC HINSTANCE HBITMAP HICON HBRUSH HPEN HFONT HMENU HKEY HRGN HGLRC HPALETTE HACCEL".split()
PLAIN = dict(_PLAIN)  # name: C type
SCALARS = {name: f"typedef {meaning} {name};" for name, meaning in _PLAIN.items()}
SCALARS |= {n: f"struct {n}__; typedef struct {n}__* {n};" for n in _HANDLES}
SCALARS["HCURSOR"] = f"{SCALARS['HICON']} typedef HICON HCURSOR;"
SCALARS["HMODULE"] = f"{SCALARS['HINSTANCE']} typedef HINSTANCE HMODULE;"
_WINDOWS = (
    "RECT POINT SIZE MSG GUID IID CLSID CRITICAL_SECTION SYSTEMTIME FILETIME LARGE_INTEGER "
    "WIN32_FIND_DATA WAVEFORMATEX WAVEFORMAT OVERLAPPED BITMAPINFO BITMAPINFOHEADER RGBQUAD "
    "PALETTEENTRY WIN32_FIND_DATAA PAINTSTRUCT TEXTMETRIC IUnknown MEMORYSTATUS LOGFONT LPRECT "
    "WAVEHDR HWAVEOUT "
    "CALLBACK WINAPI MAX_PATH"
)
_HOLDS = {
    "stdio.h": "FILE fpos_t EOF BUFSIZ", "time.h": "time_t clock_t tm", "setjmp.h": "jmp_buf",
    "stdlib.h": "_MAX_PATH _MAX_FNAME _MAX_DIR _MAX_EXT _MAX_DRIVE RAND_MAX",
    "limits.h": "CHAR_BIT INT_MAX INT_MIN UINT_MAX SHRT_MAX LONG_MAX ULONG_MAX UCHAR_MAX",
    "float.h": "FLT_MAX FLT_MIN FLT_EPSILON DBL_MAX", "stdarg.h": "va_list", "typeinfo": "type_info",
    "windows.h": _WINDOWS,
}  # fmt: skip
INCLUDES = {name: header for header, names in _HOLDS.items() for name in names.split()}
INCLUDES["TRACKMOUSEEVENT"] = "windows.h commctrl.h"
_STD = {"wstring": "string", "multimap": "map", "multiset": "set", "pair": "utility"}
_STD |= {name: name for name in "string vector list map set deque stack queue".split()}


def std_header(name: str) -> str:
    """The header of a type in `std`; `name` is what follows `std::`."""
    return _STD.get(name.partition("::")[0], "string")
