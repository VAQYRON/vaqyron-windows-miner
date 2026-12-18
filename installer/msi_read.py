"""Read-only Windows Installer database queries. Never starts a transaction."""
import ctypes as c
from ctypes.wintypes import DWORD, LPCWSTR, LPWSTR
api=c.WinDLL('msi.dll')
P=c.POINTER(DWORD)
api.MsiOpenDatabaseW.argtypes=(LPCWSTR,LPCWSTR,P)
api.MsiDatabaseOpenViewW.argtypes=(DWORD,LPCWSTR,P)
api.MsiRecordGetStringW.argtypes=(DWORD,DWORD,LPWSTR,P)
def check(code):
    if code:
        raise OSError(code)
def query(path,sql):
    db, view, row = DWORD(), DWORD(), DWORD()
    check(api.MsiOpenDatabaseW(str(path),None,c.byref(db)))
    rows=[]
    try:
        check(api.MsiDatabaseOpenViewW(db,sql,c.byref(view)))
        check(api.MsiViewExecute(view,0))
        while True:
            code=api.MsiViewFetch(view,c.byref(row))
            if code==259:
                break
            check(code)
            try:
                fields=[]
                for i in range(1,api.MsiRecordGetFieldCount(row)+1):
                    buf=c.create_unicode_buffer(8192)
                    size=DWORD(len(buf))
                    check(api.MsiRecordGetStringW(row,i,buf,c.byref(size)))
                    fields.append(buf.value)
                rows.append(fields)
            finally:
                api.MsiCloseHandle(row)
    finally:
        if view.value:
            api.MsiViewClose(view)
            api.MsiCloseHandle(view)
        api.MsiCloseHandle(db)
    return rows
