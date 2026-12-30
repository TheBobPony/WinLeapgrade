/* upgshim.dll - supplies functions that older Windows versions lack, so the
   upgrade engine and its migration plug-ins can load on XP and Windows 2000.
   Every export calls the real function when the running system has it.
   Build: see build.cmd.  No C runtime start-up; imports only what 2000 has.
   The 64-bit build serves XP x64 and exports only what that system lacks. */
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <aclapi.h>
#include <stdarg.h>
#include <intrin.h>
#ifdef _M_IX86
#define TEB_LAST_STATUS __readfsdword(0xBF4)
#else
#define TEB_LAST_STATUS __readgsdword(0x1250)
#endif

typedef LONG NTSTATUS;
typedef int (__cdecl *VSNWP)(wchar_t*, size_t, const wchar_t*, va_list);
typedef int (__cdecl *VSNP)(char*, size_t, const char*, va_list);

static HMODULE g_self;

static FARPROC Real(const char *dll, const char *fn)
{
    HMODULE h = GetModuleHandleA(dll);
    if (!h) h = LoadLibraryA(dll);
    return h ? GetProcAddress(h, fn) : NULL;
}
#define REAL(dll, fn) static FARPROC p; static LONG done; \
    if (!done) { p = Real(dll, fn); done = 1; }

/* ---- advapi32 ---------------------------------------------------------- */
LONG WINAPI s_RegDeleteKeyExW(HKEY k, LPCWSTR sub, REGSAM sam, DWORD r)
{ REAL("advapi32", "RegDeleteKeyExW")
  if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,REGSAM,DWORD))p)(k, sub, sam, r);
  return RegDeleteKeyW(k, sub); }

DWORD WINAPI s_TreeResetNamedSecurityInfoW(LPWSTR n, SE_OBJECT_TYPE t, SECURITY_INFORMATION si,
    PSID o, PSID g, PACL d, PACL s, BOOL keep, void *fn, int inv, PVOID a)
{ REAL("advapi32", "TreeResetNamedSecurityInfoW")
  if (p) return ((DWORD(WINAPI*)(LPWSTR,SE_OBJECT_TYPE,SECURITY_INFORMATION,PSID,PSID,PACL,PACL,BOOL,void*,int,PVOID))p)
                (n, t, si, o, g, d, s, keep, fn, inv, a);
  /* 2000 propagates inheritable entries to children itself */
  return SetNamedSecurityInfoW(n, t, si, o, g, d, s); }

ULONG __cdecl s_TraceMessage(ULONG64 h, ULONG f, LPCGUID g, USHORT n, ...) { return 0; }
ULONG WINAPI s_FlushTraceW(ULONG64 h, LPCWSTR n, PVOID pr) { return ERROR_NOT_SUPPORTED; }
ULONG WINAPI s_QueryTraceW(ULONG64 h, LPCWSTR n, PVOID pr) { return ERROR_NOT_SUPPORTED; }
BOOLEAN WINAPI s_EventEnabled(ULONG64 h, const void *d) { return FALSE; }
ULONG WINAPI s_EventWrite(ULONG64 h, const void *d, ULONG c, void *u) { return 0; }
NTSTATUS WINAPI s_LsaLookupNames2(HANDLE h, ULONG f, ULONG c, void *n, void **d, void **s)
{ REAL("advapi32", "LsaLookupNames2")
  if (p) return ((NTSTATUS(WINAPI*)(HANDLE,ULONG,ULONG,void*,void**,void**))p)(h, f, c, n, d, s);
  if (d) *d = NULL; if (s) *s = NULL; return (NTSTATUS)0xC0000002; }

/* ---- shlwapi ----------------------------------------------------------- */
static LONG GetVal(HKEY k, LPCWSTR sub, LPCWSTR val, DWORD fl, DWORD *type, void *data, DWORD *cb)
{
    HKEY h = k; DWORD t = 0, n = cb ? *cb : 0, want = n; LONG e;
    if (sub && *sub) { e = RegOpenKeyExW(k, sub, 0, KEY_QUERY_VALUE, &h); if (e) return e; }
    e = RegQueryValueExW(h, val, NULL, &t, data, cb ? &n : NULL);
    if (h != k) RegCloseKey(h);
    if (e) { if (cb && e == ERROR_MORE_DATA) *cb = n + sizeof(WCHAR); return e; }
    if (type) *type = t;
    if ((fl & 0xffff) != 0xffff && (fl & 0xffff)) {
        DWORD ok = 0;
        if (t == REG_SZ || t == REG_EXPAND_SZ) ok = fl & 0x2;
        else if (t == REG_NONE) ok = fl & 0x1;
        else if (t == REG_BINARY) ok = fl & 0x8;
        else if (t == REG_DWORD) ok = fl & 0x10;
        else if (t == REG_MULTI_SZ) ok = fl & 0x20;
        else if (t == REG_QWORD) ok = fl & 0x40;
        if (!ok) return ERROR_UNSUPPORTED_TYPE;
    }
    if (cb && (t == REG_SZ || t == REG_EXPAND_SZ)) {
        if (!data) n += sizeof(WCHAR);
        else if (n < 2 || ((WCHAR*)data)[n/2 - 1]) {
            if (n + 2 > want) { *cb = n + 2; return ERROR_MORE_DATA; }
            ((WCHAR*)data)[n/2] = 0; n += 2; }
    }
    if (cb) *cb = n;
    return 0;
}
LONG WINAPI s_SHRegGetValueW(HKEY k, LPCWSTR s, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *c)
{ REAL("shlwapi", "SHRegGetValueW")
  if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,LPCWSTR,DWORD,DWORD*,void*,DWORD*))p)(k, s, v, f, t, d, c);
  return GetVal(k, s, v, f, t, d, c); }

/* Imported by number (487). In Windows 2000's shlwapi that number is PathAddExtensionW, which
   takes two arguments, not four: calling it leaves the caller's stack and registers wrong. */
HRESULT WINAPI s_SHLoadIndirectString(LPCWSTR src, LPWSTR out, UINT cch, void **reserved)
{
    WCHAR raw[MAX_PATH], path[MAX_PATH]; UINT i, comma = 0, id = 0, n = 0; HMODULE m; FARPROC load;
    REAL("shlwapi", "SHLoadIndirectString")
    if (p) return ((HRESULT(WINAPI*)(LPCWSTR,LPWSTR,UINT,void**))p)(src, out, cch, reserved);
    if (!src || !out || !cch) return E_INVALIDARG;
    if (*src != '@') {                                     /* plain text: copy it */
        for (i = 0; i + 1 < cch && src[i]; i++) out[i] = src[i];
        n = src[i]; out[i] = 0;
        return n ? HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) : S_OK;
    }
    for (i = 0; src[i + 1]; i++) {                         /* @file,-id */
        if (i == MAX_PATH - 1) { *out = 0; return E_FAIL; }
        raw[i] = src[i + 1]; if (raw[i] == ',') comma = i;
    }
    raw[i] = 0; *out = 0;
    if (!comma || raw[comma + 1] != '-') return E_FAIL;
    for (i = comma + 2; raw[i] >= '0' && raw[i] <= '9'; i++) id = id * 10 + raw[i] - '0';
    raw[comma] = 0;
    i = ExpandEnvironmentStringsW(raw, path, MAX_PATH);
    if (!i || i > MAX_PATH) return E_FAIL;
    m = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!m) return HRESULT_FROM_WIN32(GetLastError());
    load = Real("user32", "LoadStringW");
    if (load) n = ((int(WINAPI*)(HINSTANCE,UINT,LPWSTR,int))load)(m, id, out, cch);
    FreeLibrary(m);
    return n ? S_OK : E_FAIL;
}
/* ---- kernel32 ---------------------------------------------------------- */
BOOL WINAPI s_IsWow64Process(HANDLE h, PBOOL b)
{ REAL("kernel32", "IsWow64Process")
  if (p) return ((BOOL(WINAPI*)(HANDLE,PBOOL))p)(h, b);
  if (b) *b = FALSE; return TRUE; }
void WINAPI s_GetNativeSystemInfo(LPSYSTEM_INFO i)
{ REAL("kernel32", "GetNativeSystemInfo")
  if (p) ((void(WINAPI*)(LPSYSTEM_INFO))p)(i); else GetSystemInfo(i); }
BOOL WINAPI s_GetVolumePathNamesForVolumeNameW(LPCWSTR v, LPWSTR b, DWORD n, PDWORD r)
{ REAL("kernel32", "GetVolumePathNamesForVolumeNameW")
  if (p) return ((BOOL(WINAPI*)(LPCWSTR,LPWSTR,DWORD,PDWORD))p)(v, b, n, r);
  SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL WINAPI s_GetModuleHandleExW(DWORD f, LPCWSTR name, HMODULE *out)
{ HMODULE m; WCHAR path[MAX_PATH]; MEMORY_BASIC_INFORMATION mi;
  REAL("kernel32", "GetModuleHandleExW")
  if (p) return ((BOOL(WINAPI*)(DWORD,LPCWSTR,HMODULE*))p)(f, name, out);
  if (f & 4) m = VirtualQuery(name, &mi, sizeof mi) ? (HMODULE)mi.AllocationBase : NULL;
  else m = GetModuleHandleW(name);
  if (out) *out = m;
  if (!m) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
  if (!(f & 2) && GetModuleFileNameW(m, path, MAX_PATH)) LoadLibraryW(path);
  return TRUE; }
BOOL WINAPI s_GetSystemTimes(void *a, void *b, void *c)
{ REAL("kernel32", "GetSystemTimes")
  if (p) return ((BOOL(WINAPI*)(void*,void*,void*))p)(a, b, c);
  SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL WINAPI s_HeapSetInformation(HANDLE h, int c, PVOID i, SIZE_T n)
{ REAL("kernel32", "HeapSetInformation")
  if (p) return ((BOOL(WINAPI*)(HANDLE,int,PVOID,SIZE_T))p)(h, c, i, n); return TRUE; }
LANGID WINAPI s_SetThreadUILanguage(LANGID l)
{ REAL("kernel32", "SetThreadUILanguage")
  if (p) return ((LANGID(WINAPI*)(LANGID))p)(l); return l; }

/* ---- Media Foundation -------------------------------------------------- */
void * WINAPI s_MFHeapAlloc(SIZE_T n, ULONG f, char *file, int line, int eat)
{ return HeapAlloc(GetProcessHeap(), f & HEAP_ZERO_MEMORY, n); }
void WINAPI s_MFHeapFree(void *m) { if (m) HeapFree(GetProcessHeap(), 0, m); }
HRESULT WINAPI s_MFGetSupportedSchemes(void *pv) { return E_NOTIMPL; }

/* ---- msvcrt ------------------------------------------------------------ */
#define EINVAL_ 22
#define ERANGE_ 34
int __cdecl s_memcpy_s(void *d, size_t dn, const void *s, size_t n)
{ size_t i; if (!n) return 0; if (!d) return EINVAL_;
  if (!s || dn < n) { for (i = 0; i < dn; i++) ((volatile char*)d)[i] = 0; return s ? ERANGE_ : EINVAL_; }
  __movsb((unsigned char*)d, (const unsigned char*)s, n); return 0; }
int __cdecl s_memmove_s(void *d, size_t dn, const void *s, size_t n)
{ unsigned char *a = d; const unsigned char *b = s; if (!n) return 0; if (!d || !s) return EINVAL_; if (dn < n) return ERANGE_;
  if (a <= b || a >= b + n) while (n--) { *(volatile unsigned char*)a = *b; a++; b++; }
  else while (n--) ((volatile unsigned char*)a)[n] = b[n];
  return 0; }
#define STRFUNCS(T, cat, cpy, ncpy) \
int __cdecl cpy(T *d, size_t n, const T *s) { size_t i; if (!d || !n) return EINVAL_; if (!s) { *d = 0; return EINVAL_; } \
  for (i = 0; i < n; i++) if (!(d[i] = s[i])) return 0; *d = 0; return ERANGE_; } \
int __cdecl cat(T *d, size_t n, const T *s) { size_t i = 0; int e; if (!d || !n) return EINVAL_; while (i < n && d[i]) i++; \
  if (i == n) { *d = 0; return EINVAL_; } e = cpy(d + i, n - i, s); if (e) *d = 0; return e; } \
int __cdecl ncpy(T *d, size_t n, const T *s, size_t c) { size_t i; if (!d || !n) return EINVAL_; if (!c) { *d = 0; return 0; } \
  if (!s) { *d = 0; return EINVAL_; } for (i = 0; i < n; i++) { if (i == c) { d[i] = 0; return 0; } if (!(d[i] = s[i])) return 0; } \
  if (c == (size_t)-1) { d[n-1] = 0; return 80; } *d = 0; return ERANGE_; }
STRFUNCS(char, s_strcat_s, s_strcpy_s, s_strncpy_s)
STRFUNCS(wchar_t, s_wcscat_s, s_wcscpy_s, s_wcsncpy_s)

int __cdecl s__vscwprintf(const wchar_t *f, va_list a)
{ size_t n = 512; int r; wchar_t *b; VSNWP pr = (VSNWP)Real("msvcrt", "_vsnwprintf");
  for (; n < 0x1000000; n *= 2) { b = HeapAlloc(GetProcessHeap(), 0, n * 2); if (!b) return -1;
    r = pr(b, n, f, a); HeapFree(GetProcessHeap(), 0, b); if (r >= 0) return r; } return -1; }
int __cdecl s__vscprintf(const char *f, va_list a)
{ size_t n = 512; int r; char *b; VSNP pr = (VSNP)Real("msvcrt", "_vsnprintf");
  for (; n < 0x1000000; n *= 2) { b = HeapAlloc(GetProcessHeap(), 0, n); if (!b) return -1;
    r = pr(b, n, f, a); HeapFree(GetProcessHeap(), 0, b); if (r >= 0) return r; } return -1; }
unsigned __int64 __cdecl s__wcstoui64(const wchar_t *s, wchar_t **end, int base)
{ const wchar_t *q = s; unsigned __int64 v = 0; int neg = 0, any = 0, d;
  while (*q == ' ' || (*q >= 9 && *q <= 13)) q++;
  if (*q == '-') { neg = 1; q++; } else if (*q == '+') q++;
  if ((base == 0 || base == 16) && q[0] == '0' && (q[1] | 32) == 'x') { q += 2; base = 16; }
  else if (base == 0) base = *q == '0' ? 8 : 10;
  for (;; q++) { if (*q >= '0' && *q <= '9') d = *q - '0'; else if ((*q | 32) >= 'a' && (*q | 32) <= 'z') d = (*q | 32) - 'a' + 10; else break;
    if (d >= base) break; v = v * (unsigned)base + d; any = 1; }
  if (end) *end = (wchar_t*)(any ? q : s); return neg ? (unsigned __int64)-(__int64)v : v; }
int __cdecl s__resetstkoflw(void)
{ REAL("msvcrt", "_resetstkoflw") if (p) return ((int(__cdecl*)(void))p)(); return 0; }

/* ---- _except_handler4_common ------------------------------------------- */
#ifdef _M_IX86
typedef struct { DWORD enclosing; void *filter; void *handler; } SCOPE;
typedef struct { DWORD gsOff, gsXor, ehOff, ehXor; SCOPE rec[1]; } SCOPES;
typedef struct { void *next, *handler; DWORD table; DWORD level; } FRAME4; /* ebp = frame + 16 */

static int __stdcall CallFilter(void *fn, EXCEPTION_POINTERS *ep, void *ebpv)
{ int r; __asm { push ebx
                 push esi
                 push edi
                 push ebp
                 mov eax, fn
                 mov ebp, ebpv
                 call eax
                 pop ebp
                 pop edi
                 pop esi
                 pop ebx
                 mov r, eax } return r; }
static void __stdcall Unwind4(FRAME4 *f, SCOPES *t, DWORD stop)
{ while (f->level != (DWORD)-2 && f->level != stop) {
      SCOPE *s = &t->rec[f->level]; f->level = s->enclosing;
      if (!s->filter) CallFilter(s->handler, NULL, (char*)f + 16); } }
static void __stdcall GlobalUnwind(FRAME4 *f, EXCEPTION_RECORD *r)
{ __asm { push ebx
          push esi
          push edi
          push 0
          push r
          push offset done
          push f
          call dword ptr [RtlUnwind]
      done:
          pop edi
          pop esi
          pop ebx } }
int __cdecl s__except_handler4_common(ULONG *cookie, void (__fastcall *check)(ULONG), EXCEPTION_RECORD *r,
                                      FRAME4 *f, CONTEXT *c, void *disp)
{ SCOPES *t = (SCOPES*)(f->table ^ *cookie); DWORD lv; EXCEPTION_POINTERS ep; char *b = (char*)f + 16;
  if (r->ExceptionFlags & 6) { Unwind4(f, t, (DWORD)-2); return 1; }
  ep.ExceptionRecord = r; ep.ContextRecord = c; *(EXCEPTION_POINTERS**)(b - 0x14) = &ep;
  for (lv = f->level; lv != (DWORD)-2; lv = t->rec[lv].enclosing) {
      SCOPE *s = &t->rec[lv]; int v; void *h;
      if (!s->filter) continue;
      v = CallFilter(s->filter, &ep, b);
      if (v < 0) return 0;
      if (v > 0) { GlobalUnwind(f, r); Unwind4(f, t, lv); f->level = s->enclosing; h = s->handler;
          __asm { mov eax, h
                  mov ebp, b
                  jmp eax } } }
  return 1; }

#endif

/* ---- more advapi32 / kernel32 / rpcrt4 (Windows 2000) ------------------ */
LONG WINAPI s_RegGetValueW(HKEY k, LPCWSTR s, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *c)
{ REAL("advapi32", "RegGetValueW")
  if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,LPCWSTR,DWORD,DWORD*,void*,DWORD*))p)(k, s, v, f, t, d, c);
  return GetVal(k, s, v, f, t, d, c); }
/* These live in kernel32 on XP and later, in lz32 on 2000 */
INT WINAPI s_LZCreateFileW(LPWSTR n, DWORD a, WORD sh, DWORD cr, LPWSTR out)
{ static FARPROC p; if (!p) p = Real("kernel32", "LZCreateFileW"); if (!p) p = Real("lz32", "LZCreateFileW");
  return p ? ((INT(WINAPI*)(LPWSTR,DWORD,WORD,DWORD,LPWSTR))p)(n, a, sh, cr, out) : -1; }
LONG WINAPI s_LZCopy(INT a, INT b)
{ static FARPROC p; if (!p) p = Real("kernel32", "LZCopy"); if (!p) p = Real("lz32", "LZCopy");
  return p ? ((LONG(WINAPI*)(INT,INT))p)(a, b) : -1; }
void WINAPI s_LZCloseFile(INT a)
{ static FARPROC p; if (!p) p = Real("kernel32", "LZCloseFile"); if (!p) p = Real("lz32", "LZCloseFile");
  if (p) ((void(WINAPI*)(INT))p)(a); }
BOOL WINAPI s_TzSpecificLocalTimeToSystemTime(LPTIME_ZONE_INFORMATION z, LPSYSTEMTIME l, LPSYSTEMTIME u)
{ FILETIME want, ft; ULARGE_INTEGER w, g, b; SYSTEMTIME back; int i;
  REAL("kernel32", "TzSpecificLocalTimeToSystemTime")
  if (p) return ((BOOL(WINAPI*)(LPTIME_ZONE_INFORMATION,LPSYSTEMTIME,LPSYSTEMTIME))p)(z, l, u);
  if (!SystemTimeToFileTime(l, &want)) return FALSE;
  w.LowPart = want.dwLowDateTime; w.HighPart = want.dwHighDateTime; g = w;
  for (i = 0; i < 3; i++) {        /* correct the guess by the error seen going back */
      ft.dwLowDateTime = g.LowPart; ft.dwHighDateTime = g.HighPart;
      if (!FileTimeToSystemTime(&ft, u) || !SystemTimeToTzSpecificLocalTime(z, u, &back)
          || !SystemTimeToFileTime(&back, &ft)) return FALSE;
      b.LowPart = ft.dwLowDateTime; b.HighPart = ft.dwHighDateTime;
      if (b.QuadPart == w.QuadPart) break;
      g.QuadPart += w.QuadPart - b.QuadPart; }
  return TRUE; }
int WINAPI s_I_RpcExceptionFilter(ULONG code)
{ REAL("rpcrt4", "I_RpcExceptionFilter") if (p) return ((int(WINAPI*)(ULONG))p)(code);
  switch (code) { case 0xC0000005: case 0x80000003: case 0xC000001D: case 0xC0000096:
                  case 0xC00000FD: case 0x80000002: case 0xC0000006: return 0; } return 1; }

/* ---- setupapi ---------------------------------------------------------- */
static CRITICAL_SECTION g_cs; static WCHAR *g_names, g_path[MAX_PATH]; static FILETIME g_time;
static BOOL InfPath(void *inf, WCHAR *path)
{ BOOL ok = FALSE; DWORD n = 0; void *b;
  FARPROC gi = Real("setupapi", "SetupGetInfInformationW"), qi = Real("setupapi", "SetupQueryInfFileInformationW");
  typedef BOOL (WINAPI *GI)(LPCVOID, DWORD, void*, DWORD, PDWORD); typedef BOOL (WINAPI *QI)(void*, UINT, PWSTR, DWORD, PDWORD);
  if (!gi || !qi) return FALSE;
  ((GI)gi)(inf, 1 /* INFINFO_INF_SPEC_IS_HINF */, NULL, 0, &n); if (!n) return FALSE;
  b = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); if (!b) return FALSE;
  if (((GI)gi)(inf, 1, b, n, &n)) ok = ((QI)qi)(b, 0, path, MAX_PATH, NULL);
  HeapFree(GetProcessHeap(), 0, b); return ok; }
BOOL WINAPI s_SetupEnumInfSectionsW(void *inf, UINT idx, PWSTR buf, UINT size, UINT *need)
{ WCHAR path[MAX_PATH], *q; UINT n; BOOL ok = FALSE; WIN32_FILE_ATTRIBUTE_DATA fa; DWORD err = ERROR_NO_MORE_ITEMS;
  REAL("setupapi", "SetupEnumInfSectionsW")
  if (p) return ((BOOL(WINAPI*)(void*,UINT,PWSTR,UINT,UINT*))p)(inf, idx, buf, size, need);
  if (!InfPath(inf, path) || !GetFileAttributesExW(path, GetFileExInfoStandard, &fa)) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
  EnterCriticalSection(&g_cs);
  if (!g_names || lstrcmpiW(path, g_path) || CompareFileTime(&fa.ftLastWriteTime, &g_time)) {
      DWORD cap = 65536, got; if (g_names) HeapFree(GetProcessHeap(), 0, g_names); g_names = NULL;
      for (; cap <= 1048576; cap *= 2) {
          g_names = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * 2); if (!g_names) break;
          got = GetPrivateProfileSectionNamesW(g_names, cap, path); if (got < cap - 2) break;
          if (cap < 1048576) { HeapFree(GetProcessHeap(), 0, g_names); g_names = NULL; } }
      lstrcpynW(g_path, path, MAX_PATH); g_time = fa.ftLastWriteTime; }
  if (g_names) { for (q = g_names; *q && idx; idx--) q += lstrlenW(q) + 1;
      if (*q) { n = lstrlenW(q) + 1; if (need) *need = n; ok = TRUE;
          if (buf) { if (size < n) { ok = FALSE; err = ERROR_INSUFFICIENT_BUFFER; } else lstrcpyW(buf, q); } } }
  else err = ERROR_NOT_ENOUGH_MEMORY;
  LeaveCriticalSection(&g_cs);
  if (!ok) SetLastError(err); return ok; }
BOOL WINAPI s_SetupVerifyInfFileW(LPCWSTR n, void *alt, void *info)
{ REAL("setupapi", "SetupVerifyInfFileW")
  if (p) return ((BOOL(WINAPI*)(LPCWSTR,void*,void*))p)(n, alt, info);
  SetLastError(0xE000022F /* ERROR_NO_CATALOG_FOR_OEM_INF */); return FALSE; }

/* ---- DLLs or network functions 2000 does not have ---------------------- */
HRESULT WINAPI s_DebugCreate(const void *iid, void **out)
{ REAL("dbgeng", "DebugCreate") if (p) return ((HRESULT(WINAPI*)(const void*,void**))p)(iid, out);
  if (out) *out = NULL; return E_NOTIMPL; }
HRESULT WINAPI s_WMCreateEditor(void **out)
{ REAL("wmvcore", "WMCreateEditor") if (p) return ((HRESULT(WINAPI*)(void**))p)(out);
  if (out) *out = NULL; return E_NOTIMPL; }
DWORD WINAPI s_CredUIParseUserNameW(LPCWSTR in, WCHAR *user, ULONG un, WCHAR *dom, ULONG dn)
{ LPCWSTR q; REAL("credui", "CredUIParseUserNameW")
  if (p) return ((DWORD(WINAPI*)(LPCWSTR,WCHAR*,ULONG,WCHAR*,ULONG))p)(in, user, un, dom, dn);
  if (!in || !user || !dom || !un || !dn) return ERROR_INVALID_PARAMETER;
  for (q = in; *q && *q != '\\'; q++) ;
  if (*q) { if ((ULONG)(q - in) >= dn || (ULONG)lstrlenW(q + 1) >= un) return ERROR_INSUFFICIENT_BUFFER;
            lstrcpynW(dom, in, (int)(q - in) + 1); lstrcpyW(user, q + 1); return 0; }
  if ((ULONG)lstrlenW(in) >= un) return ERROR_INSUFFICIENT_BUFFER; *dom = 0; lstrcpyW(user, in); return 0; }
int WINAPI s_GetAddrInfoW(LPCWSTR n, LPCWSTR s, const void *h, void **r)
{ REAL("ws2_32", "GetAddrInfoW") if (p) return ((int(WINAPI*)(LPCWSTR,LPCWSTR,const void*,void**))p)(n, s, h, r);
  if (r) *r = NULL; return 11001; }
void WINAPI s_FreeAddrInfoW(void *a) { REAL("ws2_32", "FreeAddrInfoW") if (p) ((void(WINAPI*)(void*))p)(a); }
int WINAPI s_GetNameInfoW(const void *a, int al, PWCHAR n, DWORD nl, PWCHAR s, DWORD sl, INT f)
{ REAL("ws2_32", "GetNameInfoW") if (p) return ((int(WINAPI*)(const void*,int,PWCHAR,DWORD,PWCHAR,DWORD,INT))p)(a, al, n, nl, s, sl, f);
  return 11001; }
ULONG WINAPI s_GetAdaptersAddresses(ULONG fam, ULONG f, void *r, void *a, PULONG n)
{ REAL("iphlpapi", "GetAdaptersAddresses") if (p) return ((ULONG(WINAPI*)(ULONG,ULONG,void*,void*,PULONG))p)(fam, f, r, a, n);
  return ERROR_NO_DATA; }

/* ---- ntdll ------------------------------------------------------------- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { PUCHAR Buffer, StaticBuffer; SIZE_T Size, StaticSize, Reserved; PVOID Reserved2; } RBUF;
typedef struct { USTR String; RBUF Byte; } USTRBUF;
WCHAR WINAPI s_RtlDowncaseUnicodeChar(WCHAR c)
{ WCHAR o = c; REAL("ntdll", "RtlDowncaseUnicodeChar") if (p) return ((WCHAR(WINAPI*)(WCHAR))p)(c);
  LCMapStringW(0x409, LCMAP_LOWERCASE, &c, 1, &o, 1); return o; }
ULONG __cdecl s_DbgPrintEx(ULONG id, ULONG lv, const char *f, ...) { return 0; }
ULONG WINAPI s_RtlNtStatusToDosErrorNoTeb(NTSTATUS s)
{ static FARPROC p; if (!p) p = Real("ntdll", "RtlNtStatusToDosErrorNoTeb"); if (!p) p = Real("ntdll", "RtlNtStatusToDosError");
  return ((ULONG(WINAPI*)(NTSTATUS))p)(s); }
NTSTATUS WINAPI s_RtlGetLastNtStatus(void)
{ REAL("ntdll", "RtlGetLastNtStatus") if (p) return ((NTSTATUS(WINAPI*)(void))p)();
  return (NTSTATUS)TEB_LAST_STATUS; }
ULONG WINAPI s_RtlRandomEx(PULONG seed)
{ static FARPROC p; if (!p) p = Real("ntdll", "RtlRandomEx"); if (!p) p = Real("ntdll", "RtlRandom");
  return ((ULONG(WINAPI*)(PULONG))p)(seed); }
NTSTATUS WINAPI s_RtlInitUnicodeStringEx(USTR *d, PCWSTR s)
{ int n = s ? lstrlenW(s) * 2 : 0; if (n > 0xFFFC) return (NTSTATUS)0xC0000106;
  d->Buffer = (PWSTR)s; d->Length = (USHORT)n; d->MaximumLength = (USHORT)(s ? n + 2 : 0); return 0; }
NTSTATUS WINAPI s_NtQuerySystemEnvironmentValueEx(void *n, void *g, void *v, PULONG l, PULONG a)
{ REAL("ntdll", "NtQuerySystemEnvironmentValueEx") if (p) return ((NTSTATUS(WINAPI*)(void*,void*,void*,PULONG,PULONG))p)(n, g, v, l, a);
  return (NTSTATUS)0xC0000002; }
NTSTATUS WINAPI s_RtlpEnsureBufferSize(ULONG f, RBUF *b, SIZE_T n)
{ PUCHAR m; REAL("ntdll", "RtlpEnsureBufferSize") if (p) return ((NTSTATUS(WINAPI*)(ULONG,RBUF*,SIZE_T))p)(f, b, n);
  if ((f & ~1u) || !b) return (NTSTATUS)0xC000000D;
  if (n <= b->Size) return 0;
  if (b->Buffer == b->StaticBuffer && n <= b->StaticSize) { b->Size = n; return 0; }
  m = HeapAlloc(GetProcessHeap(), 0, n); if (!m) return (NTSTATUS)0xC0000017;
  if (!(f & 1) && b->Buffer) __movsb(m, b->Buffer, b->Size);
  if (b->Buffer && b->Buffer != b->StaticBuffer) HeapFree(GetProcessHeap(), 0, b->Buffer);
  b->Buffer = m; b->Size = n; return 0; }
NTSTATUS WINAPI s_RtlNtPathNameToDosPathName(ULONG f, USTRBUF *b, PULONG disp, PWSTR *part)
{ WCHAR *w = b->String.Buffer; ULONG n = b->String.Length / 2, cut = 0, kind = 1, i;
  REAL("ntdll", "RtlNtPathNameToDosPathName")
  if (p) return ((NTSTATUS(WINAPI*)(ULONG,USTRBUF*,PULONG,PWSTR*))p)(f, b, disp, part);
  if (n >= 4 && w[0] == '\\' && w[1] == '?' && w[2] == '?' && w[3] == '\\') {
      if (n >= 8 && (w[4] | 32) == 'u' && (w[5] | 32) == 'n' && (w[6] | 32) == 'c' && w[7] == '\\') { cut = 6; kind = 2; }
      else { cut = 4; kind = 3; } }
  else if (n >= 2 && (w[1] == ':' || (w[0] == '\\' && w[1] == '\\'))) kind = 4;
  if (cut) { for (i = cut; i < n; i++) w[i - cut] = w[i]; n -= cut; w[n] = 0;
             if (kind == 2) w[0] = '\\'; b->String.Length = (USHORT)(n * 2); }
  if (disp) *disp = kind;
  if (part) *part = NULL;
  return 0; }

/* ---- more msvcrt ------------------------------------------------------- */
double __cdecl s__wtof(const wchar_t *s)
{ static FARPROC p; if (!p) p = Real("msvcrt", "wcstod"); return ((double(__cdecl*)(const wchar_t*,wchar_t**))p)(s, NULL); }
const unsigned short * __cdecl s___pctype_func(void)
{ REAL("msvcrt", "__pctype_func") if (p) return ((const unsigned short*(__cdecl*)(void))p)();
  return *(const unsigned short**)Real("msvcrt", "_pctype"); }
unsigned int __cdecl s____lc_codepage_func(void)
{ REAL("msvcrt", "___lc_codepage_func") if (p) return ((unsigned(__cdecl*)(void))p)();
  return *(unsigned*)Real("msvcrt", "__lc_codepage"); }
LCID * __cdecl s____lc_handle_func(void)
{ REAL("msvcrt", "___lc_handle_func") if (p) return ((LCID*(__cdecl*)(void))p)(); return (LCID*)Real("msvcrt", "__lc_handle"); }
int __cdecl s____mb_cur_max_func(void)
{ REAL("msvcrt", "___mb_cur_max_func") if (p) return ((int(__cdecl*)(void))p)(); return *(int*)Real("msvcrt", "__mb_cur_max"); }
int __cdecl s___crtGetStringTypeW(DWORD t, LPCWSTR s, int n, LPWORD o, int cp, int lc)
{ REAL("msvcrt", "__crtGetStringTypeW") if (p) return ((int(__cdecl*)(DWORD,LPCWSTR,int,LPWORD,int,int))p)(t, s, n, o, cp, lc);
  return GetStringTypeW(t, s, n, o); }
int __cdecl s___crtLCMapStringW(LCID l, DWORD f, LPCWSTR s, int n, LPWSTR d, int dn, int cp)
{ int i; REAL("msvcrt", "__crtLCMapStringW") if (p) return ((int(__cdecl*)(LCID,DWORD,LPCWSTR,int,LPWSTR,int,int))p)(l, f, s, n, d, dn, cp);
  if (n > 0) { for (i = 0; i < n && s[i]; i++) ; if (i < n) n = i + 1; }
  return LCMapStringW(l, f, s, n, d, dn); }
wchar_t * __cdecl s___wcserror(const wchar_t *m) { static wchar_t none[1]; REAL("msvcrt", "__wcserror")
  if (p) return ((wchar_t*(__cdecl*)(const wchar_t*))p)(m); return none; }

/* The true version, from shared system memory: Windows 2000's own compatibility layer
   can make GetVersion report something else to setup programs. */
static BOOL IsWin2000(void) { return *(volatile DWORD *)0x7FFE026C == 5 && *(volatile DWORD *)0x7FFE0270 == 0; }

/* Setup opens \\?\GLOBALROOT\Device\... paths. Windows 2000 has no GLOBALROOT name, so
   provide one: a link in memory that disappears when the last setup process closes it. */
static void AddGlobalRoot(void)
{
    typedef struct { USHORT len, max; const wchar_t *s; } US;
    struct { ULONG size; HANDLE root; US *name; ULONG attr; void *sd, *qos; } oa;
    US name = { 28, 30, L"\\??\\GLOBALROOT" }, target = { 2, 4, L"\\" };
    HMODULE nt = GetModuleHandleA("ntdll.dll"); FARPROC make, open; HANDLE link;

    if (!IsWin2000()) return;                       /* 5.0 only */
    make = GetProcAddress(nt, "NtCreateSymbolicLinkObject"); open = GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    if (!make || !open) return;
    oa.size = sizeof oa; oa.root = NULL; oa.name = &name; oa.attr = 0x40; oa.sd = oa.qos = NULL;
    if (((LONG(NTAPI *)(HANDLE *, ULONG, void *, US *))make)(&link, 0xF0001, &oa, &target) < 0)
        ((LONG(NTAPI *)(HANDLE *, ULONG, void *))open)(&link, 1, &oa);   /* another process made it: keep it alive */
}
BOOL WINAPI DllEntry(HINSTANCE h, DWORD r, LPVOID x)
{ if (r == DLL_PROCESS_ATTACH) { g_self = h; InitializeCriticalSection(&g_cs); AddGlobalRoot(); } return TRUE; }

/* Windows 2000 lacks two disk queries that Windows 7 setup relies on. */
BOOL WINAPI s_DeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD nin, LPVOID out, DWORD nout, LPDWORD got, LPOVERLAPPED ov)
{
    struct { LARGE_INTEGER start, length; DWORD hidden, number; BYTE type, boot, recognized, rewrite; } pi;
    DWORD e, n = 0;
    if (DeviceIoControl(h, code, in, nin, out, nout, got, ov)) return TRUE;
    e = GetLastError();
    if (ov || (e != ERROR_INVALID_FUNCTION && e != ERROR_NOT_SUPPORTED) || (code != 0x560028 && code != 0x7405C)) { SetLastError(e); return FALSE; }
    if (code == 0x7405C && nout < 8) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    /* IOCTL_DISK_GET_PARTITION_INFO; type 0x42 is a dynamic-disk volume */
    if (!DeviceIoControl(h, 0x74004, NULL, 0, &pi, sizeof pi, &n, NULL) || (code == 0x560028 && pi.type == 0x42)) { SetLastError(e); return FALSE; }
    if (code == 0x7405C) { *(LARGE_INTEGER *)out = pi.length; n = 8; } else n = 0;   /* GET_LENGTH_INFO : VOLUME_IS_PARTITION */
    if (got) *got = n;
    SetLastError(0);
    return TRUE;
}

/* Object name queries: Windows 2000 does not report the size it needs when the buffer is
   too small, and Windows 7 setup depends on that. Ask with a large buffer instead. */
LONG WINAPI s_NtQueryObject(HANDLE h, ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    typedef struct { USHORT len, max; wchar_t *s; } US;
    US *t, *u = buf; ULONG need, got = 0, i; LONG st;
    REAL("ntdll", "NtQueryObject")
    if (!p) return 0xC0000002;
    if (cls != 1 || !IsWin2000()) return ((LONG(NTAPI *)(HANDLE, ULONG, void *, ULONG, ULONG *))p)(h, cls, buf, len, ret);
    t = HeapAlloc(GetProcessHeap(), 0, 0x4000);
    if (!t) return 0xC0000017;
    st = ((LONG(NTAPI *)(HANDLE, ULONG, void *, ULONG, ULONG *))p)(h, 1, t, 0x4000, &got);
    if (st >= 0) {
        need = sizeof *t + (t->s ? t->len + 2 : 0);
        if (ret) *ret = need;
        if (len < need) st = 0xC0000004;
        else {
            u->len = t->len; u->max = (USHORT)(t->s ? t->len + 2 : 0); u->s = t->s ? (wchar_t *)(u + 1) : NULL;
            for (i = 0; t->s && i < t->len / 2u; i++) u->s[i] = t->s[i];
            if (t->s) u->s[i] = 0;
        }
    }
    HeapFree(GetProcessHeap(), 0, t);
    return st;
}

/* Windows 7's identity step also rewrites file permissions, which needs NTFS 3.1. Windows
   2000 volumes are 3.0 and stay so. On those, ask only for the registry part; the files
   of a fresh Windows image do not refer to the image's own identity anyway. */
static BOOL OldNtfs(void)
{
    WCHAR path[MAX_PATH], dev[8] = L"\\\\.\\?:"; HANDLE h; DWORD got = 0; BOOL old = FALSE;
    struct { BYTE basic[96]; ULONG size; USHORT major, minor; BYTE more[32]; } v;
    if (!GetModuleFileNameW(g_self, path, MAX_PATH)) return FALSE;
    dev[4] = path[0] == '\\' ? path[4] : path[0];
    /* with less than read access the request never reaches the file system */
    h = CreateFileW(dev, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    v.size = 0;
    if (DeviceIoControl(h, 0x90064, NULL, 0, &v, sizeof v, &got, NULL) && got >= 104 && v.size >= 8)
        old = v.major < 3 || (v.major == 3 && v.minor < 1);
    CloseHandle(h);
    return old;
}

LONG WINAPI s_NtSetValueKey(HANDLE key, void *name, ULONG title, ULONG type, void *data, ULONG size)
{
    static const WCHAR want[] = L"OperationFlags";
    typedef struct { USHORT len, max; wchar_t *s; } US;
    US *n = name; ULONG i, flags;
    REAL("ntdll", "NtSetValueKey")
    if (!p) return 0xC0000002;
    /* setup counts the closing zero in the name's length; the registry ignores it */
    if (n && data && type == REG_DWORD && size == 4 && (n->len == sizeof want || n->len == sizeof want - 2)) {
        for (i = 0; i < n->len / 2u && n->s[i] == want[i]; i++) ;
        if (i == n->len / 2u && OldNtfs()) {
            flags = *(ULONG *)data & ~0x4000u;               /* 0x4000: process volumes */
            return ((LONG(NTAPI *)(HANDLE, void *, ULONG, ULONG, void *, ULONG))p)(key, name, title, type, &flags, 4);
        }
    }
    return ((LONG(NTAPI *)(HANDLE, void *, ULONG, ULONG, void *, ULONG))p)(key, name, title, type, data, size);
}

/* ---- setupapi ---------------------------------------------------------- */
/* Setup asks for "the driver installed on this device" with DI_FLAGSEX_INSTALLEDDRIVER, which
   arrived with XP. Windows 2000 refuses it, so find that driver from what the device's driver
   key records: search only the INF it names, then hand out the one entry that matches. */
#define INSTALLEDDRIVER 0x04000000
typedef struct { DWORD cb, flags, flagsex; HWND wnd; void *handler, *context, *queue; ULONG_PTR cls; DWORD res; WCHAR path[MAX_PATH]; } DIPARAMS;
typedef struct { DWORD cb; GUID cls; DWORD inst; ULONG_PTR res; } DIDEV;
typedef struct { DWORD cb, type; ULONG_PTR res; WCHAR desc[256], mfg[256], provider[256]; } DIDRV;
typedef struct { DWORD cb; FILETIME date; DWORD off, len; ULONG_PTR res; WCHAR section[256], inf[MAX_PATH], desc[256], id[1]; } DIDETAIL;
typedef struct { void *set; DWORD inst, known; WCHAR section[256], desc[256], provider[256]; } INSTALLED;
static INSTALLED *g_dev[16]; static DWORD g_devnext;

static INSTALLED *FindInstalled(void *set, DIDEV *dev, BOOL forget)
{
    INSTALLED *r = NULL; int i;
    if (!dev) return NULL;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < 16; i++) if (g_dev[i] && g_dev[i]->set == set && g_dev[i]->inst == dev->inst) { r = g_dev[i]; if (forget) r->set = NULL; }
    LeaveCriticalSection(&g_cs);
    return r;
}
static BOOL DevValue(HKEY k, LPCWSTR name, WCHAR *out)
{
    DWORD type, cb = 255 * sizeof(WCHAR);
    out[0] = 0;
    if (RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb) || type != REG_SZ) { out[0] = 0; return FALSE; }
    out[cb / sizeof(WCHAR)] = 0;
    return out[0] != 0;
}
BOOL WINAPI s_SetupDiSetDeviceInstallParamsW(void *set, DIDEV *dev, DIPARAMS *in)
{
    DIPARAMS q; INSTALLED *r; HKEY k; WCHAR inf[256]; DWORD e; UINT i, n; FARPROC open; BOOL ok;
    REAL("setupapi", "SetupDiSetDeviceInstallParamsW")
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
#ifndef FORCE_EMULATION
    if (((BOOL(WINAPI*)(void*,void*,void*))p)(set, dev, in)) { e = GetLastError(); FindInstalled(set, dev, TRUE); SetLastError(e); return TRUE; }
    e = GetLastError();
    if (e != ERROR_INVALID_FLAGS || !dev || in->cb != sizeof q || !(in->flagsex & INSTALLEDDRIVER)) { SetLastError(e); return FALSE; }
#else
    if (!dev || !(in->flagsex & INSTALLEDDRIVER)) return ((BOOL(WINAPI*)(void*,void*,void*))p)(set, dev, in);
#endif
    r = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *r);
    if (!r) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    q = *in; q.flagsex &= ~INSTALLEDDRIVER;
    open = Real("setupapi", "SetupDiOpenDevRegKey");
    k = open ? ((HKEY(WINAPI*)(void*,void*,DWORD,DWORD,DWORD,REGSAM))open)(set, dev, 1, 0, 2, KEY_READ) : INVALID_HANDLE_VALUE;
    if (k != INVALID_HANDLE_VALUE) {
        if (DevValue(k, L"InfPath", inf) && DevValue(k, L"InfSection", r->section)) {
            DevValue(k, L"DriverDesc", r->desc); DevValue(k, L"ProviderName", r->provider);
            n = GetSystemWindowsDirectoryW(q.path, MAX_PATH);
            if (n && n + 5 + lstrlenW(inf) < MAX_PATH) {
                lstrcatW(q.path, L"\\inf\\"); lstrcatW(q.path, inf);
                r->known = GetFileAttributesW(q.path) != INVALID_FILE_ATTRIBUTES;
            }
        }
        RegCloseKey(k);
    }
    if (r->known) { q.flags |= 0x10000; q.flagsex |= 0x800; }       /* only this INF, hidden entries too */
    else for (i = 0; i < MAX_PATH; i++) q.path[i] = in->path[i];
    ok = ((BOOL(WINAPI*)(void*,void*,void*))p)(set, dev, &q);
    if (!ok) { e = GetLastError(); HeapFree(GetProcessHeap(), 0, r); SetLastError(e); return FALSE; }
    FindInstalled(set, dev, TRUE);
    r->set = set; r->inst = dev->inst;
    EnterCriticalSection(&g_cs);
    i = g_devnext++ & 15;
    if (g_dev[i]) HeapFree(GetProcessHeap(), 0, g_dev[i]);
    g_dev[i] = r;
    LeaveCriticalSection(&g_cs);
    return TRUE;
}
BOOL WINAPI s_SetupDiBuildDriverInfoList(void *set, DIDEV *dev, DWORD type)
{
    INSTALLED *r = FindInstalled(set, dev, FALSE);
    REAL("setupapi", "SetupDiBuildDriverInfoList")
    if (r && !r->known) return TRUE;                       /* no driver installed: an empty list */
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    /* The class list (1) hides entries whose names repeat; the compatible list (2) does not. */
    if (r) ((BOOL(WINAPI*)(void*,void*,DWORD))p)(set, dev, 3 - type);
    return ((BOOL(WINAPI*)(void*,void*,DWORD))p)(set, dev, type);
}
BOOL WINAPI s_SetupDiEnumDriverInfoW(void *set, DIDEV *dev, DWORD type, DWORD index, DIDRV *out)
{
    INSTALLED *r = FindInstalled(set, dev, FALSE); DIDETAIL *d; FARPROC detail; DWORD i, need, cb; int pass; BOOL hit = FALSE;
    REAL("setupapi", "SetupDiEnumDriverInfoW")
    if (!p) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
#define ENUM(n, t) ((BOOL(WINAPI*)(void*,void*,DWORD,DWORD,void*))p)(set, dev, t, n, out)
    if (!r) return ENUM(index, type);
    detail = Real("setupapi", "SetupDiGetDriverInfoDetailW");
    d = r->known && !index && detail ? HeapAlloc(GetProcessHeap(), 0, 0x2000) : NULL;
    if (d) {
        cb = out->cb;
        for (pass = 0; pass < 4 && !hit; pass++)           /* 2, 3: the provider may be missing or translated */
            for (i = 0; out->cb = cb, ENUM(i, pass & 1 ? 3 - type : type); i++) {
                d->cb = 0x622;
                if (!((BOOL(WINAPI*)(void*,void*,void*,void*,DWORD,DWORD*))detail)(set, dev, out, d, 0x2000, &need) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) continue;
                if (lstrcmpiW(d->section, r->section) || (r->desc[0] && lstrcmpiW(d->desc, r->desc) && lstrcmpiW(out->desc, r->desc))) continue;
                if (pass < 2 && lstrcmpiW(out->provider, r->provider)) continue;
                hit = TRUE; break;
            }
        HeapFree(GetProcessHeap(), 0, d);
    }
    if (!hit) SetLastError(ERROR_NO_MORE_ITEMS);
    return hit;
}

/* ---- kernel32: the invariant language ----------------------------------- */
/* LOCALE_INVARIANT (0x7F) arrived with XP. Windows 2000 rejects it, so names never match.
   US English gives the same answers. */
int WINAPI s_CompareStringW(LCID l, DWORD f, LPCWSTR a, int an, LPCWSTR b, int bn)
{
    int r = CompareStringW(l, f, a, an, b, bn);
    if (!r && l == 0x7F && GetLastError() == ERROR_INVALID_PARAMETER) r = CompareStringW(0x409, f, a, an, b, bn);
    return r;
}
int WINAPI s_CompareStringA(LCID l, DWORD f, LPCSTR a, int an, LPCSTR b, int bn)
{
    int r = CompareStringA(l, f, a, an, b, bn);
    if (!r && l == 0x7F && GetLastError() == ERROR_INVALID_PARAMETER) r = CompareStringA(0x409, f, a, an, b, bn);
    return r;
}
int WINAPI s_LCMapStringW(LCID l, DWORD f, LPCWSTR s, int n, LPWSTR d, int dn)
{
    int r = LCMapStringW(l, f, s, n, d, dn);
    if (!r && l == 0x7F && GetLastError() == ERROR_INVALID_PARAMETER) r = LCMapStringW(0x409, f, s, n, d, dn);
    return r;
}

/* ---- kernel32: hard links to files in use ------------------------------- */
/* Windows 2000 opens the existing file for writing, so a file that is open without write
   sharing cannot be linked. XP asks only for its attributes; do the same. */
BOOL WINAPI s_CreateHardLinkW(LPCWSTR to, LPCWSTR from, LPSECURITY_ATTRIBUTES sa)
{
    typedef struct { USHORT len, max; wchar_t *s; } US;
    struct { ULONG size; HANDLE root; US *name; ULONG attr; void *sd, *qos; } oa;
    struct { BOOLEAN replace; HANDLE root; ULONG len; wchar_t name[1]; } *li;
    ULONG_PTR io[2]; US a, b; HANDLE h; LONG st; ULONG i; DWORD e;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    BOOLEAN (NTAPI *path)(LPCWSTR, US *, wchar_t **, void *) = (void *)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    LONG (NTAPI *open)(HANDLE *, ULONG, void *, void *, ULONG, ULONG) = (void *)GetProcAddress(nt, "NtOpenFile");
    LONG (NTAPI *set)(HANDLE, void *, void *, ULONG, ULONG) = (void *)GetProcAddress(nt, "NtSetInformationFile");
    ULONG (NTAPI *err)(LONG) = (void *)GetProcAddress(nt, "RtlNtStatusToDosError");

    if (CreateHardLinkW(to, from, sa)) return TRUE;
    e = GetLastError();
    if (e != ERROR_SHARING_VIOLATION || !IsWin2000() || !path || !open || !set || !err) { SetLastError(e); return FALSE; }
    if (!path(from, &a, NULL, NULL)) { SetLastError(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (!path(to, &b, NULL, NULL)) { HeapFree(GetProcessHeap(), 0, a.s); SetLastError(ERROR_PATH_NOT_FOUND); return FALSE; }
    oa.size = sizeof oa; oa.root = NULL; oa.name = &a; oa.attr = 0x40; oa.sd = oa.qos = NULL;
    st = open(&h, SYNCHRONIZE | FILE_WRITE_ATTRIBUTES, &oa, io, 7, 0x200020);   /* as XP does */
    if (st >= 0) {
        li = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *li + b.len);
        if (li) {
            li->len = b.len;
            for (i = 0; i < b.len / 2u; i++) li->name[i] = b.s[i];
            st = set(h, io, li, sizeof *li + b.len, 11);                        /* FileLinkInformation */
            HeapFree(GetProcessHeap(), 0, li);
        } else st = (LONG)0xC0000017;
        CloseHandle(h);
    }
    HeapFree(GetProcessHeap(), 0, a.s); HeapFree(GetProcessHeap(), 0, b.s);
    SetLastError(st < 0 ? err(st) : 0);
    return st >= 0;
}
/* ---- advapi32: objects without a permission list ------------------------ */
/* A NULL permission list means "everyone may do everything". Windows 2000 refuses to turn that
   into text, and setup then drops the object's owner and permissions altogether. Write the
   same access as an entry of its own. */
BOOL WINAPI s_ConvertSecurityDescriptorToStringSecurityDescriptorW(void *sd, DWORD rev, SECURITY_INFORMATION what, LPWSTR *out, ULONG *len)
{
    static const BYTE everyone[28] = { 2, 0, 28, 0, 1, 0, 0, 0,  0, 0, 20, 0, 0, 0, 0, 0x10,  1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    BOOL (WINAPI *conv)(void *, DWORD, SECURITY_INFORMATION, LPWSTR *, ULONG *) =
        (void *)Real("advapi32", "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    SECURITY_DESCRIPTOR n; SECURITY_DESCRIPTOR_CONTROL c;
    PSID owner, group; PACL dacl, sacl; BOOL has, has_s, d; DWORD r;

    if (!conv) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (conv(sd, rev, what, out, len)) return TRUE;
    if (GetLastError() != ERROR_INVALID_ACL) return FALSE;
    if (!GetSecurityDescriptorControl(sd, &c, &r) || !GetSecurityDescriptorOwner(sd, &owner, &d) || !GetSecurityDescriptorGroup(sd, &group, &d)
        || !GetSecurityDescriptorDacl(sd, &has, &dacl, &d) || !GetSecurityDescriptorSacl(sd, &has_s, &sacl, &d)
        || !((has && !dacl) || (has_s && !sacl))) { SetLastError(ERROR_INVALID_ACL); return FALSE; }
    InitializeSecurityDescriptor(&n, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&n, owner, FALSE);
    SetSecurityDescriptorGroup(&n, group, FALSE);
    if (has) SetSecurityDescriptorDacl(&n, TRUE, dacl ? dacl : (PACL)everyone, FALSE);
    if (has_s && sacl) SetSecurityDescriptorSacl(&n, TRUE, sacl, FALSE);
    n.Control |= c & (SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED | SE_DACL_PROTECTED | SE_SACL_PROTECTED);
    return conv(&n, rev, what, out, len);
}

/* ==== Functions that Windows 8 setup needs in addition ==================== */
/* ---- advapi32 ---------------------------------------------------------- */
LONG WINAPI s_RegDeleteTreeW(HKEY k, LPCWSTR sub)
{
    HKEY h = k; WCHAR n[256]; DWORD c; LONG e;
    REAL("advapi32", "RegDeleteTreeW")
    if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR))p)(k, sub);
    if (sub && *sub) { e = RegOpenKeyExW(k, sub, 0, KEY_READ | KEY_WRITE, &h); if (e) return e; }
    for (;;) {
        c = 256; e = RegEnumKeyExW(h, 0, n, &c, NULL, NULL, NULL, NULL);
        if (!e) e = s_RegDeleteTreeW(h, n);
        if (e) break;
    }
    if (e == ERROR_NO_MORE_ITEMS && h == k)                /* no name given: empty the key, keep it */
        do { c = 256; e = RegEnumValueW(h, 0, n, &c, NULL, NULL, NULL, NULL); if (!e) e = RegDeleteValueW(h, n); } while (!e);
    if (h != k) RegCloseKey(h);
    if (e == ERROR_NO_MORE_ITEMS) e = h != k ? RegDeleteKeyW(k, sub) : 0;
    return e;
}
LONG WINAPI s_RegSetKeyValueW(HKEY k, LPCWSTR sub, LPCWSTR val, DWORD type, LPCVOID data, DWORD cb)
{
    HKEY h = k; LONG e;
    REAL("advapi32", "RegSetKeyValueW")
    if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,LPCWSTR,DWORD,LPCVOID,DWORD))p)(k, sub, val, type, data, cb);
    if (sub && *sub) { e = RegCreateKeyExW(k, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &h, NULL); if (e) return e; }
    e = RegSetValueExW(h, val, 0, type, data, cb);
    if (h != k) RegCloseKey(h);
    return e;
}
LONG WINAPI s_RegDeleteKeyValueW(HKEY k, LPCWSTR sub, LPCWSTR val)
{
    HKEY h = k; LONG e;
    REAL("advapi32", "RegDeleteKeyValueW")
    if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,LPCWSTR))p)(k, sub, val);
    if (sub && *sub) { e = RegOpenKeyExW(k, sub, 0, KEY_SET_VALUE, &h); if (e) return e; }
    e = RegDeleteValueW(h, val);
    if (h != k) RegCloseKey(h);
    return e;
}
ULONG WINAPI s_TraceMessageVa(ULONG64 h, ULONG f, LPCGUID g, USHORT n, va_list a) { return 0; }
NTSTATUS WINAPI s_LsaManageSidNameMapping(int op, void *in, void **out)
{ REAL("advapi32", "LsaManageSidNameMapping") if (p) return ((NTSTATUS(WINAPI*)(int,void*,void**))p)(op, in, out);
  if (out) *out = NULL; return (NTSTATUS)0xC0000002; }
BOOL WINAPI s_LogonUserExW(LPWSTR u, LPWSTR d, LPWSTR w, DWORD t, DWORD pr, PHANDLE tok, PSID *sid, PVOID *prof, LPDWORD pl, void *q)
{ REAL("advapi32", "LogonUserExW")
  if (p) return ((BOOL(WINAPI*)(LPWSTR,LPWSTR,LPWSTR,DWORD,DWORD,PHANDLE,PSID*,PVOID*,LPDWORD,void*))p)(u, d, w, t, pr, tok, sid, prof, pl, q);
  if (sid || prof) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
  return LogonUserW(u, d, w, t, pr, tok); }

/* ---- kernel32 ---------------------------------------------------------- */
int WINAPI s_CompareStringOrdinal(LPCWSTR a, int an, LPCWSTR b, int bn, BOOL fold)
{
    int i; WCHAR x, y;
    REAL("kernel32", "CompareStringOrdinal")
    if (p) return ((int(WINAPI*)(LPCWSTR,int,LPCWSTR,int,BOOL))p)(a, an, b, bn, fold);
    if (!a || !b || an < -1 || bn < -1) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (an < 0) an = lstrlenW(a);
    if (bn < 0) bn = lstrlenW(b);
    for (i = 0; i < an && i < bn; i++) {
        x = a[i]; y = b[i];
        if (x != y && fold) { LCMapStringW(0x409, LCMAP_UPPERCASE, &x, 1, &x, 1); LCMapStringW(0x409, LCMAP_UPPERCASE, &y, 1, &y, 1); }
        if (x != y) return x < y ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
    }
    return an == bn ? CSTR_EQUAL : an < bn ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
}
/* "en-US" from 0x0409 and back. Older Windows knows the two halves but not the whole. */
static int LocaleText(LCID l, WCHAR *out)                  /* out: 32 characters; returns length with the zero */
{
    int a = GetLocaleInfoW(l, 0x59, out, 9), b;            /* LOCALE_SISO639LANGNAME, ...3166CTRYNAME */
    if (!a) return 0;
    out[a - 1] = '-';
    b = GetLocaleInfoW(l, 0x5A, out + a, 9);
    if (!b) return 0;
    return a + b;
}
#define NEUTRAL_NAMES 0x08000000u                          /* LOCALE_ALLOW_NEUTRAL_NAMES */
int WINAPI s_LCIDToLocaleName(LCID l, LPWSTR out, int cch, DWORD f)
{
    WCHAR t[32]; int n;
    REAL("kernel32", "LCIDToLocaleName")
    if (p) {                                               /* Vista refuses the "neutral names" flag of Windows 7 */
        n = ((int(WINAPI*)(LCID,LPWSTR,int,DWORD))p)(l, out, cch, f);
        return n || !(f & NEUTRAL_NAMES) || GetLastError() == ERROR_INSUFFICIENT_BUFFER ? n
             : ((int(WINAPI*)(LCID,LPWSTR,int,DWORD))p)(l, out, cch, f & ~NEUTRAL_NAMES);
    }
    if (l == 0x0C00 || l == LOCALE_USER_DEFAULT || !l) l = GetUserDefaultLCID();
    if (l == LOCALE_SYSTEM_DEFAULT) l = GetSystemDefaultLCID();
    n = LocaleText(l, t);
    if (!n) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!cch) return n;
    if (cch < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    lstrcpyW(out, t);
    return n;
}
int WINAPI s_GetLocaleInfoEx(LPCWSTR name, DWORD type, LPWSTR out, int cch)
{
    WCHAR t[32]; LCID l = 0; DWORD prim, sub; int n;
    REAL("kernel32", "GetLocaleInfoEx")
    if (p) return ((int(WINAPI*)(LPCWSTR,DWORD,LPWSTR,int))p)(name, type, out, cch);
    if (!name) l = GetUserDefaultLCID();
    else for (sub = 1; sub < 21 && !l; sub++) for (prim = 1; prim < 0x92 && !l; prim++)
        if (LocaleText(sub << 10 | prim, t) && !lstrcmpiW(t, name)) l = sub << 10 | prim;
    if (!l) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if ((type & 0xFFFF) != 0x5C) return GetLocaleInfoW(l, type, out, cch);
    n = LocaleText(l, t);                                  /* LOCALE_SNAME */
    if (n && cch) { if (cch < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; } lstrcpyW(out, t); }
    return n;
}
UINT WINAPI s_GetSystemWow64DirectoryW(LPWSTR b, UINT n)
{ REAL("kernel32", "GetSystemWow64DirectoryW") if (p) return ((UINT(WINAPI*)(LPWSTR,UINT))p)(b, n);
  SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
BOOL WINAPI s_SetFileShortNameW(HANDLE h, LPCWSTR n)
{ REAL("kernel32", "SetFileShortNameW") if (p) return ((BOOL(WINAPI*)(HANDLE,LPCWSTR))p)(h, n);
  SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
BOOL WINAPI s_SetFileValidData(HANDLE h, LONGLONG n)
{ REAL("kernel32", "SetFileValidData") if (p) return ((BOOL(WINAPI*)(HANDLE,LONGLONG))p)(h, n);
  SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
LONG WINAPI s_GetUserGeoID(DWORD cls)
{ REAL("kernel32", "GetUserGeoID") if (p) return ((LONG(WINAPI*)(DWORD))p)(cls); return -1; }
BOOL WINAPI s_SetThreadStackGuarantee(PULONG n)
{ REAL("kernel32", "SetThreadStackGuarantee") if (p) return ((BOOL(WINAPI*)(PULONG))p)(n); return TRUE; }

/* Lock-free lists. Every user on Windows 2000 comes through here, so one lock will do. */
typedef struct SNODE { struct SNODE *next; } SNODE;
typedef struct { SNODE *next; USHORT depth, seq; } SHEAD;
void WINAPI s_InitializeSListHead(SHEAD *h)
{ REAL("kernel32", "InitializeSListHead") if (p) { ((void(WINAPI*)(void*))p)(h); return; }
  h->next = NULL; h->depth = h->seq = 0; }
SNODE * WINAPI s_InterlockedPushEntrySList(SHEAD *h, SNODE *n)
{ SNODE *o; REAL("kernel32", "InterlockedPushEntrySList") if (p) return ((SNODE*(WINAPI*)(void*,void*))p)(h, n);
  EnterCriticalSection(&g_cs); o = h->next; n->next = o; h->next = n; h->depth++; h->seq++; LeaveCriticalSection(&g_cs); return o; }
SNODE * WINAPI s_InterlockedPopEntrySList(SHEAD *h)
{ SNODE *o; REAL("kernel32", "InterlockedPopEntrySList") if (p) return ((SNODE*(WINAPI*)(void*))p)(h);
  EnterCriticalSection(&g_cs); o = h->next; if (o) { h->next = o->next; h->depth--; } LeaveCriticalSection(&g_cs); return o; }
USHORT WINAPI s_QueryDepthSList(SHEAD *h)
{ REAL("kernel32", "QueryDepthSList") if (p) return ((USHORT(WINAPI*)(void*))p)(h); return h->depth; }

/* ---- msvcrt ------------------------------------------------------------ */
size_t __cdecl s_wcsnlen(const wchar_t *s, size_t n) { size_t i; for (i = 0; i < n && s[i]; i++) ; return i; }
size_t __cdecl s_strnlen(const char *s, size_t n) { size_t i; for (i = 0; i < n && s[i]; i++) ; return i; }
/* count is what the caller allows; (size_t)-1 means as much as fits (_TRUNCATE) */
int __cdecl s__vsnwprintf_s(wchar_t *d, size_t n, size_t count, const wchar_t *f, va_list a)
{ size_t m = count < n ? count : n - 1; int r; VSNWP pr = (VSNWP)Real("msvcrt", "_vsnwprintf");
  if (!d || !n || !f) return -1;
  r = pr(d, m, f, a);
  if (r >= 0 && (size_t)r <= m) { d[r] = 0; return r; }
  if (count < n || count == (size_t)-1) { d[m] = 0; return -1; }
  *d = 0; return -1; }
int __cdecl s__vsnprintf_s(char *d, size_t n, size_t count, const char *f, va_list a)
{ size_t m = count < n ? count : n - 1; int r; VSNP pr = (VSNP)Real("msvcrt", "_vsnprintf");
  if (!d || !n || !f) return -1;
  r = pr(d, m, f, a);
  if (r >= 0 && (size_t)r <= m) { d[r] = 0; return r; }
  if (count < n || count == (size_t)-1) { d[m] = 0; return -1; }
  *d = 0; return -1; }
int __cdecl s__snwprintf_s(wchar_t *d, size_t n, size_t c, const wchar_t *f, ...)
{ va_list a; int r; va_start(a, f); r = s__vsnwprintf_s(d, n, c, f, a); va_end(a); return r; }
int __cdecl s__snprintf_s(char *d, size_t n, size_t c, const char *f, ...)
{ va_list a; int r; va_start(a, f); r = s__vsnprintf_s(d, n, c, f, a); va_end(a); return r; }
int __cdecl s_swprintf_s(wchar_t *d, size_t n, const wchar_t *f, ...)
{ va_list a; int r; va_start(a, f); r = s__vsnwprintf_s(d, n, n, f, a); va_end(a); return r; }
int __cdecl s_vswprintf_s(wchar_t *d, size_t n, const wchar_t *f, va_list a) { return s__vsnwprintf_s(d, n, n, f, a); }
int __cdecl s_sprintf_s(char *d, size_t n, const char *f, ...)
{ va_list a; int r; va_start(a, f); r = s__vsnprintf_s(d, n, n, f, a); va_end(a); return r; }
int __cdecl s_wcsncat_s(wchar_t *d, size_t n, const wchar_t *s, size_t c)
{ size_t i = 0; int e; if (!d || !n) return EINVAL_; while (i < n && d[i]) i++;
  if (i == n) { *d = 0; return EINVAL_; }
  if (!c) return 0;
  e = s_wcsncpy_s(d + i, n - i, s, c); if (e && e != 80) *d = 0; return e; }
int __cdecl s__wcslwr_s(wchar_t *s, size_t n)
{ size_t i; if (!s) return EINVAL_; i = s_wcsnlen(s, n); if (i == n) { if (n) *s = 0; return EINVAL_; }
  if (i) LCMapStringW(0x409, LCMAP_LOWERCASE, s, (int)i, s, (int)i); return 0; }
int __cdecl s__ultow_s(unsigned long v, wchar_t *d, size_t n, int base)
{ wchar_t t[33]; int i = 0; size_t k = 0; if (!d || !n || base < 2 || base > 36) return EINVAL_;
  do { int g = v % base; t[i++] = (wchar_t)(g < 10 ? '0' + g : 'a' + g - 10); v /= base; } while (v);
  if ((size_t)i >= n) { *d = 0; return ERANGE_; }
  while (i) d[k++] = t[--i];
  d[k] = 0; return 0; }
wchar_t * __cdecl s_wcstok_s(wchar_t *s, const wchar_t *sep, wchar_t **ctx)
{ const wchar_t *q; wchar_t *b; if (!s) s = *ctx; if (!s) return NULL;
  for (; *s; s++) { for (q = sep; *q && *q != *s; q++) ; if (!*q) break; }
  if (!*s) { *ctx = s; return NULL; }
  for (b = s; *s; s++) { for (q = sep; *q && *q != *s; q++) ; if (*q) { *s++ = 0; break; } }
  *ctx = s; return b; }
/* Only used here with number formats, where it takes the same arguments as the plain function. */
#ifdef _M_IX86
static FARPROC __cdecl PlainScan(void) { return Real("msvcrt", "swscanf"); }
__declspec(naked) int __cdecl s_swscanf_s(const wchar_t *s, const wchar_t *f, ...)
{ __asm { call PlainScan
          jmp eax } }
#else
int __cdecl s_swscanf_s(const wchar_t *s, const wchar_t *f, ...)
{ va_list a; void **v; va_start(a, f); v = (void **)a;
  return ((int(__cdecl*)(const wchar_t*,const wchar_t*,...))Real("msvcrt", "swscanf"))(s, f, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]); }
#endif
unsigned __int64 __cdecl s__strtoui64(const char *s, char **end, int base)
{ wchar_t w[80], *e; int i; unsigned __int64 v; for (i = 0; i < 79 && s[i]; i++) w[i] = (unsigned char)s[i];
  w[i] = 0; v = s__wcstoui64(w, &e, base); if (end) *end = (char*)s + (e - w); return v; }
__int64 __cdecl s__strtoi64(const char *s, char **end, int base) { return (__int64)s__strtoui64(s, end, base); }
void * __cdecl s__aligned_malloc(size_t n, size_t al)
{ char *b, *r; if (al < sizeof(void*)) al = sizeof(void*); b = HeapAlloc(GetProcessHeap(), 0, n + al + sizeof(void*)); if (!b) return NULL;
  r = (char*)(((ULONG_PTR)b + sizeof(void*) + al - 1) & ~(ULONG_PTR)(al - 1)); ((void**)r)[-1] = b; return r; }
void __cdecl s__aligned_free(void *m) { if (m) HeapFree(GetProcessHeap(), 0, ((void**)m)[-1]); }

#ifdef _M_IX86
/* A return from inside __try */
void __cdecl s__local_unwind4(ULONG *cookie, FRAME4 *f, DWORD level) { Unwind4(f, (SCOPES*)(f->table ^ *cookie), level); }

/* C++ exceptions: the older handler does the same work but refuses tables marked with a
   later version number, so hand it a copy marked with the number it knows. */
typedef struct { DWORD magic, more[8]; } FUNCINFO;
static struct { const FUNCINFO *from; FUNCINFO *copy; } g_fi[64]; static int g_fin;
static const FUNCINFO * __stdcall OldTable(const FUNCINFO *f)
{
    int i; FUNCINFO *c = NULL;
    if (f->magic <= 0x19930520 || Real("msvcrt", "__CxxFrameHandler3")) return f;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < g_fin; i++) if (g_fi[i].from == f) c = g_fi[i].copy;
    if (!c && (c = HeapAlloc(GetProcessHeap(), 0, sizeof *c)) != NULL) {
        *c = *f; c->magic = 0x19930520;
        if (g_fin < 64) { g_fi[g_fin].from = f; g_fi[g_fin++].copy = c; }
    }
    LeaveCriticalSection(&g_cs);
    return c ? c : f;
}
static FARPROC __stdcall CxxHandler(void)
{ static FARPROC p; if (!p) p = Real("msvcrt", "__CxxFrameHandler3"); if (!p) p = Real("msvcrt", "__CxxFrameHandler"); return p; }
__declspec(naked) void __cdecl s___CxxFrameHandler3(void)      /* eax: the function's table */
{ __asm { push eax
          call OldTable
          push eax
          call CxxHandler
          mov ecx, eax
          pop eax
          jmp ecx } }
#else
/* C++ exceptions on XP x64: its handler does the same work but refuses tables marked with
   a later version number, so mark the table with one it knows. That is the oldest one: for
   0x19930521 it reads the last two fields as a single 64-bit pointer and crashes. */
int __cdecl s___CxxFrameHandler3(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    static FARPROC p; DWORD *magic, old;
    typedef int (__cdecl *HANDLER)(EXCEPTION_RECORD *, void *, CONTEXT *, DISPATCHER_CONTEXT *);
    if (!p) p = Real("msvcrt", "__CxxFrameHandler3");
    if (p) return ((HANDLER)p)(r, frame, c, d);
    magic = (DWORD *)(d->ImageBase + *(DWORD *)d->HandlerData);
    if (*magic > 0x19930521 && VirtualProtect(magic, 4, PAGE_EXECUTE_READWRITE, &old)) {
        *magic = 0x19930520;
        VirtualProtect(magic, 4, old, &old);
    }
    return ((HANDLER)Real("msvcrt", "__CxxFrameHandler"))(r, frame, c, d);
}

/* C++ casts on XP x64: its versions expect class tables that hold full pointers. Newer compilers
   write offsets from the start of the module instead (signature 1), so walk those tables here. */
typedef struct { void *vft, *spare; char name[1]; } TYPEDESC;
typedef struct { DWORD type, contained; LONG mdisp, pdisp, vdisp; DWORD flags; } BASEDESC;
typedef struct { DWORD signature, flags, count, bases; } CLASSDESC;
typedef struct { DWORD signature, offset, cdoffset, type, classes, self; } LOCATOR;
static BOOL SameType(const TYPEDESC *a, const TYPEDESC *b)
{ const char *x = a->name, *y = b->name; if (a == b) return TRUE; while (*x && *x == *y) x++, y++; return *x == *y; }
static char *BasePart(char *obj, const BASEDESC *b)
{ LONG_PTR o = 0; if (b->pdisp >= 0) o = b->pdisp + *(LONG *)(*(char **)(obj + b->pdisp) + b->vdisp); return obj + o + b->mdisp; }
void * __cdecl s___RTDynamicCast(void *in, LONG delta, void *src, void *dst, int ref)
{
    const LOCATOR *l; const CLASSDESC *c; const DWORD *list; const BASEDESC *t, *b; char *mod, *obj; DWORD i, j;
    if (!in) return NULL;
    l = ((const LOCATOR ***)in)[0][-1];
    if (l->signature == 1) {
        mod = (char *)l - l->self; c = (const CLASSDESC *)(mod + l->classes); list = (const DWORD *)(mod + c->bases);
        obj = (char *)in - l->offset; if (l->cdoffset) obj -= *(LONG *)((char *)in - l->cdoffset);
        in = (char *)in - delta;
        for (i = 0; i < c->count; i++) {                        /* down: the target contains this very part */
            t = (const BASEDESC *)(mod + list[i]);
            if (!SameType((TYPEDESC *)(mod + t->type), dst)) continue;
            for (j = i + 1; j <= i + t->contained && j < c->count; j++) {
                b = (const BASEDESC *)(mod + list[j]);
                if (!(b->flags & 4) && SameType((TYPEDESC *)(mod + b->type), src) && BasePart(obj, b) == in) return BasePart(obj, t);
            }
        }
        for (j = i = 0; i < c->count; i++) {                    /* is this part public in the whole object? */
            b = (const BASEDESC *)(mod + list[i]);
            if (!(b->flags & 1) && SameType((TYPEDESC *)(mod + b->type), src) && BasePart(obj, b) == in) j = 1;
        }
        for (i = 0; j && i < c->count; i++) {                   /* across: the only public one */
            t = (const BASEDESC *)(mod + list[i]);
            if (!(t->flags & 3) && SameType((TYPEDESC *)(mod + t->type), dst)) return BasePart(obj, t);
        }
        if (!ref) return NULL;
    }
    return ((void *(__cdecl *)(void *, LONG, void *, void *, int))Real("msvcrt", "__RTDynamicCast"))(in, delta, src, dst, ref);
}
void * __cdecl s___RTtypeid(void *in)
{
    const LOCATOR *l;
    if (in && (l = ((const LOCATOR ***)in)[0][-1])->signature == 1) return (char *)l - l->self + l->type;
    return ((void *(__cdecl *)(void *))Real("msvcrt", "__RTtypeid"))(in);
}
#endif

/* ---- ntdll ------------------------------------------------------------- */
NTSTATUS WINAPI s_NtOpenProcessTokenEx(HANDLE pr, ACCESS_MASK a, ULONG attr, PHANDLE t)
{ REAL("ntdll", "NtOpenProcessTokenEx") if (p) return ((NTSTATUS(WINAPI*)(HANDLE,ACCESS_MASK,ULONG,PHANDLE))p)(pr, a, attr, t);
  return ((NTSTATUS(WINAPI*)(HANDLE,ACCESS_MASK,PHANDLE))Real("ntdll", "NtOpenProcessToken"))(pr, a, t); }
NTSTATUS WINAPI s_NtOpenThreadTokenEx(HANDLE th, ACCESS_MASK a, BOOLEAN self, ULONG attr, PHANDLE t)
{ REAL("ntdll", "NtOpenThreadTokenEx") if (p) return ((NTSTATUS(WINAPI*)(HANDLE,ACCESS_MASK,BOOLEAN,ULONG,PHANDLE))p)(th, a, self, attr, t);
  return ((NTSTATUS(WINAPI*)(HANDLE,ACCESS_MASK,BOOLEAN,PHANDLE))Real("ntdll", "NtOpenThreadToken"))(th, a, self, t); }
/* Expanding an image asks for "manage volume" (28), which Windows 2000 does not have. It only
   guards calls that Windows 2000 does not have either, so go on without it. */
/* 8.1 takes the lock \KernelObjects\BcdSyncMutant if there is one, and goes on without it only
   when told "no such name". Windows 2000 has no \KernelObjects and says "no such path". */
NTSTATUS WINAPI s_ZwOpenMutant(PHANDLE h, ULONG access, void *oa)
{ NTSTATUS r = ((NTSTATUS(WINAPI*)(PHANDLE,ULONG,void*))Real("ntdll", "ZwOpenMutant"))(h, access, oa);
  return r == (NTSTATUS)0xC000003A ? (NTSTATUS)0xC0000034 : r; }

NTSTATUS WINAPI s_RtlAdjustPrivilege(ULONG id, BOOLEAN on, BOOLEAN thread, PBOOLEAN was)
{ NTSTATUS r = ((NTSTATUS(WINAPI*)(ULONG,BOOLEAN,BOOLEAN,PBOOLEAN))Real("ntdll", "RtlAdjustPrivilege"))(id, on, thread, was);
  if (r < 0 && id == 28 && IsWin2000()) { if (was) *was = FALSE; r = 0; }
  return r; }
NTSTATUS WINAPI s_RtlHashUnicodeString(const USTR *s, BOOLEAN fold, ULONG alg, PULONG out)
{ ULONG h = 0, i; FARPROC up; REAL("ntdll", "RtlHashUnicodeString")
  if (p) return ((NTSTATUS(WINAPI*)(const USTR*,BOOLEAN,ULONG,PULONG))p)(s, fold, alg, out);
  if (!s || !out || alg > 1) return (NTSTATUS)0xC000000D;
  up = Real("ntdll", "RtlUpcaseUnicodeChar");
  for (i = 0; i < s->Length / 2u; i++)
      h = h * 65599 + (fold ? ((WCHAR(WINAPI*)(WCHAR))up)(s->Buffer[i]) : s->Buffer[i]);
  *out = h; return 0; }
NTSTATUS WINAPI s_RtlDuplicateUnicodeString(ULONG f, const USTR *s, USTR *d)
{ ULONG i; REAL("ntdll", "RtlDuplicateUnicodeString") if (p) return ((NTSTATUS(WINAPI*)(ULONG,const USTR*,USTR*))p)(f, s, d);
  if ((f & ~3u) || !d || (s && (s->Length & 1))) return (NTSTATUS)0xC000000D;
  d->Length = d->MaximumLength = 0; d->Buffer = NULL;
  if ((!s || !s->Length) && !(f & 2)) return 0;
  i = s ? s->Length : 0;
  d->Buffer = HeapAlloc(GetProcessHeap(), 0, i + 2); if (!d->Buffer) return (NTSTATUS)0xC0000017;
  if (i) __movsb((PUCHAR)d->Buffer, (PUCHAR)s->Buffer, i);
  d->Buffer[i / 2] = 0; d->Length = (USHORT)i; d->MaximumLength = (USHORT)(i + 2); return 0; }
NTSTATUS WINAPI s_NtSetSystemEnvironmentValueEx(void *n, void *g, void *v, ULONG l, ULONG a)
{ REAL("ntdll", "NtSetSystemEnvironmentValueEx") if (p) return ((NTSTATUS(WINAPI*)(void*,void*,void*,ULONG,ULONG))p)(n, g, v, l, a);
  return (NTSTATUS)0xC0000002; }

/* ---- other DLLs -------------------------------------------------------- */
BOOL WINAPI s_MiniDumpWriteDump(HANDLE pr, DWORD id, HANDLE f, int t, void *e, void *u, void *c)
{ REAL("dbghelp", "MiniDumpWriteDump") if (p) return ((BOOL(WINAPI*)(HANDLE,DWORD,HANDLE,int,void*,void*,void*))p)(pr, id, f, t, e, u, c);
  SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
LONG WINAPI s_RpcErrorStartEnumeration(void *e)
{ REAL("rpcrt4", "RpcErrorStartEnumeration") if (p) return ((LONG(WINAPI*)(void*))p)(e); return 1761; /* no entries */ }
LONG WINAPI s_RpcErrorGetNextRecord(void *e, BOOL c, void *i)
{ REAL("rpcrt4", "RpcErrorGetNextRecord") if (p) return ((LONG(WINAPI*)(void*,BOOL,void*))p)(e, c, i); return 1761; }
BOOL WINAPI s_IsAppThemed(void)
{ REAL("uxtheme", "IsAppThemed") return p ? ((BOOL(WINAPI*)(void))p)() : FALSE; }
LPWSTR WINAPI s_BrandingFormatString(LPCWSTR f)
{ REAL("winbrand", "BrandingFormatString") return p ? ((LPWSTR(WINAPI*)(LPCWSTR))p)(f) : NULL; }
/* Plain ASCII names are already in the form this returns */
int WINAPI s_IdnToAscii(DWORD f, LPCWSTR in, int n, LPWSTR out, int cch)
{ int i; REAL("normaliz", "IdnToAscii") if (p) return ((int(WINAPI*)(DWORD,LPCWSTR,int,LPWSTR,int))p)(f, in, n, out, cch);
  if (!in || n < -1 || !n) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
  if (n < 0) n = lstrlenW(in) + 1;
  for (i = 0; i < n; i++) if (in[i] > 127) { SetLastError(ERROR_INVALID_NAME); return 0; }
  if (!cch) return n;
  if (cch < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
  for (i = 0; i < n; i++) out[i] = in[i];
  return n; }
/* Network bridge details that only Vista and later keep */
DWORD WINAPI s_NciGetConnectionName(const GUID *g, LPWSTR b, DWORD cb, DWORD *need)
{ REAL("nci", "NciGetConnectionName") if (p) return ((DWORD(WINAPI*)(const GUID*,LPWSTR,DWORD,DWORD*))p)(g, b, cb, need); return ERROR_NOT_FOUND; }
DWORD WINAPI s_NsiSetAllParameters(DWORD st, DWORD act, void *mod, DWORD obj, void *k, DWORD kn, void *rw, DWORD rn)
{ REAL("nsi", "NsiSetAllParameters") if (p) return ((DWORD(WINAPI*)(DWORD,DWORD,void*,DWORD,void*,DWORD,void*,DWORD))p)(st, act, mod, obj, k, kn, rw, rn);
  return ERROR_NOT_SUPPORTED; }

/* ======== Functions that Windows 8.1's setup files use on top of the above ======== */
int __cdecl s__wfopen_s(void **out, const wchar_t *name, const wchar_t *mode)
{ FARPROC open, error; REAL("msvcrt", "_wfopen_s") if (p) return ((int(__cdecl*)(void**,const wchar_t*,const wchar_t*))p)(out, name, mode);
  if (!out) return 22;                                                                             /* EINVAL */
  *out = NULL; open = Real("msvcrt", "_wfopen"); if (!name || !mode || !open) return 22;
  if ((*out = ((void *(__cdecl*)(const wchar_t*,const wchar_t*))open)(name, mode)) != NULL) return 0;
  error = Real("msvcrt", "_errno"); return error ? *((int *(__cdecl*)(void))error)() : 2; }
int __cdecl s__get_errno(int *v)
{ int *(__cdecl *e)(void) = (void*)Real("msvcrt", "_errno"); if (!v) return EINVAL_; *v = e ? *e() : 0; return 0; }
int __cdecl s__set_errno(int v)
{ int *(__cdecl *e)(void) = (void*)Real("msvcrt", "_errno"); if (e) *e() = v; return 0; }
int __cdecl s__wcsupr_s(wchar_t *s, size_t n)
{ size_t i; if (!s) return EINVAL_; i = s_wcsnlen(s, n); if (i == n) { if (n) *s = 0; return EINVAL_; }
  if (i) LCMapStringW(0x409, LCMAP_UPPERCASE, s, (int)i, s, (int)i); return 0; }
int __cdecl s__strupr_s(char *s, size_t n)
{ size_t i; if (!s) return EINVAL_; i = s_strnlen(s, n); if (i == n) { if (n) *s = 0; return EINVAL_; }
  for (; *s; s++) if (*s >= 'a' && *s <= 'z') *s -= 32; return 0; }
int __cdecl s__itow_s(int v, wchar_t *d, size_t n, int base)
{ if (v < 0 && base == 10) { int e; if (!d || n < 2) return EINVAL_; *d = '-'; e = s__ultow_s(0u - (unsigned)v, d + 1, n - 1, base); if (e) *d = 0; return e; }
  return s__ultow_s((unsigned)v, d, n, base); }
/* Only used with number formats on strings that end with a zero. */
int __cdecl s__snwscanf_s(const wchar_t *s, size_t n, const wchar_t *f, ...)
{ va_list a; void **v; va_start(a, f); v = (void **)a;
  return ((int(__cdecl*)(const wchar_t*,const wchar_t*,...))Real("msvcrt", "swscanf"))(s, f, v[0], v[1], v[2], v[3], v[4], v[5]); }
static void Swap(char *a, char *b, size_t w) { while (w--) { char c = *a; *a++ = *b; *b++ = c; } }
void __cdecl s_qsort_s(void *base, size_t n, size_t w, int (__cdecl *cmp)(void*,const void*,const void*), void *ctx)
{ char *b = base; size_t root, kid, i;                     /* a heap sort */
  if (n < 2) return;
  for (i = n / 2; i-- > 0; )
      for (root = i; (kid = 2 * root + 1) < n; root = kid) {
          if (kid + 1 < n && cmp(ctx, b + kid * w, b + (kid + 1) * w) < 0) kid++;
          if (cmp(ctx, b + root * w, b + kid * w) >= 0) break;
          Swap(b + root * w, b + kid * w, w); }
  for (i = n - 1; i > 0; i--) {
      Swap(b, b + i * w, w);
      for (root = 0; (kid = 2 * root + 1) < i; root = kid) {
          if (kid + 1 < i && cmp(ctx, b + kid * w, b + (kid + 1) * w) < 0) kid++;
          if (cmp(ctx, b + root * w, b + kid * w) >= 0) break;
          Swap(b + root * w, b + kid * w, w); } } }

BOOL WINAPI s_EnumResourceLanguagesExW(HMODULE m, LPCWSTR type, LPCWSTR name, ENUMRESLANGPROCW fn, LONG_PTR ctx, DWORD f, LANGID l)
{ REAL("kernel32", "EnumResourceLanguagesExW")
  if (p) return ((BOOL(WINAPI*)(HMODULE,LPCWSTR,LPCWSTR,ENUMRESLANGPROCW,LONG_PTR,DWORD,LANGID))p)(m, type, name, fn, ctx, f, l);
  return EnumResourceLanguagesW(m, type, name, fn, ctx); }
ULONGLONG WINAPI s_GetTickCount64(void)
{ static DWORD last, high; DWORD t; ULONGLONG r; REAL("kernel32", "GetTickCount64")
  if (p) return ((ULONGLONG(WINAPI*)(void))p)();
  EnterCriticalSection(&g_cs); t = GetTickCount(); if (t < last) high++; last = t; r = ((ULONGLONG)high << 32) | t;
  LeaveCriticalSection(&g_cs); return r; }
HANDLE WINAPI s_CreateSemaphoreExW(LPSECURITY_ATTRIBUTES a, LONG i, LONG m, LPCWSTR n, DWORD f, DWORD acc)
{ REAL("kernel32", "CreateSemaphoreExW")
  if (p) return ((HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES,LONG,LONG,LPCWSTR,DWORD,DWORD))p)(a, i, m, n, f, acc);
  return CreateSemaphoreW(a, i, m, n); }
HANDLE WINAPI s_CreateMutexExW(LPSECURITY_ATTRIBUTES a, LPCWSTR n, DWORD f, DWORD acc)
{ REAL("kernel32", "CreateMutexExW")
  if (p) return ((HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES,LPCWSTR,DWORD,DWORD))p)(a, n, f, acc);
  return CreateMutexW(a, f & 1, n); }
/* Nothing is ever put in the group when the system has no thread pool of this kind. */
void * WINAPI s_CreateThreadpoolCleanupGroup(void)
{ static int none; REAL("kernel32", "CreateThreadpoolCleanupGroup") return p ? ((void*(WINAPI*)(void))p)() : &none; }
void WINAPI s_CloseThreadpoolCleanupGroupMembers(void *g, BOOL c, void *x)
{ REAL("kernel32", "CloseThreadpoolCleanupGroupMembers") if (p) ((void(WINAPI*)(void*,BOOL,void*))p)(g, c, x); }

DWORD WINAPI s_GetFileVersionInfoSizeExW(DWORD f, LPCWSTR n, LPDWORD h)
{ REAL("version", "GetFileVersionInfoSizeExW") if (p) return ((DWORD(WINAPI*)(DWORD,LPCWSTR,LPDWORD))p)(f, n, h);
  return ((DWORD(WINAPI*)(LPCWSTR,LPDWORD))Real("version", "GetFileVersionInfoSizeW"))(n, h); }
BOOL WINAPI s_GetFileVersionInfoExW(DWORD f, LPCWSTR n, DWORD h, DWORD c, void *d)
{ REAL("version", "GetFileVersionInfoExW") if (p) return ((BOOL(WINAPI*)(DWORD,LPCWSTR,DWORD,DWORD,void*))p)(f, n, h, c, d);
  return ((BOOL(WINAPI*)(LPCWSTR,DWORD,DWORD,void*))Real("version", "GetFileVersionInfoW"))(n, h, c, d); }
DWORD WINAPI s_UrlCacheGetEntryInfo(void *app, LPCWSTR url, void *info)
{ REAL("wininet", "UrlCacheGetEntryInfo") return p ? ((DWORD(WINAPI*)(void*,LPCWSTR,void*))p)(app, url, info) : ERROR_FILE_NOT_FOUND; }

/* Wait here for the service to reach one of the wanted states, then deliver the notice. */
typedef struct { DWORD version; PAPCFUNC fn; void *ctx; DWORD result; SERVICE_STATUS st; DWORD pid, flags, triggered; } NOTICE;
DWORD WINAPI s_NotifyServiceStatusChangeW(SC_HANDLE svc, DWORD mask, NOTICE *b)
{ int i; REAL("advapi32", "NotifyServiceStatusChangeW")
  if (p) return ((DWORD(WINAPI*)(SC_HANDLE,DWORD,NOTICE*))p)(svc, mask, b);
  for (i = 0; i < 120; i++) {
      if (!QueryServiceStatus(svc, &b->st)) return GetLastError();
      if (b->st.dwCurrentState && (mask >> (b->st.dwCurrentState - 1) & 1)) break;
      Sleep(250); }
  if (i == 120) return ERROR_SERVICE_REQUEST_TIMEOUT;
  b->result = 0; b->pid = b->flags = 0; b->triggered = 1u << (b->st.dwCurrentState - 1);
  return QueueUserAPC(b->fn, GetCurrentThread(), (ULONG_PTR)b) ? 0 : GetLastError(); }

NTSTATUS WINAPI s_RtlDosPathNameToNtPathName_U_WithStatus(PCWSTR dos, void *nt, PWSTR *part, void *rel)
{ REAL("ntdll", "RtlDosPathNameToNtPathName_U_WithStatus")
  if (p) return ((NTSTATUS(WINAPI*)(PCWSTR,void*,PWSTR*,void*))p)(dos, nt, part, rel);
  return ((BOOLEAN(WINAPI*)(PCWSTR,void*,PWSTR*,void*))Real("ntdll", "RtlDosPathNameToNtPathName_U"))(dos, nt, part, rel) ? 0 : (NTSTATUS)0xC000003B; }
NTSTATUS WINAPI s_NtApphelpCacheControl(ULONG cls, void *d)
{ REAL("ntdll", "NtApphelpCacheControl") return p ? ((NTSTATUS(WINAPI*)(ULONG,void*))p)(cls, d) : (NTSTATUS)0xC0000002; }

#ifdef _M_IX86
BOOL WINAPI s_Wow64DisableWow64FsRedirection(PVOID *o)
{ REAL("kernel32", "Wow64DisableWow64FsRedirection") if (p) return ((BOOL(WINAPI*)(PVOID*))p)(o); *o = NULL; return TRUE; }
BOOL WINAPI s_Wow64RevertWow64FsRedirection(PVOID o)
{ REAL("kernel32", "Wow64RevertWow64FsRedirection") return p ? ((BOOL(WINAPI*)(PVOID))p)(o) : TRUE; }
PVOID WINAPI s_EncodePointer(PVOID v)
{ REAL("kernel32", "EncodePointer") return p ? ((PVOID(WINAPI*)(PVOID))p)(v) : v; }
PVOID WINAPI s_DecodePointer(PVOID v)
{ REAL("kernel32", "DecodePointer") return p ? ((PVOID(WINAPI*)(PVOID))p)(v) : v; }
LONG WINAPI s_RegDeleteKeyExA(HKEY k, LPCSTR sub, REGSAM sam, DWORD r)
{ REAL("advapi32", "RegDeleteKeyExA") return p ? ((LONG(WINAPI*)(HKEY,LPCSTR,REGSAM,DWORD))p)(k, sub, sam, r) : RegDeleteKeyA(k, sub); }
NTSTATUS WINAPI s_RtlGetNativeSystemInformation(ULONG cls, void *b, ULONG n, PULONG r)
{ REAL("ntdll", "RtlGetNativeSystemInformation") if (!p) p = Real("ntdll", "NtQuerySystemInformation");
  return ((NTSTATUS(WINAPI*)(ULONG,void*,ULONG,PULONG))p)(cls, b, n, r); }
NTSTATUS WINAPI s_NtQueryBootEntryOrder(PULONG ids, PULONG n)
{ REAL("ntdll", "NtQueryBootEntryOrder") return p ? ((NTSTATUS(WINAPI*)(PULONG,PULONG))p)(ids, n) : (NTSTATUS)0xC0000002; }
NTSTATUS WINAPI s_NtEnumerateBootEntries(void *b, PULONG n)
{ REAL("ntdll", "NtEnumerateBootEntries") return p ? ((NTSTATUS(WINAPI*)(void*,PULONG))p)(b, n) : (NTSTATUS)0xC0000002; }
NTSTATUS WINAPI s_NtTranslateFilePath(void *in, ULONG type, void *out, PULONG n)
{ REAL("ntdll", "NtTranslateFilePath") return p ? ((NTSTATUS(WINAPI*)(void*,ULONG,void*,PULONG))p)(in, type, out, n) : (NTSTATUS)0xC0000002; }
/* ssshim.dll needs these and Windows 2000 lacks them. Its fourth one, _aulldvrm (64-bit division), comes from the C library. */
NTSTATUS WINAPI s_LdrLockLoaderLock(ULONG flags, PULONG got, ULONG_PTR *cookie)
{ CRITICAL_SECTION *lock; REAL("ntdll", "LdrLockLoaderLock")
  if (p) return ((NTSTATUS(WINAPI*)(ULONG,PULONG,ULONG_PTR*))p)(flags, got, cookie);
  if (!cookie || (flags & ~3u) || ((flags & 2) && !got)) return (NTSTATUS)0xC000000D;
  lock = *(CRITICAL_SECTION **)((char *)__readfsdword(0x30) + 0xA0); *cookie = 0;
  if (flags & 2) { if (!TryEnterCriticalSection(lock)) { *got = 2; return 0; } }
  else EnterCriticalSection(lock);
  if (got) *got = 1; *cookie = 1; return 0; }
NTSTATUS WINAPI s_LdrUnlockLoaderLock(ULONG flags, ULONG_PTR cookie)
{ REAL("ntdll", "LdrUnlockLoaderLock")
  if (p) return ((NTSTATUS(WINAPI*)(ULONG,ULONG_PTR))p)(flags, cookie);
  if (cookie) LeaveCriticalSection(*(CRITICAL_SECTION **)((char *)__readfsdword(0x30) + 0xA0));
  return 0; }
LONG WINAPI s_RtlUnhandledExceptionFilter(EXCEPTION_POINTERS *x) { return UnhandledExceptionFilter(x); }
void * WINAPI s_RtlGetCurrentPeb(void) { return (void*)__readfsdword(0x30); }
unsigned __cdecl s____lc_collate_cp_func(void)
{ REAL("msvcrt", "___lc_collate_cp_func") return p ? ((unsigned(__cdecl*)(void))p)() : 0; }
int __cdecl s___crtCompareStringW(LCID l, DWORD f, LPCWSTR a, int an, LPCWSTR b, int bn, int cp)
{ REAL("msvcrt", "__crtCompareStringW") return p ? ((int(__cdecl*)(LCID,DWORD,LPCWSTR,int,LPCWSTR,int,int))p)(l, f, a, an, b, bn, cp) : CompareStringW(l, f, a, an, b, bn); }
BOOL __cdecl s___uncaught_exception(void)
{ REAL("msvcrt", "__uncaught_exception") return p ? ((BOOL(__cdecl*)(void))p)() : FALSE; }
/* The DRM plug-in records this for its own error handler only. */
void WINAPI s_RtlCaptureContext(CONTEXT *c)
{ REAL("ntdll", "RtlCaptureContext") if (p) { ((void(WINAPI*)(CONTEXT*))p)(c); return; }
  c->ContextFlags = CONTEXT_CONTROL; c->Eip = (DWORD)_ReturnAddress(); c->Esp = (DWORD)(_AddressOfReturnAddress()) + 8;
  c->Ebp = *(DWORD*)((char*)_AddressOfReturnAddress() - 4); c->EFlags = 0x202; c->SegCs = 0x1B; c->SegSs = 0x23; }
#endif

/* ======== Functions that Windows 10's setup files use on top of the above ======== */
/* ---- bcrypt: hashes and signature checks -------------------------------- */
/* XP and 2000 have no bcrypt.dll, and their older libraries lack the newer hashes. */
typedef unsigned __int64 U64;
typedef struct { U64 q[8]; DWORD d[8]; U64 total; BYTE buf[128]; DWORD fill; int kind; } HASH;
enum { H_MD5 = 1, H_SHA1, H_SHA256, H_SHA384, H_SHA512, H_RSA };
static const DWORD K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
/* The constants of SHA-512 are the fractional parts of the cube roots of the first 80 primes. The first
   32 bits of the first 64 are the table above; these are the other halves, then the last 16 in full. */
static const DWORD K512L[64] = {
0xd728ae22,0x23ef65cd,0xec4d3b2f,0x8189dbbc,0xf348b538,0xb605d019,0xaf194f9b,0xda6d8118,0xa3030242,0x45706fbe,0x4ee4b28c,0xd5ffb4e2,0xf27b896f,0x3b1696b1,0x25c71235,0xcf692694,
0x9ef14ad2,0x384f25e3,0x8b8cd5b5,0x77ac9c65,0x592b0275,0x6ea6e483,0xbd41fbd4,0x831153b5,0xee66dfab,0x2db43210,0x98fb213f,0xbeef0ee4,0x3da88fc2,0x930aa725,0xe003826f,0x0a0e6e70,
0x46d22ffc,0x5c26c926,0x5ac42aed,0x9d95b3df,0x8baf63de,0x3c77b2a8,0x47edaee6,0x1482353b,0x4cf10364,0xbc423001,0xd0f89791,0x0654be30,0xd6ef5218,0x5565a910,0x5771202a,0x32bbd1b8,
0xb8d2d0c8,0x5141ab53,0xdf8eeb99,0xe19b48a8,0xc5c95a63,0xe3418acb,0x7763e373,0xd6b2b8a3,0x5defb2fc,0x43172f60,0xa1f0ab72,0x1a6439ec,0x23631e28,0xde82bde9,0xb2c67915,0xe372532b };
static const U64 K512T[16] = {
0xca273eceea26619c,0xd186b8c721c0c207,0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178,0x06f067aa72176fba,0x0a637dc5a2c898a6,0x113f9804bef90dae,0x1b710b35131c471b,
0x28db77f523047d84,0x32caab7b40c72493,0x3c9ebe0a15c9bebc,0x431d67c49c100d4c,0x4cc5d4becb3e42b6,0x597f299cfc657e2a,0x5fcb6fab3ad6faec,0x6c44198c4a475817 };
static const DWORD KMD5[64] = {
0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
static DWORD Be4(const BYTE *b) { return (DWORD)b[0] << 24 | (DWORD)b[1] << 16 | (DWORD)b[2] << 8 | b[3]; }
#define ROL(x, n) _rotl(x, n)
#define ROR(x, n) _rotr(x, n)
#define ROR64(x, n) _rotr64(x, n)
static DWORD HashSize(int kind) { static const BYTE n[] = { 0, 16, 20, 32, 48, 64, 0 }; return n[kind]; }
static void HashInit(HASH *h, int kind)
{
    static const DWORD i1[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    static const DWORD i2[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    static const DWORD i5[8] = { 0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1, 0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179 };
    static const U64 i3[8] = { 0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                               0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4 };
    int i; h->kind = kind; h->total = 0; h->fill = 0;
    for (i = 0; i < 8; i++) {
        h->d[i] = kind == H_SHA256 ? i2[i] : i < 5 ? i1[i] : 0;
        h->q[i] = kind == H_SHA384 ? i3[i] : (U64)i2[i] << 32 | i5[i];
    }
}
static void HashBlock(HASH *h, const BYTE *b)
{
    int i;
    if (h->kind >= H_SHA384) {
        U64 w[80], s[8], a, c;
        for (i = 0; i < 16; i++) w[i] = (U64)Be4(b + 8 * i) << 32 | Be4(b + 8 * i + 4);
        for (; i < 80; i++) w[i] = w[i-16] + w[i-7] + (ROR64(w[i-15], 1) ^ ROR64(w[i-15], 8) ^ w[i-15] >> 7) + (ROR64(w[i-2], 19) ^ ROR64(w[i-2], 61) ^ w[i-2] >> 6);
        for (i = 0; i < 8; i++) s[i] = h->q[i];
        for (i = 0; i < 80; i++) {
            a = s[7] + (ROR64(s[4], 14) ^ ROR64(s[4], 18) ^ ROR64(s[4], 41)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + w[i]
                + (i < 64 ? (U64)K256[i] << 32 | K512L[i] : K512T[i - 64]);
            c = (ROR64(s[0], 28) ^ ROR64(s[0], 34) ^ ROR64(s[0], 39)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = s[3] + a; s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = a + c;
        }
        for (i = 0; i < 8; i++) h->q[i] += s[i];
    } else if (h->kind == H_SHA256) {
        DWORD w[64], s[8], a, c;
        for (i = 0; i < 16; i++) w[i] = Be4(b + 4 * i);
        for (; i < 64; i++) w[i] = w[i-16] + w[i-7] + (ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ w[i-15] >> 3) + (ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ w[i-2] >> 10);
        for (i = 0; i < 8; i++) s[i] = h->d[i];
        for (i = 0; i < 64; i++) {
            a = s[7] + (ROR(s[4], 6) ^ ROR(s[4], 11) ^ ROR(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K256[i] + w[i];
            c = (ROR(s[0], 2) ^ ROR(s[0], 13) ^ ROR(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = s[3] + a; s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = a + c;
        }
        for (i = 0; i < 8; i++) h->d[i] += s[i];
    } else if (h->kind == H_SHA1) {
        DWORD w[80], s[5], t;
        for (i = 0; i < 16; i++) w[i] = Be4(b + 4 * i);
        for (; i < 80; i++) w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        for (i = 0; i < 5; i++) s[i] = h->d[i];
        for (i = 0; i < 80; i++) {
            t = i < 20 ? ((s[1] & s[2]) | (~s[1] & s[3])) + 0x5a827999 : i < 40 ? (s[1] ^ s[2] ^ s[3]) + 0x6ed9eba1
                : i < 60 ? ((s[1] & s[2]) | (s[1] & s[3]) | (s[2] & s[3])) + 0x8f1bbcdc : (s[1] ^ s[2] ^ s[3]) + 0xca62c1d6;
            t += ROL(s[0], 5) + s[4] + w[i];
            s[4] = s[3]; s[3] = s[2]; s[2] = ROL(s[1], 30); s[1] = s[0]; s[0] = t;
        }
        for (i = 0; i < 5; i++) h->d[i] += s[i];
    } else {
        static const BYTE r[16] = { 7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21 }; const DWORD *w = (const DWORD *)b; DWORD s[4], f, t; int g;
        for (i = 0; i < 4; i++) s[i] = h->d[i];
        for (i = 0; i < 64; i++) {
            if (i < 16) { f = (s[1] & s[2]) | (~s[1] & s[3]); g = i; } else if (i < 32) { f = (s[3] & s[1]) | (~s[3] & s[2]); g = 5 * i + 1; }
            else if (i < 48) { f = s[1] ^ s[2] ^ s[3]; g = 3 * i + 5; } else { f = s[2] ^ (s[1] | ~s[3]); g = 7 * i; }
            t = s[3]; s[3] = s[2]; s[2] = s[1]; s[1] += ROL(s[0] + f + KMD5[i] + w[g & 15], r[(i >> 4) * 4 + (i & 3)]); s[0] = t;
        }
        for (i = 0; i < 4; i++) h->d[i] += s[i];
    }
}
static void HashAdd(HASH *h, const BYTE *b, DWORD n)
{
    DWORD size = h->kind >= H_SHA384 ? 128 : 64, k;
    h->total += n;
    while (n) {
        if (!h->fill && n >= size) { HashBlock(h, b); b += size; n -= size; continue; }
        k = size - h->fill; if (k > n) k = n;
        __movsb(h->buf + h->fill, b, k); h->fill += k; b += k; n -= k;
        if (h->fill == size) { HashBlock(h, h->buf); h->fill = 0; }
    }
}
static void HashEnd(HASH *h, BYTE *out)
{
    DWORD size = h->kind >= H_SHA384 ? 128 : 64, i, n = HashSize(h->kind); U64 bits = h->total * 8;
    h->buf[h->fill++] = 0x80;
    if (h->fill > size - size / 8) { while (h->fill < size) h->buf[h->fill++] = 0; HashBlock(h, h->buf); h->fill = 0; }
    while (h->fill < size) h->buf[h->fill++] = 0;
    for (i = 0; i < 8; i++) { h->buf[h->kind == H_MD5 ? 56 + i : size - 1 - i] = (BYTE)bits; bits >>= 8; }
    HashBlock(h, h->buf);
    for (i = 0; i < n; i++) out[i] = h->kind == H_MD5 ? (BYTE)(h->d[i / 4] >> 8 * (i & 3))
        : h->kind < H_SHA384 ? (BYTE)(h->d[i / 4] >> (24 - 8 * (i & 3))) : (BYTE)(h->q[i / 8] >> (56 - 8 * (i & 7)));
}
static int HashKind(LPCWSTR n)
{
    static const WCHAR *const names[] = { L"MD5", L"SHA1", L"SHA256", L"SHA384", L"SHA512", L"RSA" }; int i;
    for (i = 0; n && i < 6; i++) if (!lstrcmpiW(n, names[i])) return i + 1;
    return 0;
}

typedef struct { DWORD magic; int kind; HASH h; } CGOBJ;             /* a provider or a hash */
typedef struct { DWORD magic, limbs, bytes, e, n[128]; } CGKEY;      /* an RSA public key of up to 4096 bits */
#define NT_BADPARAM ((NTSTATUS)0xC000000D)
#define NT_BADHANDLE ((NTSTATUS)0xC0000008)
#define NT_NOMEM ((NTSTATUS)0xC0000017)
#define NT_SMALL ((NTSTATUS)0xC0000023)
#define NT_NOTFOUND ((NTSTATUS)0xC0000225)
#define NT_BADSIG ((NTSTATUS)0xC000A000)
NTSTATUS WINAPI s_BCryptOpenAlgorithmProvider(void **out, LPCWSTR alg, LPCWSTR impl, ULONG f)
{
    CGOBJ *o; int kind; REAL("bcrypt", "BCryptOpenAlgorithmProvider")
    if (p) return ((NTSTATUS(WINAPI*)(void**,LPCWSTR,LPCWSTR,ULONG))p)(out, alg, impl, f);
    if (!out || !alg) return NT_BADPARAM;
    *out = NULL; kind = HashKind(alg);
    if (!kind || (f & 8)) return NT_NOTFOUND;                        /* 8: keyed hashes, which setup does not use */
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o); if (!o) return NT_NOMEM;
    o->magic = 'ALG1'; o->kind = kind; *out = o; return 0;
}
static NTSTATUS CgFree(void *o, DWORD magic)
{ if (!o || *(DWORD *)o != magic) return NT_BADHANDLE; *(DWORD *)o = 0; HeapFree(GetProcessHeap(), 0, o); return 0; }
NTSTATUS WINAPI s_BCryptCloseAlgorithmProvider(void *o, ULONG f)
{ REAL("bcrypt", "BCryptCloseAlgorithmProvider") return p ? ((NTSTATUS(WINAPI*)(void*,ULONG))p)(o, f) : CgFree(o, 'ALG1'); }
NTSTATUS WINAPI s_BCryptDestroyHash(void *o)
{ REAL("bcrypt", "BCryptDestroyHash") return p ? ((NTSTATUS(WINAPI*)(void*))p)(o) : CgFree(o, 'HSH1'); }
NTSTATUS WINAPI s_BCryptDestroyKey(void *o)
{ REAL("bcrypt", "BCryptDestroyKey") return p ? ((NTSTATUS(WINAPI*)(void*))p)(o) : CgFree(o, 'KEY1'); }
NTSTATUS WINAPI s_BCryptGetProperty(CGOBJ *o, LPCWSTR name, BYTE *out, ULONG cb, ULONG *got, ULONG f)
{
    DWORD v; REAL("bcrypt", "BCryptGetProperty")
    if (p) return ((NTSTATUS(WINAPI*)(void*,LPCWSTR,BYTE*,ULONG,ULONG*,ULONG))p)(o, name, out, cb, got, f);
    if (!o || (o->magic != 'ALG1' && o->magic != 'HSH1')) return NT_BADHANDLE;
    if (!name || !got) return NT_BADPARAM;
    if (!lstrcmpW(name, L"ObjectLength")) v = sizeof(CGOBJ);
    else if (!lstrcmpW(name, L"HashDigestLength")) v = HashSize(o->kind);
    else if (!lstrcmpW(name, L"HashBlockLength")) v = o->kind >= H_SHA384 ? 128 : 64;
    else return (NTSTATUS)0xC00000BB;
    *got = 4; if (!out) return 0;
    if (cb < 4) return NT_SMALL;
    *(DWORD *)out = v; return 0;
}
NTSTATUS WINAPI s_BCryptCreateHash(CGOBJ *a, void **out, BYTE *mem, ULONG cb, BYTE *key, ULONG ck, ULONG f)
{
    CGOBJ *o; REAL("bcrypt", "BCryptCreateHash")
    if (p) return ((NTSTATUS(WINAPI*)(void*,void**,BYTE*,ULONG,BYTE*,ULONG,ULONG))p)(a, out, mem, cb, key, ck, f);
    if (!a || a->magic != 'ALG1' || a->kind == H_RSA) return NT_BADHANDLE;
    if (!out || ck) return NT_BADPARAM;
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o); if (!o) return NT_NOMEM;
    o->magic = 'HSH1'; o->kind = a->kind; HashInit(&o->h, a->kind); *out = o; return 0;
}
NTSTATUS WINAPI s_BCryptHashData(CGOBJ *o, const BYTE *b, ULONG n, ULONG f)
{
    REAL("bcrypt", "BCryptHashData") if (p) return ((NTSTATUS(WINAPI*)(void*,const BYTE*,ULONG,ULONG))p)(o, b, n, f);
    if (!o || o->magic != 'HSH1') return NT_BADHANDLE;
    HashAdd(&o->h, b, n); return 0;
}
NTSTATUS WINAPI s_BCryptFinishHash(CGOBJ *o, BYTE *out, ULONG n, ULONG f)
{
    REAL("bcrypt", "BCryptFinishHash") if (p) return ((NTSTATUS(WINAPI*)(void*,BYTE*,ULONG,ULONG))p)(o, out, n, f);
    if (!o || o->magic != 'HSH1') return NT_BADHANDLE;
    if (!out || n != HashSize(o->kind)) return NT_BADPARAM;
    HashEnd(&o->h, out); return 0;
}
NTSTATUS WINAPI s_BCryptImportKeyPair(CGOBJ *a, void *wrap, LPCWSTR type, void **out, const BYTE *b, ULONG cb, ULONG f)
{
    const DWORD *q = (const DWORD *)b; CGKEY *k; DWORD i;           /* magic, bits, size of e, size of n; e and n, high byte first */
    REAL("bcrypt", "BCryptImportKeyPair")
    if (p) return ((NTSTATUS(WINAPI*)(void*,void*,LPCWSTR,void**,const BYTE*,ULONG,ULONG))p)(a, wrap, type, out, b, cb, f);
    if (!a || a->magic != 'ALG1' || a->kind != H_RSA) return NT_BADHANDLE;
    if (!out || !type || !b || cb < 24 || lstrcmpW(type, L"RSAPUBLICBLOB") || q[0] != 0x31415352 || !q[2] || q[2] > 4
        || !q[3] || q[3] > 512 || cb < 24 + q[2] + q[3]) return NT_BADPARAM;
    k = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *k); if (!k) return NT_NOMEM;
    k->magic = 'KEY1'; k->bytes = q[3]; k->limbs = (q[3] + 3) / 4; b += 24;
    for (i = 0; i < q[2]; i++) k->e = k->e << 8 | *b++;
    for (i = 0; i < q[3]; i++) k->n[i / 4] |= (DWORD)b[q[3] - 1 - i] << 8 * (i & 3);
    *out = k; return 0;
}
/* r = 2r + (add ? b : 0), less n as often as it takes */
static void ModStep(DWORD *r, const DWORD *b, const DWORD *n, DWORD c)
{
    DWORD i, carry, pass; U64 t; __int64 s;
    for (pass = 0; pass < 2; pass++) {
        const DWORD *add = pass ? b : r; if (!add) return;
        for (carry = i = 0; i < c; i++) { t = (U64)r[i] + add[i] + carry; r[i] = (DWORD)t; carry = (DWORD)(t >> 32); }
        if (!carry) { for (i = c; i && r[i-1] == n[i-1]; i--) ; if (i && r[i-1] < n[i-1]) continue; }
        for (s = 0, i = 0; i < c; i++) { s += (__int64)r[i] - n[i]; r[i] = (DWORD)s; s >>= 32; }
    }
}
static void ModMul(DWORD *out, const DWORD *a, const DWORD *b, const DWORD *n, DWORD c)
{ DWORD r[128], i; for (i = 0; i < c; i++) r[i] = 0;
  for (i = c * 32; i-- > 0; ) ModStep(r, a[i / 32] >> (i & 31) & 1 ? b : NULL, n, c);
  for (i = 0; i < c; i++) out[i] = r[i]; }
NTSTATUS WINAPI s_BCryptVerifySignature(CGKEY *k, void *pad, const BYTE *hash, ULONG ch, const BYTE *sig, ULONG cs, ULONG f)
{
    static const BYTE oid[5][19] = {                                 /* what stands before the hash; the first byte is the length */
        { 18, 0x30,0x20,0x30,0x0c,6,8,0x2a,0x86,0x48,0x86,0xf7,0x0d,2,5,5,0,4,0x10 }, { 15, 0x30,0x21,0x30,9,6,5,0x2b,0x0e,3,2,0x1a,5,0,4,0x14 },
        { 0, 0x30,0x31,0x30,0x0d,6,9,0x60,0x86,0x48,1,0x65,3,4,2,1,5,0,4 }, { 0, 0x30,0x41,0x30,0x0d,6,9,0x60,0x86,0x48,1,0x65,3,4,2,2,5,0,4 },
        { 0, 0x30,0x51,0x30,0x0d,6,9,0x60,0x86,0x48,1,0x65,3,4,2,3,5,0,4 } };
    DWORD base[128], r[128], i, c, j, np; BYTE want[512]; int kind = 0;
    REAL("bcrypt", "BCryptVerifySignature")
    if (p) return ((NTSTATUS(WINAPI*)(void*,void*,const BYTE*,ULONG,const BYTE*,ULONG,ULONG))p)(k, pad, hash, ch, sig, cs, f);
    if (!k || k->magic != 'KEY1') return NT_BADHANDLE;
    if (!pad || !hash || !sig || f != 2) return NT_BADPARAM;         /* 2: PKCS #1 padding */
    if (*(LPCWSTR *)pad && !(kind = HashKind(*(LPCWSTR *)pad))) return NT_BADPARAM;
    if (kind == H_RSA || (kind && ch != HashSize(kind)) || cs != k->bytes) return NT_BADSIG;
    np = !kind ? 0 : kind < H_SHA256 ? oid[kind - 1][0] : 19;
    c = k->limbs;
    if (cs < np + ch + 11 || !k->e) return NT_BADSIG;
    for (i = 0; i < c; i++) base[i] = 0;
    for (i = 0; i < cs; i++) base[i / 4] |= (DWORD)sig[cs - 1 - i] << 8 * (i & 3);
    for (i = c; i && base[i-1] == k->n[i-1]; i--) ;
    if (!i || base[i-1] > k->n[i-1]) return NT_BADSIG;
    for (i = 0; i < c; i++) r[i] = base[i];
    for (j = 31; !(k->e >> j & 1); j--) ;
    while (j--) { ModMul(r, r, r, k->n, c); if (k->e >> j & 1) ModMul(r, r, base, k->n, c); }
    want[0] = 0; want[1] = 1;
    for (i = 2; i < cs - np - ch - 1; i++) want[i] = 0xFF;
    want[i++] = 0;
    for (j = 0; j < np; j++) want[i++] = np == 19 && j == 18 ? (BYTE)HashSize(kind) : oid[kind - 1][j + 1];
    for (j = 0; j < ch; j++) want[i++] = hash[j];
    for (i = j = 0; i < cs; i++) j |= want[cs - 1 - i] ^ (BYTE)(r[i / 4] >> 8 * (i & 3));
    return j ? NT_BADSIG : 0;
}
BOOL WINAPI s_CryptHashCertificate2(LPCWSTR alg, DWORD f, void *res, const BYTE *b, DWORD n, BYTE *out, DWORD *cb)
{
    HASH h; int kind; DWORD have; REAL("crypt32", "CryptHashCertificate2")
    if (p) return ((BOOL(WINAPI*)(LPCWSTR,DWORD,void*,const BYTE*,DWORD,BYTE*,DWORD*))p)(alg, f, res, b, n, out, cb);
    kind = HashKind(alg); if (!kind || kind == H_RSA || !cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    have = *cb; *cb = HashSize(kind); if (!out) return TRUE;
    if (have < *cb) { SetLastError(ERROR_MORE_DATA); return FALSE; }
    HashInit(&h, kind); HashAdd(&h, b, n); HashEnd(&h, out); return TRUE;
}
/* A service's identity is the hash of its name in capitals */
NTSTATUS WINAPI s_RtlCreateServiceSid(const USTR *name, BYTE *sid, ULONG *cb)
{
    HASH h; WCHAR c; ULONG i, have; REAL("ntdll", "RtlCreateServiceSid")
    if (p) return ((NTSTATUS(WINAPI*)(const USTR*,BYTE*,ULONG*))p)(name, sid, cb);
    if (!name || !cb) return NT_BADPARAM;
    have = *cb; *cb = 32; if (!sid || have < 32) return NT_SMALL;
    HashInit(&h, H_SHA1);
    for (i = 0; i < name->Length / 2u; i++) { c = name->Buffer[i]; LCMapStringW(0x409, LCMAP_UPPERCASE, &c, 1, &c, 1); HashAdd(&h, (BYTE *)&c, 2); }
    for (i = 0; i < 12; i++) sid[i] = 0;
    sid[0] = 1; sid[1] = 6; sid[7] = 5; sid[8] = 80; HashEnd(&h, sid + 12); return 0;
}

/* ---- kernel32 ---------------------------------------------------------- */
void WINAPI s_AcquireSRWLockExclusive(void *volatile *l)
{ DWORD n = 0; REAL("kernel32", "AcquireSRWLockExclusive") if (p) { ((void(WINAPI*)(void*volatile*))p)(l); return; }
  while (InterlockedCompareExchangePointer(l, (void *)1, NULL)) Sleep(n++ < 100 ? 0 : 1); }
void WINAPI s_ReleaseSRWLockExclusive(void *volatile *l)
{ REAL("kernel32", "ReleaseSRWLockExclusive") if (p) ((void(WINAPI*)(void*volatile*))p)(l); else InterlockedExchangePointer(l, NULL); }
/* The low two bits: 0 = not begun, 1 = being done, 2 = done. The rest is the caller's value. */
BOOL WINAPI s_InitOnceBeginInitialize(void *volatile *o, DWORD f, PBOOL pending, void **ctx)
{
    ULONG_PTR v; REAL("kernel32", "InitOnceBeginInitialize")
    if (p) return ((BOOL(WINAPI*)(void*volatile*,DWORD,PBOOL,void**))p)(o, f, pending, ctx);
    for (;;) {
        v = (ULONG_PTR)*o;
        if ((v & 3) == 2) { *pending = FALSE; if (ctx) *ctx = (void *)(v & ~(ULONG_PTR)3); return TRUE; }
        if (f & 1) { *pending = TRUE; SetLastError(ERROR_GEN_FAILURE); return FALSE; }              /* only asking */
        if (!v && !InterlockedCompareExchangePointer(o, (void *)1, NULL)) { *pending = TRUE; return TRUE; }
        Sleep(1);
    }
}
BOOL WINAPI s_InitOnceComplete(void *volatile *o, DWORD f, void *ctx)
{ REAL("kernel32", "InitOnceComplete") if (p) return ((BOOL(WINAPI*)(void*volatile*,DWORD,void*))p)(o, f, ctx);
  InterlockedExchangePointer(o, f & 4 ? NULL : (void *)((ULONG_PTR)ctx | 2)); return TRUE; }
/* Older systems choose the language of the texts by themselves */
BOOL WINAPI s_SetThreadPreferredUILanguages(DWORD f, LPCWSTR list, PULONG n)
{ ULONG c = 0; REAL("kernel32", "SetThreadPreferredUILanguages") if (p) return ((BOOL(WINAPI*)(DWORD,LPCWSTR,PULONG))p)(f, list, n);
  while (list && *list) { list += lstrlenW(list) + 1; c++; } if (n) *n = c; return TRUE; }
BOOL WINAPI s_SetThreadErrorMode(DWORD m, LPDWORD old)
{ DWORD o; REAL("kernel32", "SetThreadErrorMode") if (p) return ((BOOL(WINAPI*)(DWORD,LPDWORD))p)(m, old);
  o = SetErrorMode(m); if (old) *old = o; return TRUE; }
NTSTATUS WINAPI s_RtlSetThreadErrorMode(ULONG m, PULONG old)
{ REAL("ntdll", "RtlSetThreadErrorMode") if (p) return ((NTSTATUS(WINAPI*)(ULONG,PULONG))p)(m, old); if (old) *old = 0; return 0; }
int WINAPI s_ResolveLocaleName(LPCWSTR in, LPWSTR out, int cch)      /* "en" or "en-XX" to "en-US" */
{
    WCHAR t[32]; int i, k, n = 0; DWORD prim; REAL("kernel32", "ResolveLocaleName")
    if (p) return ((int(WINAPI*)(LPCWSTR,LPWSTR,int))p)(in, out, cch);
    if (!in) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    for (i = 0; i < 2 && !n; i++) for (prim = 1; prim < 0x92 && !n; prim++) {   /* the whole name first, then the language */
        if (!i) { DWORD sub; for (sub = 1; sub < 21 && !n; sub++) if (LocaleText(sub << 10 | prim, t) && !lstrcmpiW(t, in)) n = lstrlenW(t) + 1; }
        else if (LocaleText(0x400 | prim, t)) { for (k = 0; t[k] && t[k] != '-' && (t[k] | 32) == (in[k] | 32); k++) ; if (t[k] == '-' && (!in[k] || in[k] == '-')) n = lstrlenW(t) + 1; }
    }
    if (!n) { t[0] = 0; n = 1; }
    if (!cch) return n;
    if (cch < n || !out) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    lstrcpyW(out, t); return n;
}
BOOL WINAPI s_GetProductInfo(DWORD a, DWORD b, DWORD c, DWORD d, PDWORD type)
{ REAL("kernel32", "GetProductInfo") if (p) return ((BOOL(WINAPI*)(DWORD,DWORD,DWORD,DWORD,PDWORD))p)(a, b, c, d, type);
  if (type) *type = 0x30; return TRUE; }                              /* Professional, the only kind upgraded from there */
BOOL WINAPI s_QueryFullProcessImageNameW(HANDLE h, DWORD f, LPWSTR out, PDWORD n)
{ DWORD r; FARPROC g; REAL("kernel32", "QueryFullProcessImageNameW") if (p) return ((BOOL(WINAPI*)(HANDLE,DWORD,LPWSTR,PDWORD))p)(h, f, out, n);
  g = Real("psapi", "GetModuleFileNameExW"); r = g ? ((DWORD(WINAPI*)(HANDLE,HMODULE,LPWSTR,DWORD))g)(h, NULL, out, *n) : 0;
  if (r) *n = r; return r != 0; }
BYTE WINAPI s_CreateSymbolicLinkW(LPCWSTR link, LPCWSTR to, DWORD f)
{ REAL("kernel32", "CreateSymbolicLinkW") if (p) return ((BYTE(WINAPI*)(LPCWSTR,LPCWSTR,DWORD))p)(link, to, f);
  SetLastError(ERROR_INVALID_FUNCTION); return FALSE; }
void WINAPI s_RaiseFailFastException(EXCEPTION_RECORD *r, CONTEXT *c, DWORD f)
{ REAL("kernel32", "RaiseFailFastException") if (p) ((void(WINAPI*)(EXCEPTION_RECORD*,CONTEXT*,DWORD))p)(r, c, f);
  TerminateProcess(GetCurrentProcess(), r ? r->ExceptionCode : 0xC0000602); }
DWORD WINAPI s_GetFinalPathNameByHandleW(HANDLE h, LPWSTR out, DWORD cch, DWORD f)
{
    typedef struct { USHORT len, max; wchar_t *s; } US;
    static const WCHAR unc[] = L"\\Device\\LanmanRedirector\\", root[] = L"\\\\?\\GLOBALROOT"; WCHAR dev[3] = L"A:", to[MAX_PATH]; const WCHAR *tail, *front = NULL; US *u;
    ULONG got = 0; DWORD i, k, n = 0; REAL("kernel32", "GetFinalPathNameByHandleW")
    if (p) return ((DWORD(WINAPI*)(HANDLE,LPWSTR,DWORD,DWORD))p)(h, out, cch, f);
    u = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x4100); if (!u) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (s_NtQueryObject(h, 1, u, 0x4000, &got) < 0 || !u->s) { HeapFree(GetProcessHeap(), 0, u); SetLastError(ERROR_INVALID_HANDLE); return 0; }
    u->s[u->len / 2] = 0; tail = u->s;
    if (!(f & 2)) {
        for (i = 0; i < 26 && !front; i++) {
            dev[0] = (WCHAR)('A' + i); if (!QueryDosDeviceW(dev, to, MAX_PATH)) continue;
            for (k = 0; to[k] && (to[k] | 32) == (tail[k] | 32); k++) ;
            if (!to[k] && (tail[k] == '\\' || !tail[k])) { tail += k; front = f & 4 ? L"" : L"\\\\?\\"; }
        }
        if (!front) {
            for (k = 0; unc[k] && unc[k] == tail[k]; k++) ;
            dev[0] = 0; if (!unc[k]) { tail += k - 1; front = L"\\\\?\\UNC"; } else front = root;
        }
        if (f & 4) dev[0] = 0;
    } else { front = L""; dev[0] = 0; }
    n = lstrlenW(front) + lstrlenW(dev) + lstrlenW(tail);
    if (n < cch) { lstrcpyW(out, front); lstrcatW(out, dev); lstrcatW(out, tail); } else n++;
    HeapFree(GetProcessHeap(), 0, u); return n;
}
BOOL WINAPI s_GetVolumeInformationByHandleW(HANDLE h, LPWSTR name, DWORD cn, LPDWORD serial, LPDWORD maxlen, LPDWORD flags, LPWSTR fs, DWORD cf)
{
    struct { LARGE_INTEGER made; ULONG serial, len; BOOLEAN objects; WCHAR label[300]; } v; struct { ULONG flags; LONG max; ULONG len; WCHAR name[300]; } a;
    ULONG_PTR io[2]; NTSTATUS st; FARPROC q; ULONG i; REAL("kernel32", "GetVolumeInformationByHandleW")
    if (p) return ((BOOL(WINAPI*)(HANDLE,LPWSTR,DWORD,LPDWORD,LPDWORD,LPDWORD,LPWSTR,DWORD))p)(h, name, cn, serial, maxlen, flags, fs, cf);
    q = Real("ntdll", "NtQueryVolumeInformationFile"); v.len = a.len = 0;
#define VOL(b, c) ((NTSTATUS(WINAPI*)(HANDLE,void*,void*,ULONG,ULONG))q)(h, io, &b, sizeof b - 2, c)
    if ((st = VOL(v, 1)) < 0 || (st = VOL(a, 5)) < 0) { SetLastError(s_RtlNtStatusToDosErrorNoTeb(st)); return FALSE; }
    if (serial) *serial = v.serial; if (maxlen) *maxlen = a.max; if (flags) *flags = a.flags;
    if ((name && v.len / 2 >= cn) || (fs && a.len / 2 >= cf)) { SetLastError(ERROR_BAD_LENGTH); return FALSE; }
    if (name) { for (i = 0; i < v.len / 2; i++) name[i] = v.label[i]; name[i] = 0; }
    if (fs) { for (i = 0; i < a.len / 2; i++) fs[i] = a.name[i]; fs[i] = 0; }
    return TRUE;
}

/* ---- event tracing: nobody listens on older systems --------------------- */
ULONG WINAPI s_EventRegister(LPCGUID id, void *fn, void *ctx, ULONG64 *h)
{ REAL("advapi32", "EventRegister") if (p) return ((ULONG(WINAPI*)(LPCGUID,void*,void*,ULONG64*))p)(id, fn, ctx, h); if (h) *h = 0; return 0; }
ULONG WINAPI s_EventUnregister(ULONG64 h)
{ REAL("advapi32", "EventUnregister") return p ? ((ULONG(WINAPI*)(ULONG64))p)(h) : 0; }
ULONG WINAPI s_EventWriteTransfer(ULONG64 h, const void *d, LPCGUID a, LPCGUID b, ULONG n, void *u)
{ REAL("advapi32", "EventWriteTransfer") return p ? ((ULONG(WINAPI*)(ULONG64,const void*,LPCGUID,LPCGUID,ULONG,void*))p)(h, d, a, b, n, u) : 0; }
ULONG WINAPI s_EventSetInformation(ULONG64 h, int c, void *i, ULONG n)
{ REAL("advapi32", "EventSetInformation") return p ? ((ULONG(WINAPI*)(ULONG64,int,void*,ULONG))p)(h, c, i, n) : ERROR_NOT_SUPPORTED; }
ULONG WINAPI s_EventActivityIdControl(ULONG c, GUID *id)
{ static LONG next; LARGE_INTEGER t; REAL("advapi32", "EventActivityIdControl") if (p) return ((ULONG(WINAPI*)(ULONG,GUID*))p)(c, id);
  if (id && c != 2) { QueryPerformanceCounter(&t); *id = *(const GUID *)L"\0\0\0\0\0\0\0"; if (c >= 3) { id->Data1 = InterlockedIncrement(&next); *(LARGE_INTEGER *)id->Data4 = t; } }
  return 0; }
ULONG WINAPI s_EtwEventWrite(ULONG64 h, const void *d, ULONG n, void *u)
{ REAL("ntdll", "EtwEventWrite") return p ? ((ULONG(WINAPI*)(ULONG64,const void*,ULONG,void*))p)(h, d, n, u) : 0; }
ULONG WINAPI s_EtwRegisterTraceGuidsW(void *fn, void *ctx, LPCGUID id, ULONG n, void *g, LPCWSTR a, LPCWSTR b, ULONG64 *h)
{ REAL("ntdll", "EtwRegisterTraceGuidsW") if (p) return ((ULONG(WINAPI*)(void*,void*,LPCGUID,ULONG,void*,LPCWSTR,LPCWSTR,ULONG64*))p)(fn, ctx, id, n, g, a, b, h);
  if (h) *h = 0; return 0; }
ULONG WINAPI s_EtwUnregisterTraceGuids(ULONG64 h)
{ REAL("ntdll", "EtwUnregisterTraceGuids") return p ? ((ULONG(WINAPI*)(ULONG64))p)(h) : 0; }
ULONG WINAPI s_EtwGetTraceEnableFlags(ULONG64 h)
{ REAL("ntdll", "EtwGetTraceEnableFlags") return p ? ((ULONG(WINAPI*)(ULONG64))p)(h) : 0; }
BYTE WINAPI s_EtwGetTraceEnableLevel(ULONG64 h)
{ REAL("ntdll", "EtwGetTraceEnableLevel") return p ? ((BYTE(WINAPI*)(ULONG64))p)(h) : 0; }
ULONG64 WINAPI s_EtwGetTraceLoggerHandle(void *b)
{ REAL("ntdll", "EtwGetTraceLoggerHandle") return p ? ((ULONG64(WINAPI*)(void*))p)(b) : (ULONG64)-1; }

/* ---- ntdll ------------------------------------------------------------- */
NTSTATUS WINAPI s_NtUnloadKey2(void *oa, ULONG f)
{ REAL("ntdll", "NtUnloadKey2") if (p) return ((NTSTATUS(WINAPI*)(void*,ULONG))p)(oa, f);
  return ((NTSTATUS(WINAPI*)(void*))Real("ntdll", "NtUnloadKey"))(oa); }
NTSTATUS WINAPI s_RtlReportException(EXCEPTION_RECORD *r, CONTEXT *c, ULONG f)
{ REAL("ntdll", "RtlReportException") return p ? ((NTSTATUS(WINAPI*)(EXCEPTION_RECORD*,CONTEXT*,ULONG))p)(r, c, f) : (NTSTATUS)0xC0000002; }
/* Type, name and language, and where they lead */
NTSTATUS WINAPI s_LdrResSearchResource(void *mod, ULONG_PTR *id, ULONG n, ULONG f, void **res, ULONG *size, WCHAR *lang, ULONG *clang)
{
    void *entry = NULL; NTSTATUS st; ULONG_PTR ids[3] = { 0 }; ULONG i; REAL("ntdll", "LdrResSearchResource")
    if (p) return ((NTSTATUS(WINAPI*)(void*,ULONG_PTR*,ULONG,ULONG,void**,ULONG*,WCHAR*,ULONG*))p)(mod, id, n, f, res, size, lang, clang);
    if (!id || n < 2 || n > 3) return NT_BADPARAM;
    for (i = 0; i < n; i++) ids[i] = id[i];
    st = ((NTSTATUS(WINAPI*)(void*,ULONG_PTR*,ULONG,void**))Real("ntdll", "LdrFindResource_U"))(mod, ids, 3, &entry);
    if (st >= 0) st = ((NTSTATUS(WINAPI*)(void*,void*,void**,ULONG*))Real("ntdll", "LdrAccessResource"))(mod, entry, res, size);
    return st;
}

NTSTATUS WINAPI s_EtwTraceMessageVa(ULONG64 h, ULONG f, LPCGUID g, USHORT n, va_list a)
{ REAL("ntdll", "EtwTraceMessageVa") return p ? ((NTSTATUS(WINAPI*)(ULONG64,ULONG,LPCGUID,USHORT,va_list))p)(h, f, g, n, a) : 0; }
/* No API set exists on systems that do not know the question */
NTSTATUS WINAPI s_ApiSetQueryApiSetPresence(void *name, BYTE *there)
{ REAL("ntdll", "ApiSetQueryApiSetPresence") if (p) return ((NTSTATUS(WINAPI*)(void*,BYTE*))p)(name, there); *there = 0; return 0; }

/* ---- calls to DLLs that are loaded when first needed --------------------- */
static FARPROC FindImport(const char *dll, const char *fn);
void * WINAPI s_ResolveDelayLoadedAPI(char *m, const DWORD *d, void *dllhook, void *syshook, IMAGE_THUNK_DATA *slot, ULONG f)
{
    IMAGE_THUNK_DATA *name; const char *dll, *fn; FARPROC r; DWORD old;        /* d: attributes, DLL name, module, table, names... */
    REAL("kernel32", "ResolveDelayLoadedAPI")
    if (p) return ((void*(WINAPI*)(char*,const DWORD*,void*,void*,IMAGE_THUNK_DATA*,ULONG))p)(m, d, dllhook, syshook, slot, f);
    dll = m + d[1]; name = (IMAGE_THUNK_DATA *)(m + d[4]) + (slot - (IMAGE_THUNK_DATA *)(m + d[3]));
    fn = IMAGE_SNAP_BY_ORDINAL(name->u1.Ordinal) ? (const char *)(ULONG_PTR)IMAGE_ORDINAL(name->u1.Ordinal) : m + (DWORD)name->u1.AddressOfData + 2;
    r = FindImport(dll, fn);
    if (r) { if (VirtualProtect(slot, sizeof *slot, PAGE_READWRITE, &old)) { slot->u1.Function = (ULONG_PTR)r; VirtualProtect(slot, sizeof *slot, old, &old); } return (void *)r; }
    if (syshook) return ((void*(WINAPI*)(LPCSTR,LPCSTR))syshook)(dll, fn);
    SetLastError(ERROR_PROC_NOT_FOUND); return NULL;
}

/* The settings plug-ins for older systems load these when first needed, but the older systems lack them.
   The failures are ones the plug-ins expect; what they would have set stays at the new system's default. */
HRESULT WINAPI s_SHEvaluateSystemCommandTemplate(LPCWSTR t, LPWSTR *app, LPWSTR *line, LPWSTR *args)
{ REAL("shell32", "SHEvaluateSystemCommandTemplate") if (p) return ((HRESULT(WINAPI*)(LPCWSTR,LPWSTR*,LPWSTR*,LPWSTR*))p)(t, app, line, args);
  if (app) *app = NULL; if (line) *line = NULL; if (args) *args = NULL; return E_NOTIMPL; }
HRESULT WINAPI s_SHGetFolderPathAndSubDirW(HWND w, int id, HANDLE tok, DWORD f, LPCWSTR sub, LPWSTR out)
{ HRESULT (WINAPI *get)(HWND, int, HANDLE, DWORD, LPWSTR); HRESULT r; size_t n;
  REAL("shell32", "SHGetFolderPathAndSubDirW") if (p) return ((HRESULT(WINAPI*)(HWND,int,HANDLE,DWORD,LPCWSTR,LPWSTR))p)(w, id, tok, f, sub, out);
  get = (void *)Real("shell32", "SHGetFolderPathW"); if (!get) return E_NOTIMPL;
  r = get(w, id, tok, f, out); if (FAILED(r) || !sub || !*sub) return r;
  n = lstrlenW(out); if (n + lstrlenW(sub) + 2 > MAX_PATH) return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
  out[n] = L'\\'; lstrcpyW(out + n + 1, sub);
  if ((id & 0x8000) && !CreateDirectoryW(out, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return HRESULT_FROM_WIN32(GetLastError());
  return GetFileAttributesW(out) == INVALID_FILE_ATTRIBUTES ? HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) : S_OK; }
HRESULT WINAPI s_PropVariantToUInt32(const void *v, ULONG *out)
{ REAL("propsys", "PropVariantToUInt32") if (p) return ((HRESULT(WINAPI*)(const void*,ULONG*))p)(v, out); if (out) *out = 0; return E_NOTIMPL; }
HRESULT WINAPI s_InitPropVariantFromBuffer(const void *b, UINT n, void *v)
{ REAL("propsys", "InitPropVariantFromBuffer") return p ? ((HRESULT(WINAPI*)(const void*,UINT,void*))p)(b, n, v) : E_NOTIMPL; }
BOOL WINAPI s_CryptBinaryToStringW(const BYTE *b, DWORD n, DWORD f, LPWSTR s, DWORD *c)
{ REAL("crypt32", "CryptBinaryToStringW") if (p) return ((BOOL(WINAPI*)(const BYTE*,DWORD,DWORD,LPWSTR,DWORD*))p)(b, n, f, s, c); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
BOOL WINAPI s_CryptStringToBinaryW(LPCWSTR s, DWORD n, DWORD f, BYTE *b, DWORD *c, DWORD *skip, DWORD *fl)
{ REAL("crypt32", "CryptStringToBinaryW") if (p) return ((BOOL(WINAPI*)(LPCWSTR,DWORD,DWORD,BYTE*,DWORD*,DWORD*,DWORD*))p)(s, n, f, b, c, skip, fl); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
DWORD WINAPI s_ConvertInterfaceAliasToLuid(LPCWSTR a, ULONG64 *luid)
{ REAL("iphlpapi", "ConvertInterfaceAliasToLuid") return p ? ((DWORD(WINAPI*)(LPCWSTR,ULONG64*))p)(a, luid) : ERROR_NOT_SUPPORTED; }
HRESULT WINAPI s_SLGetWindowsInformationDWORD(LPCWSTR n, DWORD *v)
{ REAL("slc", "SLGetWindowsInformationDWORD") return p ? ((HRESULT(WINAPI*)(LPCWSTR,DWORD*))p)(n, v) : E_NOTIMPL; }
static int strncmp_(const char *a, const char *b, int n)
{ while (n-- && (*a | 32) == (*b | 32)) { a++; b++; } return n >= 0; }
/* Asked when such a call finds nothing. NULL makes the caller raise an exception. */
void * WINAPI s_DelayLoadFailureHook(LPCSTR dll, LPCSTR fn)
{
    void *r = NULL; REAL("kernel32", "DelayLoadFailureHook")
    if ((ULONG_PTR)fn > 0xFFFF) {
        r = (void *)GetProcAddress(g_self, fn);
        if (!r && dll && (!strncmp_(dll, "ext-ms-", 7) || !strncmp_(dll, "api-ms-", 7))) r = (void *)FindImport("api-", fn);
        if (!r && dll && !lstrcmpiA(dll, "sspicli.dll")) r = (void *)Real("secur32", fn);   /* its older name */
    }
    return r ? r : p ? ((void*(WINAPI*)(LPCSTR,LPCSTR))p)(dll, fn) : NULL;
}
/* ---- things only newer systems have, for the settings plug-ins ----------- */
DWORD WINAPI s_MprFree(void *a) { REAL("mprapi", "MprConfigFreeRoutingDomainConfigEx") return p ? ((DWORD(WINAPI*)(void*))p)(a) : 0; }
DWORD WINAPI s_MprMulti(HANDLE h, PBOOL on)
{ REAL("mprapi", "MprConfigIsMultiTenancyEnabled") if (p) return ((DWORD(WINAPI*)(HANDLE,PBOOL))p)(h, on); if (on) *on = FALSE; return 0; }
DWORD WINAPI s_MprEnum(void *a, void *b, void *c, void *d)
{ REAL("mprapi", "MprConfigRoutingDomainEnumEx") return p ? ((DWORD(WINAPI*)(void*,void*,void*,void*))p)(a, b, c, d) : ERROR_NOT_SUPPORTED; }
DWORD WINAPI s_MprGet(void *a, void *b, void *c, void *d, void *e)
{ REAL("mprapi", "MprConfigRoutingDomainGetConfigEx") return p ? ((DWORD(WINAPI*)(void*,void*,void*,void*,void*))p)(a, b, c, d, e) : ERROR_NOT_SUPPORTED; }
DWORD WINAPI s_MprSet(void *a, void *b)
{ REAL("mprapi", "MprConfigRoutingDomainSetConfigEx") return p ? ((DWORD(WINAPI*)(void*,void*))p)(a, b) : ERROR_NOT_SUPPORTED; }
HRESULT WINAPI s_DevCreateObjectQuery(int t, ULONG f, ULONG n, void *a, ULONG m, void *b, void *fn, void *ctx, void **out)
{ REAL("cfgmgr32", "DevCreateObjectQuery") if (p) return ((HRESULT(WINAPI*)(int,ULONG,ULONG,void*,ULONG,void*,void*,void*,void**))p)(t, f, n, a, m, b, fn, ctx, out);
  if (out) *out = NULL; return E_NOTIMPL; }
void WINAPI s_DevCloseObjectQuery(void *h) { REAL("cfgmgr32", "DevCloseObjectQuery") if (p) ((void(WINAPI*)(void*))p)(h); }
HRESULT WINAPI s_SwDeviceCreate(LPCWSTR a, LPCWSTR b, void *c, ULONG n, void *d, void *fn, void *ctx, void **out)
{ REAL("cfgmgr32", "SwDeviceCreate") if (p) return ((HRESULT(WINAPI*)(LPCWSTR,LPCWSTR,void*,ULONG,void*,void*,void*,void**))p)(a, b, c, n, d, fn, ctx, out);
  if (out) *out = NULL; return E_NOTIMPL; }
void WINAPI s_SwDeviceClose(void *h) { REAL("cfgmgr32", "SwDeviceClose") if (p) ((void(WINAPI*)(void*))p)(h); }
int WINAPI s_WahEnableNonIFSHandleSupport(void)
{ REAL("ws2_32", "WahEnableNonIFSHandleSupport") return p ? ((int(WINAPI*)(void))p)() : 0; }
/* These have numbers only, and an older system may use the number for something else */
#define NEWNUMBER(fn, dll, num, args, call) HRESULT WINAPI fn args { static FARPROC p; \
    if (!p && *(volatile DWORD *)0x7FFE026C * 10 + *(volatile DWORD *)0x7FFE0270 >= 61) p = Real(dll, (LPCSTR)num); \
    return p ? ((HRESULT(WINAPI*)args)p) call : E_NOTIMPL; }
NEWNUMBER(s_Dwm127, "dwmapi", 127, (void *a), (a))
NEWNUMBER(s_Dwm131, "dwmapi", 131, (void *a, void *b), (a, b))
NEWNUMBER(s_Theme120, "uxtheme", 120, (void *a, void *b), (a, b))
NEWNUMBER(s_Theme122, "uxtheme", 122, (void *a, void *b), (a, b))
NEWNUMBER(s_Theme130, "uxtheme", 130, (void *a, void *b), (a, b))
NEWNUMBER(s_Prof104, "profapi", 104, (void *a, void *b, void *c, void *d), (a, b, c, d))
int __cdecl s_vsprintf_s(char *d, size_t n, const char *f, va_list a) { return s__vsnprintf_s(d, n, n, f, a); }
int __cdecl s__ultoa_s(unsigned long v, char *d, size_t n, int base)
{ wchar_t w[33]; size_t i; int e; if (!d || !n) return EINVAL_; e = s__ultow_s(v, w, n < 33 ? n : 33, base); if (e) { *d = 0; return e; }
  for (i = 0; (d[i] = (char)w[i]) != 0; i++) ; return 0; }
int __cdecl s__wmakepath_s(wchar_t *out, size_t n, const wchar_t *dr, const wchar_t *dir, const wchar_t *f, const wchar_t *ext)
{ wchar_t t[4 * MAX_PATH]; REAL("msvcrt", "_wmakepath_s") if (p) return ((int(__cdecl*)(wchar_t*,size_t,const wchar_t*,const wchar_t*,const wchar_t*,const wchar_t*))p)(out, n, dr, dir, f, ext);
  if ((dir && lstrlenW(dir) > 2 * MAX_PATH) || (f && lstrlenW(f) > MAX_PATH) || (ext && lstrlenW(ext) > MAX_PATH / 2)) { if (out && n) *out = 0; return ERANGE_; }
  ((void(__cdecl*)(wchar_t*,const wchar_t*,const wchar_t*,const wchar_t*,const wchar_t*))Real("msvcrt", "_wmakepath"))(t, dr, dir, f, ext);
  return s_wcscpy_s(out, n, t); }
int __cdecl s__wsplitpath_s(const wchar_t *in, wchar_t *dr, size_t a, wchar_t *dir, size_t b, wchar_t *f, size_t c, wchar_t *ext, size_t d)
{ wchar_t t[4][MAX_PATH]; int e = 0; REAL("msvcrt", "_wsplitpath_s")
  if (p) return ((int(__cdecl*)(const wchar_t*,wchar_t*,size_t,wchar_t*,size_t,wchar_t*,size_t,wchar_t*,size_t))p)(in, dr, a, dir, b, f, c, ext, d);
  if (!in || lstrlenW(in) >= MAX_PATH) return EINVAL_;
  ((void(__cdecl*)(const wchar_t*,wchar_t*,wchar_t*,wchar_t*,wchar_t*))Real("msvcrt", "_wsplitpath"))(in, t[0], t[1], t[2], t[3]);
  if (dr) e |= s_wcscpy_s(dr, a, t[0]); if (dir) e |= s_wcscpy_s(dir, b, t[1]); if (f) e |= s_wcscpy_s(f, c, t[2]); if (ext) e |= s_wcscpy_s(ext, d, t[3]);
  return e; }
#ifdef _M_IX86
void * __cdecl s___iob_func(void) { REAL("msvcrt", "__iob_func") return p ? ((void*(__cdecl*)(void))p)() : (void*)Real("msvcrt", "_iob"); }
/* An exception object that keeps the caller's text; older libraries can only copy the text */
void * __fastcall s_exception_noalloc(void *self, int edx, const char *const *text, int zero)
{ REAL("msvcrt", "??0exception@@QAE@ABQBDH@Z") if (p) return ((void*(__fastcall*)(void*,int,const char*const*,int))p)(self, 0, text, zero);
  return ((void*(__fastcall*)(void*,int,const char*const*))Real("msvcrt", "??0exception@@QAE@ABQBD@Z"))(self, 0, text); }
HRESULT WINAPI s_FilterLoad(LPCWSTR n) { REAL("fltlib", "FilterLoad") return p ? ((HRESULT(WINAPI*)(LPCWSTR))p)(n) : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); }
HRESULT WINAPI s_FilterAttach(LPCWSTR a, LPCWSTR b, LPCWSTR c, DWORD n, LPWSTR d)
{ REAL("fltlib", "FilterAttach") return p ? ((HRESULT(WINAPI*)(LPCWSTR,LPCWSTR,LPCWSTR,DWORD,LPWSTR))p)(a, b, c, n, d) : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); }
NTSTATUS WINAPI s_NtSaveKeyEx(HANDLE k, HANDLE f, ULONG fl)
{ REAL("ntdll", "NtSaveKeyEx") if (p) return ((NTSTATUS(WINAPI*)(HANDLE,HANDLE,ULONG))p)(k, f, fl); return ((NTSTATUS(WINAPI*)(HANDLE,HANDLE))Real("ntdll", "NtSaveKey"))(k, f); }
USHORT WINAPI s_RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **out, PULONG hash)
{ REAL("ntdll", "RtlCaptureStackBackTrace") return p ? ((USHORT(WINAPI*)(ULONG,ULONG,void**,PULONG))p)(skip, n, out, hash) : 0; }
BOOL WINAPI s_CreatePrivateObjectSecurityWithMultipleInheritance(void *par, void *own, void **out, GUID **types, ULONG n, BOOL box, ULONG f, HANDLE tok, void *map)
{ REAL("advapi32", "CreatePrivateObjectSecurityWithMultipleInheritance")
  if (p) return ((BOOL(WINAPI*)(void*,void*,void**,GUID**,ULONG,BOOL,ULONG,HANDLE,void*))p)(par, own, out, types, n, box, f, tok, map);
  return ((BOOL(WINAPI*)(void*,void*,void**,GUID*,BOOL,ULONG,HANDLE,void*))Real("advapi32", "CreatePrivateObjectSecurityEx"))(par, own, out, n && types ? types[0] : NULL, box, f, tok, map); }
/* No firmware settings on such old systems: answer as a PC without UEFI does */
DWORD WINAPI s_GetFirmwareEnvironmentVariableW(LPCWSTR n, LPCWSTR g, void *b, DWORD cb)
{ REAL("kernel32", "GetFirmwareEnvironmentVariableW") if (p) return ((DWORD(WINAPI*)(LPCWSTR,LPCWSTR,void*,DWORD))p)(n, g, b, cb);
  SetLastError(ERROR_INVALID_FUNCTION); return 0; }
DWORD WINAPI s_RtlComputeCrc32(DWORD crc, const BYTE *b, ULONG n)
{ int i; REAL("ntdll", "RtlComputeCrc32") if (p) return ((DWORD(WINAPI*)(DWORD,const BYTE*,ULONG))p)(crc, b, n);
  for (crc = ~crc; n--; ) for (crc ^= *b++, i = 0; i < 8; i++) crc = crc >> 1 ^ (crc & 1 ? 0xEDB88320 : 0);
  return ~crc; }
#endif

/* ---- may this system be upgraded? ---------------------------------------- */
/* Windows 10 took the checks out of the older setup program; it just refuses. For systems before
   Windows 7 do them here, and answer with the number of the disc's own message, or 0 for "go on".
   Newer systems are told what Microsoft tells them: use the setup program in the disc's root. */
#define ID_OLDPACK 9001
static UINT g_say; static DWORD_PTR g_with[2];
static DWORD RegDword(LPCWSTR key, LPCWSTR val)
{ HKEY k; DWORD v = 0, cb = 4, t; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &k)) return 0;
  if (RegQueryValueExW(k, val, NULL, &t, (BYTE *)&v, &cb) || t != REG_DWORD) v = 0; RegCloseKey(k); return v; }
static WCHAR RegDrive(LPCWSTR key, LPCWSTR val)                       /* the drive letter of a folder named in the registry */
{ HKEY k; WCHAR a[MAX_PATH], b[MAX_PATH]; DWORD t, cb = sizeof a - 2; LONG e; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &k)) return 0;
  e = RegQueryValueExW(k, val, NULL, &t, (BYTE *)a, &cb); RegCloseKey(k); if (e || (t != REG_SZ && t != REG_EXPAND_SZ)) return 0;
  a[cb / 2] = 0; if (!ExpandEnvironmentStringsW(a, b, MAX_PATH)) return 0; return b[1] == ':' ? (WCHAR)(b[0] & ~32) : 0; }
static UINT HostBlock(void)
{
    DWORD major = *(volatile DWORD *)0x7FFE026C, minor = *(volatile DWORD *)0x7FFE0270, v = major * 10 + minor, pack; WCHAR win[MAX_PATH], fs[32], root[4] = L"C:\\", d;
    HKEY k; ULARGE_INTEGER room, all, any; FARPROC metric; BOOL wow = FALSE;
#ifdef _M_IX86
    DWORD need = 16000;
#else
    DWORD need = 20000;
#endif
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0, KEY_QUERY_VALUE, &k)) { RegCloseKey(k); return 101; }
    if (v < 50 || v > 60 || *(volatile DWORD *)0x7FFE0264 != 1) return 149;      /* 1: not a server */
#ifdef _M_IX86
    s_IsWow64Process(GetCurrentProcess(), &wow); if (wow) return 106;
#endif
    pack = RegDword(L"SYSTEM\\CurrentControlSet\\Control\\Windows", L"CSDVersion") >> 8 & 0xFF;
    if (pack < (v == 50 ? 4u : v == 51 ? 3u : v == 52 ? 2u : 1u)) return ID_OLDPACK;
    metric = Real("user32", "GetSystemMetrics"); if (metric && ((int(WINAPI*)(int))metric)(67)) return 111;       /* safe mode */
    if (!GetSystemWindowsDirectoryW(win, MAX_PATH)) return 100;
    d = root[0] = (WCHAR)(win[0] & ~32); g_with[0] = g_with[1] = d;
    if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fs, 32)) return 100;
    if (lstrcmpiW(fs, L"NTFS")) return 112;
    if (RegDrive(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir") != d
        || RegDrive(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", L"ProfilesDirectory") != d) return 122;
    if (GetDiskFreeSpaceExW(root, &room, &all, &any) && any.QuadPart >> 20 < need) { g_with[1] = need; return 109; }
    return 0;
}
/* upgloader.dll clears its list of reasons right before it decides; the patch there takes this answer. */
ULONG WINAPI s_WdsDeleteBlackboardValue(void *board, LPCWSTR key, LPCWSTR val)
{
    ULONG r = ((ULONG(WINAPI*)(void*,LPCWSTR,LPCWSTR))Real("wdscore", "WdsDeleteBlackboardValue"))(board, key, val);
    return key && !val && !lstrcmpW(key, L"Upgrade\\ReasonBlocked") ? g_say = HostBlock() : r;
}
int WINAPI s_LoadStringW(HINSTANCE m, UINT id, LPWSTR out, int cch)
{
    WCHAR raw[1000]; int n; int (WINAPI *load)(HINSTANCE, UINT, LPWSTR, int) = (void *)Real("user32", "LoadStringW");
    if (id == ID_OLDPACK) {
        lstrcpynW(out, L"This version of Windows needs a newer service pack before it can be upgraded: Service Pack 4 for Windows 2000, "
                       L"Service Pack 3 for Windows XP, Service Pack 2 for Windows XP x64, or Service Pack 1 for Windows Vista. "
                       L"Cancel the installation, install the service pack, and then try upgrading again.", cch);
        return lstrlenW(out);
    }
    if (id != g_say || (id != 109 && id != 112)) return load(m, id, out, cch);
    if (!load(m, id, raw, 1000)) return 0;
    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, raw, 0, 0, out, cch, (va_list *)g_with);
    return n ? n : load(m, id, out, cch);
}

/* ---- the new Windows' servicing files ---------------------------------- */
/* Windows 8.1 setup adds drivers with wcp.dll and drvstore.dll out of the Windows image it has
   just unpacked. Those files are made for the new Windows only, and inside the image they cannot
   be prepared in advance. So on XP and 2000 map them without starting them, connect their imports
   here (this helper first, then the system), and start them. */
int __cdecl s__ui64tow_s(unsigned __int64 v, wchar_t *d, size_t n, int base)
{ wchar_t b[65]; size_t i; REAL("msvcrt", "_ui64tow_s") if (p) return ((int(__cdecl*)(unsigned __int64,wchar_t*,size_t,int))p)(v, d, n, base);
  if (!d || !n) return 22;
  ((wchar_t *(__cdecl *)(unsigned __int64, wchar_t *, int))Real("msvcrt", "_ui64tow"))(v, b, base);
  for (i = 0; b[i]; i++) ; if (i >= n) { *d = 0; return 34; }
  do d[i] = b[i]; while (i--); return 0; }
int __cdecl s__i64tow_s(__int64 v, wchar_t *d, size_t n, int base)
{ int e; if (v >= 0 || base != 10) return s__ui64tow_s((unsigned __int64)v, d, n, base);
  if (!d || n < 2) { if (d && n) *d = 0; return 22; }
  *d = '-'; e = s__ui64tow_s(0 - (unsigned __int64)v, d + 1, n - 1, base); if (e) *d = 0; return e; }
/* sscanf_s passes a size after each text buffer; put it in the format as a width. "ll" becomes "I64". */
int __cdecl s_sscanf_s(const char *in, const char *f, ...)
{
    char g[256]; int n = 0, k = 0, skip, wide; void *a[12] = {0}; va_list v; unsigned size, w; char num[12]; int m;
    REAL("msvcrt", "vsscanf_s")
    va_start(v, f);
    if (p) { k = ((int(__cdecl*)(const char*,const char*,va_list))p)(in, f, v); va_end(v); return k; }
    while (*f && n < 230) {
        if (*f != '%') { g[n++] = *f++; continue; }
        g[n++] = *f++; if (*f == '%') { g[n++] = *f++; continue; }
        if ((skip = *f == '*') != 0) g[n++] = *f++;
        for (w = 0; *f >= '0' && *f <= '9'; f++) w = w * 10 + *f - '0';
        wide = 0; if (f[0] == 'l' && f[1] == 'l') { wide = 1; f += 2; }
        if (!skip && k < 12) a[k++] = va_arg(v, void *);
        if (!skip && (*f == 's' || *f == 'c' || *f == '[')) { size = va_arg(v, unsigned); if (*f != 'c' && size && (!w || w > size - 1)) w = size - 1; }
        if (w) { m = 0; do num[m++] = (char)('0' + w % 10); while (w /= 10); while (m) g[n++] = num[--m]; }
        if (wide) { g[n++] = 'I'; g[n++] = '6'; g[n++] = '4'; }
        if (*f) g[n++] = *f++;
    }
    va_end(v); g[n] = 0;
    return ((int(__cdecl*)(const char*,const char*,...))Real("msvcrt", "sscanf"))(in, g, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11]);
}
PVOID WINAPI s_RtlFindAceByType(PACL acl, UCHAR type, PULONG index)
{ ACE_HEADER *a; ULONG i; REAL("ntdll", "RtlFindAceByType") if (p) return ((PVOID(WINAPI*)(PACL,UCHAR,PULONG))p)(acl, type, index);
  if (acl) for (i = 0, a = (ACE_HEADER *)(acl + 1); i < acl->AceCount; i++, a = (ACE_HEADER *)((char *)a + a->AceSize))
      if (a->AceType == type) { if (index) *index = i; return a; }
  return NULL; }
#ifdef _M_IX86
__int64 __cdecl s__wcstoi64(const wchar_t *s, wchar_t **end, int base)
{ const wchar_t *t = s; int neg = 0; wchar_t *e; unsigned __int64 u;
  REAL("msvcrt", "_wcstoi64") if (p) return ((__int64(__cdecl*)(const wchar_t*,wchar_t**,int))p)(s, end, base);
  while (*t == ' ' || (*t >= 9 && *t <= 13)) t++;
  if (*t == '-' || *t == '+') neg = *t++ == '-';
  u = s__wcstoui64(t, &e, base); if (end) *end = e == t ? (wchar_t *)s : e;
  if (u > 0x7FFFFFFFFFFFFFFF) return neg ? (__int64)0x8000000000000000 : 0x7FFFFFFFFFFFFFFF;
  return neg ? -(__int64)u : (__int64)u; }
LONG WINAPI s_RegSaveKeyExW(HKEY k, LPCWSTR f, LPSECURITY_ATTRIBUTES sa, DWORD fl)
{ REAL("advapi32", "RegSaveKeyExW") if (p) return ((LONG(WINAPI*)(HKEY,LPCWSTR,LPSECURITY_ATTRIBUTES,DWORD))p)(k, f, sa, fl);
  return RegSaveKeyW(k, f, sa); }
void WINAPI s_RtlSetLastWin32ErrorAndNtStatusFromNtStatus(NTSTATUS st)
{ REAL("ntdll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus") if (p) { ((void(WINAPI*)(NTSTATUS))p)(st); return; }
  SetLastError(s_RtlNtStatusToDosErrorNoTeb(st)); }
/* Characters left when the last part of a full path goes, up to and including the separator */
NTSTATUS WINAPI s_RtlGetLengthWithoutLastFullDosOrNtPathElement(ULONG f, const USTR *s, PULONG out)
{
    const WCHAR *w; ULONG n, root = 0, k;
    REAL("ntdll", "RtlGetLengthWithoutLastFullDosOrNtPathElement") if (p) return ((NTSTATUS(WINAPI*)(ULONG,const USTR*,PULONG))p)(f, s, out);
#define SEP(c) ((c) == '\\' || (c) == '/')
    if (out) *out = 0;
    if (f || !s || !out) return (NTSTATUS)0xC000000D;
    w = s->Buffer; n = s->Length / 2;
    if (n >= 7 && SEP(w[0]) && (w[1] == '?' || SEP(w[1])) && (w[2] == '?' || w[2] == '.') && SEP(w[3]) && w[5] == ':' && SEP(w[6])) root = 7;
    else if (n >= 3 && w[1] == ':' && SEP(w[2])) root = 3;
    else if (n >= 2 && SEP(w[0]) && SEP(w[1])) { for (root = 2, k = 0; root < n && k < 2; root++) if (SEP(w[root])) k++; }
    else if (n >= 1 && SEP(w[0])) root = 1;
    else return (NTSTATUS)0xC000000D;
    while (n > root && SEP(w[n - 1])) n--;
    if (n <= root) { *out = root == 7 ? 4 : 0; return 0; }            /* nothing but the drive */
    while (n > root && !SEP(w[n - 1])) n--;
    *out = n == 1 ? 0 : n; return 0;
}
NTSTATUS WINAPI s_RtlpApplyLengthFunction(ULONG f, ULONG kind, USTR *s, NTSTATUS (WINAPI *fn)(ULONG, const USTR *, PULONG))
{ ULONG n = 0; NTSTATUS r; REAL("ntdll", "RtlpApplyLengthFunction")
  if (p) return ((NTSTATUS(WINAPI*)(ULONG,ULONG,USTR*,void*))p)(f, kind, s, fn);
  if (f || !s || !fn || (kind != sizeof(USTR) && kind != sizeof(USTRBUF))) return (NTSTATUS)0xC000000D;
  if ((r = fn(0, s, &n)) < 0) return r;
  if (n > 0x7FFE) return (NTSTATUS)0xC0000106;
  s->Length = (USHORT)(n * 2); if (kind == sizeof(USTRBUF)) s->Buffer[n] = 0;
  return 0; }
/* Windows 2000 will not open a read-only folder for writing; later systems ignore that mark on folders */
HANDLE WINAPI s_CreateFileW(LPCWSTR n, DWORD a, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t)
{
    HANDLE h = CreateFileW(n, a, sh, sa, d, f, t); DWORD e, at;
    if (h != INVALID_HANDLE_VALUE || !IsWin2000()) return h;
    e = GetLastError();
    if (e == ERROR_ACCESS_DENIED && d == OPEN_EXISTING && (at = GetFileAttributesW(n)) != INVALID_FILE_ATTRIBUTES
        && (at & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)) == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)) {
        at &= ~(DWORD)FILE_ATTRIBUTE_DIRECTORY;
        if (SetFileAttributesW(n, (at & ~(DWORD)FILE_ATTRIBUTE_READONLY) ? at & ~(DWORD)FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_NORMAL)) {
            h = CreateFileW(n, a, sh, sa, d, f, t);
            SetFileAttributesW(n, at);
        }
    }
    SetLastError(e); return h;
}
#endif

static FARPROC FindImport(const char *dll, const char *fn)
{
    static const char *const homes[] = { "kernel32", "advapi32", "ntdll", "user32", "rpcrt4", "ole32", "shlwapi", "version", "setupapi", "shell32" };
    FARPROC p = NULL; HMODULE h; int i;
    if ((ULONG_PTR)fn > 0xFFFF) p = GetProcAddress(g_self, fn);
    if (!p && ((dll[0] | 32) != 'a' || (dll[1] | 32) != 'p' || (dll[2] | 32) != 'i' || dll[3] != '-')) {
        h = GetModuleHandleA(dll); if (!h) h = LoadLibraryA(dll);
        return h ? GetProcAddress(h, fn) : NULL;
    }
    for (i = 0; !p && i < sizeof homes / sizeof *homes; i++) p = Real(homes[i], fn);
    return p;
}
static BOOL Connect(char *m, const IMAGE_THUNK_DATA *names, IMAGE_THUNK_DATA *iat, const char *dll, BOOL must)
{
    FARPROC p; DWORD old;
    for (; names->u1.AddressOfData; names++, iat++) {
        p = FindImport(dll, IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal) ? (const char *)(ULONG_PTR)IMAGE_ORDINAL(names->u1.Ordinal)
                                                                      : m + (DWORD)names->u1.AddressOfData + 2);
        if (!p) { if (must) return FALSE; continue; }
        if (!VirtualProtect(iat, sizeof *iat, PAGE_READWRITE, &old)) return FALSE;
        iat->u1.Function = (ULONG_PTR)p; VirtualProtect(iat, sizeof *iat, old, &old);
    }
    return TRUE;
}
/* Systems before Vista give no thread data to a library that is loaded at run time, and no version gives it
   to one that is mapped this way. Setup's use of these libraries does well with one copy for all threads:
   the code gets its address instead of asking for the thread's own. The directory's room holds the table. */
static BOOL ShareThreadData(char *m, IMAGE_NT_HEADERS *nt)
{
    IMAGE_TLS_DIRECTORY *tls; IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); SIZE_T n; char *own; BYTE *p, *end; DWORD old, was; int i, k;
    if (!nt->OptionalHeader.DataDirectory[9].VirtualAddress) return TRUE;
    tls = (IMAGE_TLS_DIRECTORY *)(m + nt->OptionalHeader.DataDirectory[9].VirtualAddress);
    if (tls->AddressOfCallBacks && *(void **)tls->AddressOfCallBacks) return FALSE;
    n = (SIZE_T)(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
    own = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n + tls->SizeOfZeroFill + 16);
    if (!own || !VirtualProtect(tls, sizeof *tls, PAGE_READWRITE, &old)) return FALSE;
    memcpy(own, (void *)tls->StartAddressOfRawData, n);
    if (!VirtualProtect((void *)tls->AddressOfIndex, 4, PAGE_READWRITE, &was)) return FALSE;
    *(DWORD *)tls->AddressOfIndex = 0; VirtualProtect((void *)tls->AddressOfIndex, 4, was, &was);
    *(char **)tls = own; VirtualProtect(tls, sizeof *tls, old, &old);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, s++) {
        if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        p = (BYTE *)m + s->VirtualAddress; end = p + s->Misc.VirtualSize - 9;
        if (!VirtualProtect(p, s->Misc.VirtualSize, PAGE_EXECUTE_READWRITE, &old)) return FALSE;
        for (; p < end; p++) {
#ifdef _M_IX86
            static const BYTE reg[] = {0x05, 0x0D, 0x15, 0x1D, 0x2D, 0x35, 0x3D};       /* mov reg, fs:[2Ch] -> mov reg, table */
            if (p[0] != 0x64) continue;
            if (p[1] == 0xA1 && *(DWORD *)(p + 2) == 0x2C) { p[0] = 0xB8; *(void **)(p + 1) = tls; p[5] = 0x90; }
            else if (p[1] == 0x8B && *(DWORD *)(p + 3) == 0x2C) for (k = 0; k < 7; k++) if (p[2] == reg[k])
                { p[0] = (BYTE)(0xB8 + (reg[k] >> 3)); *(void **)(p + 1) = tls; p[5] = 0x66; p[6] = 0x90; break; }
#else
            if (p[0] != 0x65 || (p[1] & 0xFB) != 0x48 || p[2] != 0x8B || (p[3] & 0xC7) != 0x04 || p[4] != 0x25 || *(DWORD *)(p + 5) != 0x58) continue;
            p[0] = p[1]; p[1] = 0x8D; p[2] = (BYTE)(p[3] | 1); k = (int)((BYTE *)tls - (p + 7));   /* mov reg, gs:[58h] -> lea reg, table */
            *(int *)(p + 3) = k; p[7] = 0x66; p[8] = 0x90;
#endif
        }
        p = (BYTE *)m + s->VirtualAddress; VirtualProtect(p, s->Misc.VirtualSize, old, &old); FlushInstructionCache(GetCurrentProcess(), p, s->Misc.VirtualSize);
    }
    return TRUE;
}
static HMODULE LoadAdapted(const WCHAR *path)
{
    typedef struct { DWORD attr, dll, mod, iat, names, bound, unload, stamp; } DELAY;
    char *m = (char *)LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES); IMAGE_NT_HEADERS *nt; IMAGE_DATA_DIRECTORY *dir;
    IMAGE_IMPORT_DESCRIPTOR *i; DELAY *d; BOOL ok = TRUE;
    if (!m) return NULL;
    nt = (IMAGE_NT_HEADERS *)(m + ((IMAGE_DOS_HEADER *)m)->e_lfanew); dir = nt->OptionalHeader.DataDirectory;
    if (dir[1].VirtualAddress) for (i = (IMAGE_IMPORT_DESCRIPTOR *)(m + dir[1].VirtualAddress); ok && i->Name; i++)
        ok = Connect(m, (IMAGE_THUNK_DATA *)(m + (i->OriginalFirstThunk ? i->OriginalFirstThunk : i->FirstThunk)), (IMAGE_THUNK_DATA *)(m + i->FirstThunk), m + i->Name, TRUE);
    if (ok && dir[13].VirtualAddress) for (d = (DELAY *)(m + dir[13].VirtualAddress); d->dll; d++)
        if (d->attr & 1) Connect(m, (IMAGE_THUNK_DATA *)(m + d->names), (IMAGE_THUNK_DATA *)(m + d->iat), m + d->dll, FALSE);
#ifndef _M_IX86
    if (ok && dir[3].VirtualAddress) {
        ULONG64 at = 0; RUNTIME_FUNCTION *rf = (RUNTIME_FUNCTION *)(m + dir[3].VirtualAddress);
        if (!((void *(WINAPI *)(ULONG64, ULONG64 *, void *))Real("ntdll", "RtlLookupFunctionEntry"))((ULONG64)(m + rf->BeginAddress), &at, NULL))
            ((BOOLEAN(WINAPI *)(void *, DWORD, ULONG64))Real("ntdll", "RtlAddFunctionTable"))(rf, dir[3].Size / sizeof *rf, (ULONG64)m);
    }
#endif
    ok = ok && ShareThreadData(m, nt);
    if (ok && nt->OptionalHeader.AddressOfEntryPoint)
        ok = ((BOOL(WINAPI *)(HMODULE, DWORD, LPVOID))(m + nt->OptionalHeader.AddressOfEntryPoint))((HMODULE)m, DLL_PROCESS_ATTACH, NULL);
    if (!ok) { FreeLibrary((HMODULE)m); SetLastError(ERROR_PROC_NOT_FOUND); return NULL; }
    LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES);          /* started once, so keep it for good */
    return (HMODULE)m;
}
/* TRUE if this is one of the new Windows' servicing files (its component store's, or its ssshim.dll)
   being loaded on a system before Vista. Vista can load Windows 8.1's by itself but not Windows 10's,
   so there the callers below try the system first ("again" says that this has failed). */
#ifndef OS_MAJOR
#define OS_MAJOR (*(volatile DWORD *)0x7FFE026C)
#endif
#define OS_VISTA (OS_MAJOR == 6 && *(volatile DWORD *)0x7FFE0270 == 0)
static BOOL LoadServicing(const WCHAR *name, int n, HMODULE *out, BOOL again)
{
    static const WCHAR mark[] = L"\\winsxs\\", stack[] = L"servicingstack_", shim[] = L"\\ssshim.dll"; WCHAR path[520]; int i, k;
    if (!(OS_MAJOR < 6 || (again && OS_VISTA)) || n <= 0 || n >= 519) return FALSE;
    for (i = 0; i < n; i++) path[i] = name[i]; path[n] = 0;
    for (i = 0; i < n; i++) { for (k = 0; mark[k] && (path[i + k] == '\\' ? '\\' : path[i + k] | 32) == mark[k]; k++) ; if (!mark[k]) break; }
    for (; i < n; i++) { for (k = 0; stack[k] && (path[i + k] == '_' ? '_' : path[i + k] | 32) == stack[k]; k++) ; if (!stack[k]) break; }
    if (i >= n && (n < 11 || lstrcmpiW(path + n - 11, shim))) return FALSE;
    EnterCriticalSection(&g_cs);
    *out = GetModuleHandleW(path) ? LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES) : LoadAdapted(path);
    LeaveCriticalSection(&g_cs);
    return TRUE;
}
/* Before it loads them, ssshim.dll loads every file of the new Windows' "downlevel" folder. In version 2004
   some of those name their target "kernel32.dll.VirtualQuery", where systems before Windows 7 expect
   "kernel32.VirtualQuery", so ucrtbase.dll, which uses them, needs the same treatment. */
static BOOL LoadDownlevel(const WCHAR *name, int n, HMODULE *out)
{
    static const WCHAR mark[] = L"\\downlevel\\"; WCHAR path[520]; int i, k; HMODULE h;
    if (n <= 0 || n >= 519) return FALSE;
    for (i = 0; i < n; i++) path[i] = name[i]; path[n] = 0;
    for (i = 0; i < n; i++) { for (k = 0; mark[k] && (path[i + k] == '\\' ? '\\' : path[i + k] | 32) == mark[k]; k++) ; if (!mark[k]) break; }
    if (i >= n) return FALSE;
    EnterCriticalSection(&g_cs);
    h = GetModuleHandleW(path) ? LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES) : LoadAdapted(path);
    LeaveCriticalSection(&g_cs);
    if (h && out) *out = h;
    return h != NULL;
}
NTSTATUS WINAPI s_LdrLoadDll(PWSTR dirs, PULONG flags, USTR *name, HMODULE *out)
{
    HMODULE h; NTSTATUS st = 0; UINT mode; BOOL vista = OS_VISTA;
    NTSTATUS (WINAPI *load)(PWSTR, PULONG, USTR *, HMODULE *) = (void *)Real("ntdll", "LdrLoadDll");
    if (!name) return load(dirs, flags, name, out);
    if (vista) {
        mode = SetErrorMode(SEM_FAILCRITICALERRORS); SetErrorMode(mode | SEM_FAILCRITICALERRORS);
        st = load(dirs, flags, name, out); SetErrorMode(mode);
        if (st >= 0) return st;
    }
    if (LoadServicing(name->Buffer, name->Length / 2, &h, vista)) {
        if (out) *out = h;
        return h ? 0 : (NTSTATUS)(GetLastError() == ERROR_PROC_NOT_FOUND ? 0xC0000139 : 0xC0000135);
    }
    if (!vista) st = load(dirs, flags, name, out);
    return (st == (NTSTATUS)0xC0000139 || st == (NTSTATUS)0xC0000135) && LoadDownlevel(name->Buffer, name->Length / 2, out) ? 0 : st;
}
/* ---- shared side-by-side libraries on systems before Vista ----------------
   The plug-in that saves them needs wcp.dll and a list in the registry, which came with Vista. For the
   older systems the helper answers as both, says that every installed version counts, and lists the
   version policies too, which older systems keep in a folder of their own. */
static BOOL EndsIn(LPCWSTR s, LPCWSTR end)
{ int n = lstrlenW(s), m = lstrlenW(end); return n >= m && !lstrcmpiW(s + n - m, end); }
#define NO_WCP L"\\servicing\\0.0.0.1\\"                             /* where the plug-in then looks */
static struct { HANDLE list, dir, file; BOOL begun; WCHAR root[MAX_PATH], sub[MAX_PATH]; } g_side;
#define SIDE_KEY ((HKEY)&g_side)
DWORD WINAPI s_GetFileAttributesW(LPCWSTR n)
{ DWORD r = GetFileAttributesW(n);
  return r == INVALID_FILE_ATTRIBUTES && OS_MAJOR < 6 && n && EndsIn(n, NO_WCP) ? FILE_ATTRIBUTE_DIRECTORY : r; }
LONG WINAPI s_RegOpenKeyExW(HKEY k, LPCWSTR s, DWORD o, REGSAM a, PHKEY out)
{ LONG r;
  if (k == SIDE_KEY) { *out = k; return 0; }
  r = RegOpenKeyExW(k, s, o, a, out);
  if (r == ERROR_FILE_NOT_FOUND && OS_MAJOR < 6 && k == HKEY_LOCAL_MACHINE && s && EndsIn(s, L"\\SideBySide\\Winners")) { *out = SIDE_KEY; r = 0; }
  return r; }
LONG WINAPI s_RegQueryValueExW(HKEY k, LPCWSTR v, DWORD *r, DWORD *type, BYTE *d, DWORD *n)
{ if (k != SIDE_KEY) return RegQueryValueExW(k, v, r, type, d, n);
  if (type) *type = REG_BINARY; if (d && n && *n) *d = 1; if (n) *n = 1; return 0; }
LONG WINAPI s_RegCloseKey(HKEY k) { return k == SIDE_KEY ? 0 : RegCloseKey(k); }
HANDLE WINAPI s_FindFirstFileW(LPCWSTR n, WIN32_FIND_DATAW *d)
{ static const WCHAR all[] = L"\\winsxs\\manifests\\*.cat"; HANDLE h = FindFirstFileW(n, d); int k;
  if (h != INVALID_HANDLE_VALUE && OS_MAJOR < 6 && EndsIn(n, all) && (k = lstrlenW(n) - 15) < MAX_PATH - 12) {
      lstrcpynW(g_side.root, n, k + 1); lstrcatW(g_side.root, L"Policies\\");
      g_side.list = h; g_side.begun = FALSE; g_side.dir = g_side.file = INVALID_HANDLE_VALUE;
  }
  return h; }
static BOOL NextPolicy(WIN32_FIND_DATAW *d)
{
    WIN32_FIND_DATAW f; WCHAR path[3 * MAX_PATH]; BOOL ok;
    for (;;) {
        if (g_side.file != INVALID_HANDLE_VALUE) {
            ok = FindNextFileW(g_side.file, d);
            if (!ok) { FindClose(g_side.file); g_side.file = INVALID_HANDLE_VALUE; continue; }
        } else {
            if (!g_side.begun) {
                g_side.begun = TRUE; lstrcpyW(path, g_side.root); lstrcatW(path, L"*");
                g_side.dir = FindFirstFileW(path, &f); ok = g_side.dir != INVALID_HANDLE_VALUE;
            } else ok = g_side.dir != INVALID_HANDLE_VALUE && FindNextFileW(g_side.dir, &f);
            if (!ok) { if (g_side.dir != INVALID_HANDLE_VALUE) FindClose(g_side.dir); g_side.list = NULL; return FALSE; }
            if (!(f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || f.cFileName[0] == '.') continue;
            lstrcpyW(g_side.sub, f.cFileName);
            lstrcpyW(path, g_side.root); lstrcatW(path, g_side.sub); lstrcatW(path, L"\\*.cat");
            g_side.file = FindFirstFileW(path, d); if (g_side.file == INVALID_HANDLE_VALUE) continue;
        }
        lstrcpyW(path, L"..\\Policies\\"); lstrcatW(path, g_side.sub); lstrcatW(path, L"\\"); lstrcatW(path, d->cFileName);
        if (lstrlenW(path) < MAX_PATH) { lstrcpyW(d->cFileName, path); return TRUE; }
    }
}
BOOL WINAPI s_FindNextFileW(HANDLE h, WIN32_FIND_DATAW *d)
{ DWORD e; if (FindNextFileW(h, d)) return TRUE; e = GetLastError();
  if (e == ERROR_NO_MORE_FILES && h && h == g_side.list && NextPolicy(d)) return TRUE;
  SetLastError(e); return FALSE; }
/* A policy's manifest has another ending */
static BOOL AsPolicy(LPCWSTR n, WCHAR *out)
{ int k = lstrlenW(n) - 9;
  if (OS_MAJOR >= 6 || k <= 0 || k > MAX_PATH || !EndsIn(n, L".manifest")) return FALSE;
  lstrcpynW(out, n, k + 1); lstrcatW(out, L".policy"); return GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES; }
#ifndef _M_IX86
/* Setup copies the parts that finish an upgrade into the new Windows, to system32\\oobe. They use unbcl.dll, and
   from version 27H2 on the one that is there already lacks some of the functions they call. Windows' own file
   must stay, so give them a copy of theirs under another name, and make them ask for that. */
static LPCWSTR LastPart(LPCWSTR p) { LPCWSTR n = p; for (; *p; p++) if (*p == L'\\') n = p + 1; return n; }
static void OwnUnbcl(LPCWSTR from, LPCWSTR to)
{
    static const WCHAR where[] = L"\\system32\\oobe\\"; static const char want[] = "unbcl.dll";
    WCHAR a[MAX_PATH + 16], b[MAX_PATH + 16]; LPCWSTR name = LastPart(to); HANDLE f, m; BYTE *d; DWORD size, i, j, e;
    int n = (int)(name - to), w = sizeof where / 2 - 1;
    if (n < w || n > MAX_PATH) return;
    if (CompareStringW(0x7F, NORM_IGNORECASE, to + n - w, w, where, w) != CSTR_EQUAL) return;
    e = GetLastError();
    SetFileAttributesW(to, FILE_ATTRIBUTE_NORMAL);         /* files from a disc are read-only */
    f = CreateFileW(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        size = GetFileSize(f, NULL);
        m = size > 64 && size < 0x4000000 ? CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL) : NULL;
        d = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (d) {
            if (d[0] == 'M' && d[1] == 'Z')
                for (i = 0; i + sizeof want <= size; i++) {
                    if ((d[i] | 32) != 'u') continue;
                    for (j = 1; j < sizeof want - 1 && (d[i + j] | 32) == (want[j] | 32); j++) ;
                    if (j == sizeof want - 1 && !d[i + j]) d[i + 4] = '1';          /* unbc1.dll */
                }
            UnmapViewOfFile(d);
        }
        if (m) CloseHandle(m);
        CloseHandle(f);
    }
    if (CompareStringW(0x7F, NORM_IGNORECASE, name, -1, L"upgdriver.dll", -1) == CSTR_EQUAL && LastPart(from) - from <= MAX_PATH) {
        n = (int)(LastPart(from) - from);
        for (i = 0; (int)i < n; i++) ((volatile WCHAR *)a)[i] = from[i];
        lstrcpyW(a + n, L"unbcl.dll");
        n = (int)(name - to);
        for (i = 0; (int)i < n; i++) ((volatile WCHAR *)b)[i] = to[i];
        lstrcpyW(b + n, L"unbc1.dll");
        CopyFileW(a, b, FALSE);
    }
    SetLastError(e);
}
BOOL WINAPI s_CopyFileExW(LPCWSTR a, LPCWSTR b, LPPROGRESS_ROUTINE p, LPVOID d, LPBOOL stop, DWORD f)
{ if (!CopyFileExW(a, b, p, d, stop, f)) return FALSE; OwnUnbcl(a, b); return TRUE; }
#endif
BOOL WINAPI s_CopyFileW(LPCWSTR a, LPCWSTR b, BOOL f)
{ WCHAR alt[MAX_PATH + 16]; DWORD e; if (CopyFileW(a, b, f)) return TRUE; e = GetLastError();
  if (e == ERROR_FILE_NOT_FOUND && AsPolicy(a, alt)) return CopyFileW(alt, b, f);
  SetLastError(e); return FALSE; }

/* What the plug-in asks wcp.dll about a manifest: the version and the maker's key token. */
typedef struct { void **calls; LONG refs; WCHAR version[64], token[32]; } IDENTITY;
static HRESULT TextOut_(LPCWSTR s, LPWSTR *out)
{ LPWSTR p = ((void *(WINAPI *)(SIZE_T))Real("ole32", "CoTaskMemAlloc"))((lstrlenW(s) + 1) * 2); *out = p; if (!p) return E_OUTOFMEMORY; lstrcpyW(p, s); return S_OK; }
static HRESULT WINAPI Id_Query(void *me, REFIID i, void **out) { if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI Id_AddRef(IDENTITY *me) { return InterlockedIncrement(&me->refs); }
static ULONG WINAPI Id_Release(IDENTITY *me) { LONG n = InterlockedDecrement(&me->refs); if (!n) HeapFree(GetProcessHeap(), 0, me); return n; }
static HRESULT WINAPI Id_Get(IDENTITY *me, LPCWSTR space, LPCWSTR name, LPWSTR *out)
{ LPCWSTR v = !lstrcmpiW(name, L"Version") ? me->version : !lstrcmpiW(name, L"PublicKeyToken") ? me->token : L""; *out = NULL; return *v ? TextOut_(v, out) : S_OK; }
static HRESULT WINAPI Au_None(void *me) { return E_NOTIMPL; }
static ULONG WINAPI Au_Count(void *me) { return 1; }
static HRESULT WINAPI Au_Key(void *me, DWORD f, IDENTITY *id, LPWSTR *out) { return TextOut_(id->token, out); }
/* Copies the value of an attribute out of the tag between a and end */
static void Attribute(const char *a, const char *end, const char *name, WCHAR *out, int room)
{
    const char *p; int i; char q;
    for (*out = 0; a < end; a++) {
        if (*a != ' ' && *a != '\t' && *a != '\r' && *a != '\n') continue;
        for (i = 0; name[i] && a + 1 + i < end && a[1 + i] == name[i]; i++) ;
        if (name[i]) continue;
        for (p = a + 1 + i; p < end && (*p == ' ' || *p == '=' || *p == '\t' || *p == '\r' || *p == '\n'); p++) ;
        if (p >= end || (*p != '"' && *p != '\'')) continue;
        for (q = *p++, i = 0; p < end && *p != q && i < room - 1; i++, p++) out[i] = *p >= 'A' && *p <= 'Z' ? *p | 32 : *p;
        out[i] = 0; return;
    }
}
HRESULT WINAPI s_ParseManifest(LPCWSTR n, void *cb, REFIID iid, void **out)
{
    static void *calls[] = { Id_Query, Id_AddRef, Id_Release, Id_Get }; static const char tag[] = "assemblyIdentity";
    WCHAR alt[MAX_PATH + 16]; HANDLE f; DWORD got = 0, i, k = 0; char *b, *e; IDENTITY *id; HRESULT r = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    *out = NULL; f = CreateFileW(n, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE && AsPolicy(n, alt)) f = CreateFileW(alt, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    b = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 65536 + sizeof *id); if (!b) { CloseHandle(f); return E_OUTOFMEMORY; }
    ReadFile(f, b, 65535, &got, NULL); CloseHandle(f);
    if (got > 1 && (BYTE)b[0] == 0xFF && (BYTE)b[1] == 0xFE) { for (i = 0; 2 * i + 3 < got; i++) b[i] = b[2 * i + 2]; got = i; b[got] = 0; }
    for (i = 1; i + sizeof tag < got; i++) {                       /* the first one is the assembly's own */
        if (b[i - 1] != '<' && b[i - 1] != ':') continue;
        for (k = 0; tag[k] && b[i + k] == tag[k]; k++) ;
        if (!tag[k]) break;
    }
    if (i + sizeof tag < got && (id = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *id)) != NULL) {
        for (e = b + i; e < b + got && *e != '>'; e++) ;
        Attribute(b + i, e, "version", id->version, 64); Attribute(b + i, e, "publicKeyToken", id->token, 32);
        id->calls = calls; id->refs = 1; *out = id; r = S_OK;
    }
    HeapFree(GetProcessHeap(), 0, b); return r;
}
HRESULT WINAPI s_WcpInitialize(void **cookie) { *cookie = &g_side; return S_OK; }
void WINAPI s_WcpShutdown(void *cookie) { }
HRESULT WINAPI s_SetIsolationIMalloc(void *m) { return S_OK; }
HRESULT WINAPI s_GetIdentityAuthority(void **out)
{ static void *calls[18], *self = calls; int i; for (i = 3; i < 17; i++) calls[i] = Au_None;
  calls[0] = Id_Query; calls[1] = calls[2] = Au_Count; calls[17] = Au_Key; *out = &self; return S_OK; }
/* winsetup.dll loads ssshim.dll and drvstore.dll this way, by their full paths. The low flags mean "as data" or "do not start it". */
HMODULE WINAPI s_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags)
{
    HMODULE h; UINT mode; DWORD e;
    if (!name || (flags & 0x63)) return LoadLibraryExW(name, file, flags);
    if (OS_VISTA) {
        mode = SetErrorMode(SEM_FAILCRITICALERRORS); SetErrorMode(mode | SEM_FAILCRITICALERRORS);
        h = LoadLibraryExW(name, file, flags); e = GetLastError(); SetErrorMode(mode);
        if (h || (e != ERROR_PROC_NOT_FOUND && e != ERROR_MOD_NOT_FOUND) || !LoadServicing(name, lstrlenW(name), &h, TRUE)) { if (!h) SetLastError(e); return h; }
        return h;
    }
    return LoadServicing(name, lstrlenW(name), &h, FALSE) ? h : LoadLibraryExW(name, file, flags);
}
HMODULE WINAPI s_LoadLibraryW(LPCWSTR name)
{ WCHAR me[MAX_PATH];
  if (OS_MAJOR < 6 && name && EndsIn(name, NO_WCP L"\\wcp.dll") && GetModuleFileNameW(g_self, me, MAX_PATH)) return LoadLibraryW(me);
  return s_LoadLibraryExW(name, NULL, 0); }
/* Windows 8.1 opens the store of old files with "<drive>\Windows.old\Windows" as the old system folder.
   Windows 2000 is normally in WINNT, so when there is no such folder, look for the system beside it. */
#ifdef _M_IX86
#define UB_NEW "??2Object@UnBCL@@SGPAXI@Z"
#define UB_TEXT "??0String@UnBCL@@QAE@PBG@Z"
#define UB_HOLD "?AddRef@Object@UnBCL@@QAEXXZ"
#define UB_GET "?get_CString@String@UnBCL@@QBEPBGXZ"
#define EDX_ , 0
typedef void (__fastcall *UBTEXT)(void *, int, LPCWSTR); typedef void (__fastcall *UBHOLD)(void *, int); typedef LPCWSTR (__fastcall *UBGET)(void *, int);
#else
#define UB_NEW "??2Object@UnBCL@@SAPEAX_K@Z"
#define UB_TEXT "??0String@UnBCL@@QEAA@PEBG@Z"
#define UB_HOLD "?AddRef@Object@UnBCL@@QEAAXXZ"
#define UB_GET "?get_CString@String@UnBCL@@QEBAPEBGXZ"
#define EDX_
typedef void (*UBTEXT)(void *, LPCWSTR); typedef void (*UBHOLD)(void *); typedef LPCWSTR (*UBGET)(void *);
#endif
static BOOL FindOldSystem(LPCWSTR wanted, WCHAR *out)              /* out: 600 characters */
{
    static const WCHAR hive[] = L"\\System32\\config\\SOFTWARE"; WIN32_FIND_DATAW f; HANDLE h; int n = lstrlenW(wanted), base; BOOL ok = FALSE;
    if (n < 4 || n > 259 || GetFileAttributesW(wanted) != INVALID_FILE_ATTRIBUTES) return FALSE;
    lstrcpyW(out, wanted);
    while (n && out[n - 1] != '\\') n--;
    if (n < 4) return FALSE;                                          /* never search a drive's root */
    base = n; out[n] = '*'; out[n + 1] = 0;
    if ((h = FindFirstFileW(out, &f)) == INVALID_HANDLE_VALUE) return FALSE;
    do if ((f.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY && f.cFileName[0] != '.') {
        lstrcpyW(out + base, f.cFileName); n = lstrlenW(out); lstrcpyW(out + n, hive);
        ok = GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES; out[n] = 0;
    } while (!ok && FindNextFileW(h, &f));
    FindClose(h); return ok;
}
/* Windows 10's first-run program treats the PC as newly installed unless HKLM\SYSTEM\Setup has "Upgrade":
   it deletes Administrator's profile and gives the PC another name. The newer setup program sets the value,
   and the older one no longer does. The upgrade store is opened in the new Windows just before that. */
static void MarkUpgrade(void)
{
    HKEY k; DWORD v = 0, n = sizeof v, type = 0, one = 1;
    if (OS_MAJOR < 10 || RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &k)) return;
    if (!RegQueryValueExW(k, L"SystemSetupInProgress", NULL, &type, (BYTE *)&v, &n) && type == REG_DWORD && v)
        RegSetValueExW(k, L"Upgrade", 0, REG_DWORD, (const BYTE *)&one, sizeof one);
    RegCloseKey(k);
}
/* Loading registry files takes these. */
static void HivePrivileges(void)
{
    static const LPCWSTR need[2] = {L"SeBackupPrivilege", L"SeRestorePrivilege"}; HANDLE token; TOKEN_PRIVILEGES tp; int i;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
        for (i = 0; i < 2; i++) {
            tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (LookupPrivilegeValueW(NULL, need[i], &tp.Privileges[0].Luid)) AdjustTokenPrivileges(token, FALSE, &tp, 0, NULL, NULL);
        }
        CloseHandle(token);
    }
}
/* Windows 10 also turns Administrator off while it sets the new system up, a little before that. With no other
   account nobody could sign in then. Turn it on again if it was on, and in use, in the old system. */
static BOOL AdministratorWasUsed(LPCWSTR old)
{
    static const WCHAR name[] = L"UpgradeOldSam";
    WCHAR file[640]; BYTE f[256]; DWORD n = sizeof f, type = 0; HKEY k; BOOL used = FALSE;
    if (lstrlenW(old) > 599) return FALSE;
    lstrcpyW(file, old); lstrcatW(file, L"\\System32\\config\\SAM");
    if (GetFileAttributesW(file) == INVALID_FILE_ATTRIBUTES) return FALSE;
    HivePrivileges();
    if (RegLoadKeyW(HKEY_LOCAL_MACHINE, name, file)) return FALSE;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"UpgradeOldSam\\SAM\\Domains\\Account\\Users\\000001F4", 0, KEY_QUERY_VALUE, &k)) {
        if (!RegQueryValueExW(k, L"F", NULL, &type, f, &n) && n >= 0x44)       /* 8: last sign-in, 38: flags, 42: number of sign-ins */
            used = !(f[0x38] & 1) && (*(DWORD *)(f + 8) || *(DWORD *)(f + 12) || *(WORD *)(f + 0x42));
        RegCloseKey(k);
    }
    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, name); return used;
}
static void KeepAdministrator(LPCWSTR old)
{
    typedef DWORD (WINAPI *GET)(LPCWSTR, DWORD, BYTE **); typedef DWORD (WINAPI *INFO)(LPCWSTR, LPCWSTR, DWORD, BYTE **);
    typedef DWORD (WINAPI *SET)(LPCWSTR, LPCWSTR, DWORD, BYTE *, DWORD *); typedef DWORD (WINAPI *FREE)(void *);
    struct Modals2 { LPWSTR name; PSID id; } *m = NULL;
    struct User1 { LPWSTR name, password; DWORD age, priv; LPWSTR home, comment; DWORD flags; LPWSTR script; } *u = NULL;
    GET modals = (GET)Real("netapi32", "NetUserModalsGet"); INFO info = (INFO)Real("netapi32", "NetUserGetInfo");
    SET set = (SET)Real("netapi32", "NetUserSetInfo"); FREE done = (FREE)Real("netapi32", "NetApiBufferFree");
    DWORD sid[17], n, flags; WCHAR who[260], where[260]; DWORD nwho = 260, nwhere = 260; SID_NAME_USE use; HKEY k;
    if (OS_MAJOR < 10 || !old || !modals || !info || !set || !done) return;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0, KEY_QUERY_VALUE, &k)) { RegCloseKey(k); return; }
    if (!AdministratorWasUsed(old) || modals(NULL, 2, (BYTE **)&m) || !m) return;
    n = GetLengthSid(m->id);
    if (n + 4 <= sizeof sid && CopySid(sizeof sid, sid, m->id)) {
        ((BYTE *)sid)[1]++; sid[n / 4] = 500;                                  /* the built-in Administrator, whatever its name */
        if (LookupAccountSidW(NULL, sid, who, &nwho, where, &nwhere, &use) && !info(NULL, who, 1, (BYTE **)&u) && u) {
            if (u->flags & 2) { flags = u->flags & ~2u; set(NULL, who, 1008, (BYTE *)&flags, NULL); }
            done(u);
        }
    }
    done(m);
}
static void *__stdcall OldRoot(void *root)                         /* a text object: the old system folder */
{
    WCHAR path[600]; LPCWSTR wanted = NULL; BOOL found = FALSE; void *text; DWORD e = GetLastError();
    FARPROC make = Real("unbcl", UB_NEW), init = Real("unbcl", UB_TEXT), hold = Real("unbcl", UB_HOLD), get = Real("unbcl", UB_GET);
    MarkUpgrade();
    if (root && make && init && hold && get) { wanted = ((UBGET)get)(root EDX_); found = FindOldSystem(wanted, path); }
    KeepAdministrator(found ? path : wanted);
    if (found && (text = ((void *(WINAPI *)(SIZE_T))make)(128)) != NULL) {
        ((UBTEXT)init)(text EDX_, path); ((UBHOLD)hold)(text EDX_); root = text;        /* held for good */
    }
    SetLastError(e); return root;
}
static FARPROC __stdcall RealOpenStore(void) { return Real("migcore", "MigOpenUpgradeStore"); }
/* It takes 4 arguments in Windows 8.1 and 7 in Windows 10. The folder is the second in both; pass on the rest as they are. */
#ifdef _M_IX86
__declspec(naked) void s_MigOpenUpgradeStore(void)
{ __asm { push dword ptr [esp+8]
          call OldRoot
          mov  dword ptr [esp+8], eax
          call RealOpenStore
          jmp  eax } }
#else
typedef void *P;
int s_MigOpenUpgradeStore(P store, P root, P a, P b, P c, P d, P e, P f)
{
    return ((int (*)(P, P, P, P, P, P, P, P))RealOpenStore())(store, OldRoot(root), a, b, c, d, e, f);
}
#endif
/* ---- Vista's migration plug-ins, and XML on Windows 2000 ----------------- */
DWORD WINAPI s_CM_MapCrToWin32Err(DWORD cr, DWORD other)
{
    static const struct { WORD cr, err; } map[] = {
        {0x00, 0}, {0x02, 8}, {0x03, 0x6F8}, {0x04, 0x3EC}, {0x05, 13}, {0x0D, 0x490}, {0x10, 0xB7}, {0x1A, 0x7A}, {0x1C, 6},
        {0x1D, 0x3F7}, {0x1E, 13}, {0x25, 0x490}, {0x2E, 2}, {0x2F, 13}, {0x30, 0x426}, {0x31, 0x426}, {0x32, 0x426}, {0x33, 5},
        {0x34, 0x78}, {0x35, 13}, {0x37, 0x490}, {0x38, 13} };
    int i; REAL("cfgmgr32", "CM_MapCrToWin32Err")
    if (p) return ((DWORD(WINAPI*)(DWORD, DWORD))p)(cr, other);
    for (i = 0; i < sizeof map / sizeof *map; i++) if (map[i].cr == cr) return map[i].err;
    return other;
}
/* Version 1511's plug-in for web server settings keeps keys in ncrypt.dll, which XP and 2000 do not have.
   It must load there all the same; the keys are only made in the new Windows. */
#define NO_KEYS ((LONG)0x80090029)                                             /* not supported */
LONG WINAPI s_NCryptOpenStorageProvider(void **out, LPCWSTR name, DWORD f)
{ REAL("ncrypt", "NCryptOpenStorageProvider") return p ? ((LONG(WINAPI*)(void**,LPCWSTR,DWORD))p)(out, name, f) : NO_KEYS; }
LONG WINAPI s_NCryptOpenKey(ULONG_PTR h, void **out, LPCWSTR name, DWORD spec, DWORD f)
{ REAL("ncrypt", "NCryptOpenKey") return p ? ((LONG(WINAPI*)(ULONG_PTR,void**,LPCWSTR,DWORD,DWORD))p)(h, out, name, spec, f) : NO_KEYS; }
/* http.sys came with XP SP2: Windows 2000 has nothing to set */
ULONG WINAPI s_HttpInitialize(ULONG v, ULONG f, void *r)
{ REAL("httpapi", "HttpInitialize") return p ? ((ULONG(WINAPI*)(ULONG,ULONG,void*))p)(v, f, r) : ERROR_NOT_SUPPORTED; }
ULONG WINAPI s_HttpTerminate(ULONG f, void *r)
{ REAL("httpapi", "HttpTerminate") return p ? ((ULONG(WINAPI*)(ULONG,void*))p)(f, r) : 0; }
ULONG WINAPI s_HttpSetServiceConfiguration(HANDLE h, int id, void *c, ULONG n, void *o)
{ REAL("httpapi", "HttpSetServiceConfiguration") return p ? ((ULONG(WINAPI*)(HANDLE,int,void*,ULONG,void*))p)(h, id, c, n, o) : ERROR_NOT_SUPPORTED; }
ULONG WINAPI s_HttpDeleteServiceConfiguration(HANDLE h, int id, void *c, ULONG n, void *o)
{ REAL("httpapi", "HttpDeleteServiceConfiguration") return p ? ((ULONG(WINAPI*)(HANDLE,int,void*,ULONG,void*))p)(h, id, c, n, o) : ERROR_NOT_SUPPORTED; }
LONG WINAPI s_NCryptCreatePersistedKey(ULONG_PTR h, void **out, LPCWSTR alg, LPCWSTR name, DWORD spec, DWORD f)
{ REAL("ncrypt", "NCryptCreatePersistedKey") return p ? ((LONG(WINAPI*)(ULONG_PTR,void**,LPCWSTR,LPCWSTR,DWORD,DWORD))p)(h, out, alg, name, spec, f) : NO_KEYS; }
LONG WINAPI s_NCryptFinalizeKey(ULONG_PTR h, DWORD f)
{ REAL("ncrypt", "NCryptFinalizeKey") return p ? ((LONG(WINAPI*)(ULONG_PTR,DWORD))p)(h, f) : NO_KEYS; }
LONG WINAPI s_NCryptFreeObject(ULONG_PTR h)
{ REAL("ncrypt", "NCryptFreeObject") return p ? ((LONG(WINAPI*)(ULONG_PTR))p)(h) : NO_KEYS; }
LONG WINAPI s_NCryptSetProperty(ULONG_PTR h, LPCWSTR name, BYTE *in, DWORD cb, DWORD f)
{ REAL("ncrypt", "NCryptSetProperty") return p ? ((LONG(WINAPI*)(ULONG_PTR,LPCWSTR,BYTE*,DWORD,DWORD))p)(h, name, in, cb, f) : NO_KEYS; }
LONG WINAPI s_NCryptGetProperty(ULONG_PTR h, LPCWSTR name, BYTE *out, DWORD cb, DWORD *got, DWORD f)
{ REAL("ncrypt", "NCryptGetProperty") return p ? ((LONG(WINAPI*)(ULONG_PTR,LPCWSTR,BYTE*,DWORD,DWORD*,DWORD))p)(h, name, out, cb, got, f) : NO_KEYS; }
/* Windows names the driver files that others supply oem0.inf, oem1.inf and so on; the rest are its own. */
BOOL WINAPI s_pSetupInfIsInbox(LPCWSTR inf, BOOL *inbox)
{
    LPCWSTR n = inf, c; REAL("setupapi", "pSetupInfIsInbox")
    if (p) return ((BOOL(WINAPI*)(LPCWSTR, BOOL *))p)(inf, inbox);
    if (!inf || !inbox) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (c = inf; *c; c++) if (*c == '\\' || *c == '/') n = c + 1;
    *inbox = TRUE;
    if ((n[0] | 32) == 'o' && (n[1] | 32) == 'e' && (n[2] | 32) == 'm' && n[3] >= '0' && n[3] <= '9') {
        for (n += 3; *n >= '0' && *n <= '9'; n++) ;
        if (!lstrcmpiW(n, L".inf")) *inbox = FALSE;
    }
    return TRUE;
}
#ifdef _M_IX86
/* The program that runs the plug-ins describes its interfaces to Windows, first with REG_OPTION_BACKUP_RESTORE (4):
   Vista has an older description that only this may replace. Without it, plug-ins call functions that are missing.
   When access is denied it tries again without the option, which is what systems before Vista need. */
LONG WINAPI s_RegCreateKeyExW(HKEY k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{
    if ((opt & 4) && OS_MAJOR < 6) return ERROR_ACCESS_DENIED;
    return RegCreateKeyExW(k, sub, r, cls, opt, sam, sa, out, disp);
}
/* Windows 2000 has no MSXML 6, and only what is registered can be created. Use the copy beside setup.exe. */
HRESULT WINAPI s_CoCreateInstance(const GUID *cls, void *outer, DWORD ctx, const GUID *iid, void **out)
{
    static const BYTE family[12] = {0x92, 0xF1, 0xD4, 0x11, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5};
    static const GUID factory = {1, 0, 0, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
    void ***cf = NULL; FARPROC f; HRESULT hr; int i;
    FARPROC make = Real("ole32", "CoCreateInstance");
    if (!make) return E_NOTIMPL;
    hr = ((HRESULT(WINAPI*)(const GUID*, void*, DWORD, const GUID*, void**))make)(cls, outer, ctx, iid, out);
    if (hr != (HRESULT)0x80040154 || !cls || cls->Data1 < 0x88D96900 || cls->Data1 > 0x88D96AFF) return hr;
    for (i = 0; i < 12; i++) if (((const BYTE *)cls)[4 + i] != family[i]) return hr;
    if (!(f = Real("msxml6", "DllGetClassObject"))
        || ((HRESULT(WINAPI*)(const GUID*, const GUID*, void**))f)(cls, &factory, (void **)&cf) < 0) return hr;
    hr = ((HRESULT(WINAPI*)(void*, void*, const GUID*, void**))(*cf)[3])(cf, outer, iid, out);      /* CreateInstance */
    ((ULONG(WINAPI*)(void*))(*cf)[2])(cf);                                                         /* Release */
    return hr;
}
#endif
/* Windows 10's migcore.dll from version 1709 on takes more arguments than version 1511's upgdriver.dll passes.
   patch_setup.py makes upgdriver.dll import these names instead; the digit is the number of arguments. The
   addresses are not kept: Setup can unload migcore.dll and load it again elsewhere. For OldRoot see
   s_MigOpenUpgradeStore. Its seventh argument is the list of moved files that upgdriver.dll reads afterwards.
   Then come a journal, which Setup does without, and whether to only prepare the moves, which must stay 0:
   nothing would carry them out later, and every file would stay empty. */
typedef ULONG_PTR A;
static FARPROC Mig(const char *fn)
{ FARPROC f = Real("migcore", fn); if (!f) SetLastError(ERROR_PROC_NOT_FOUND); return f; }
A WINAPI s_MigOpenUpgradeStor9(A a, A b, A c, A d, A e, A f, A g)
{ FARPROC p = Mig("MigOpenUpgradeStore"); return p ? ((A(WINAPI*)(A,A,A,A,A,A,A,A,A))p)(a, (A)OldRoot((void *)b), c, d, e, f, g, 0, 0) : ERROR_PROC_NOT_FOUND; }
A WINAPI s_MigOpenUpgradeStor8(A a, A b, A c, A d, A e, A f, A g)
{ FARPROC p = Mig("MigOpenUpgradeStore"); return p ? ((A(WINAPI*)(A,A,A,A,A,A,A,A))p)(a, (A)OldRoot((void *)b), c, d, e, f, g, 0) : ERROR_PROC_NOT_FOUND; }
A WINAPI s_InitDownlevelOCMod1(void)
{ FARPROC p = Mig("InitDownlevelOCMode"); return p ? ((A(WINAPI*)(A))p)(0) : ERROR_PROC_NOT_FOUND; }
A WINAPI s_MigAppl8(A a, A b, A c, A d, A e, A f)
{ FARPROC p = Mig("MigApply"); return p ? ((A(WINAPI*)(A,A,A,A,A,A,A,A))p)(a, b, c, 0, d, e, 0, f) : ERROR_PROC_NOT_FOUND; }
/* Build 21390 also expects one more method in the object that upgdriver.dll passes for progress: ObjectToApply,
   the seventh. Give the object a table that has it while migcore.dll works with it. */
#ifdef _M_IX86
#define THIS_CALL __fastcall
#define THIS_ void *self, void *edx_unused
#define PASS_ self, NULL
#else
#define THIS_CALL
#define THIS_ void *self
#define PASS_ self
#endif
static void **g_progress;                                          /* the table that upgdriver.dll gave it */
static void THIS_CALL ObjectToApply(THIS_, void *what, void *name, ULONGLONG size, int n, void *more)
{ ((void(THIS_CALL*)(THIS_, void *, void *, ULONGLONG, int))g_progress[5])(PASS_, what, name, size, n); }
static A WithProgress(FARPROC p, BOOL gather, A a, A b, A c, A d, A e, void ***progress)
{
    static void *table[13]; void **was = progress ? *progress : NULL; A r; int i;
    if (was && was != table + 1) {
        g_progress = was; table[0] = was[-1];                      /* the entry in front describes the class */
        for (i = 0; i < 11; i++) table[1 + i + (i > 5)] = was[i];
        table[7] = (void *)ObjectToApply; *progress = table + 1;
    }
    r = gather ? ((A(WINAPI*)(A,A))p)(0, (A)progress) : ((A(WINAPI*)(A,A,A,A,A,A,A,A))p)(a, b, c, 0, d, e, 0, (A)progress);
    if (was && *progress == table + 1) *progress = was;
    return r;
}
A WINAPI s_MigGathe2(A a)
{ FARPROC p = Mig("MigGather"); return p ? WithProgress(p, TRUE, 0, 0, 0, 0, 0, (void ***)a) : ERROR_PROC_NOT_FOUND; }
A WINAPI s_MigApp21(A a, A b, A c, A d, A e, A f)
{ FARPROC p = Mig("MigApply"); return p ? WithProgress(p, FALSE, a, b, c, d, e, (void ***)f) : ERROR_PROC_NOT_FOUND; }

/* ---- what Windows 10 version 1703 and later ask for on top --------------- */
/* Shared holders count in steps of 2; the lowest bit is the one that s_AcquireSRWLockExclusive sets. */
void WINAPI s_AcquireSRWLockShared(void *volatile *l)
{ DWORD n = 0; REAL("kernel32", "AcquireSRWLockShared") if (p) { ((void(WINAPI*)(void*volatile*))p)(l); return; }
  for (;;) { char *v = (char *)*l; if (!((ULONG_PTR)v & 1) && InterlockedCompareExchangePointer(l, v + 2, v) == v) return; Sleep(n++ < 100 ? 0 : 1); } }
void WINAPI s_ReleaseSRWLockShared(void *volatile *l)
{ REAL("kernel32", "ReleaseSRWLockShared") if (p) { ((void(WINAPI*)(void*volatile*))p)(l); return; }
  for (;;) { char *v = (char *)*l; if (InterlockedCompareExchangePointer(l, v - 2, v) == v) return; } }
/* The variable counts the wake-ups; a sleeper waits until the count changes. */
void WINAPI s_WakeAllConditionVariable(void *volatile *cv)
{ REAL("kernel32", "WakeAllConditionVariable") if (p) ((void(WINAPI*)(void*volatile*))p)(cv); else InterlockedIncrement((LONG *)cv); }
BOOL WINAPI s_SleepConditionVariableSRW(void *volatile *cv, void *volatile *lock, DWORD ms, ULONG f)
{
    LONG was; DWORD start, n = 0; BOOL ok = TRUE; REAL("kernel32", "SleepConditionVariableSRW")
    if (p) return ((BOOL(WINAPI*)(void*volatile*,void*volatile*,DWORD,ULONG))p)(cv, lock, ms, f);
    was = *(volatile LONG *)cv; start = GetTickCount();
    if (f & 1) s_ReleaseSRWLockShared(lock); else s_ReleaseSRWLockExclusive(lock);
    while (*(volatile LONG *)cv == was) {
        if (ms != INFINITE && GetTickCount() - start >= ms) { ok = FALSE; break; }
        Sleep(n++ < 20 ? 0 : 5);
    }
    if (f & 1) s_AcquireSRWLockShared(lock); else s_AcquireSRWLockExclusive(lock);
    if (!ok) SetLastError(ERROR_TIMEOUT);
    return ok;
}
/* ntdll's own forms, for the drvstore.dll and ssshim.dll of version 1607 and later */
void WINAPI s_RtlInitializeSRWLock(void *volatile *l) { *l = NULL; }
void WINAPI s_RtlWakeAllConditionVariable(void *volatile *cv) { s_WakeAllConditionVariable(cv); }
NTSTATUS WINAPI s_RtlSleepConditionVariableSRW(void *volatile *cv, void *volatile *lock, LARGE_INTEGER *t, ULONG f)
{ LARGE_INTEGER now; __int64 ms = 0; REAL("ntdll", "RtlSleepConditionVariableSRW")
  if (p) return ((NTSTATUS(WINAPI*)(void*volatile*,void*volatile*,void*,ULONG))p)(cv, lock, t, f);
  if (t) { ms = -t->QuadPart; if (ms < 0) { GetSystemTimeAsFileTime((FILETIME *)&now); ms = t->QuadPart - now.QuadPart; if (ms < 0) ms = 0; }
           for (now.QuadPart = 0; ms >= 10000 && now.QuadPart < 0x7FFFFFFF; ms -= 10000) now.QuadPart++; ms = now.QuadPart; }
  return s_SleepConditionVariableSRW(cv, lock, t ? (DWORD)ms : INFINITE, f) ? 0 : 0x102; }
/* The helper's paths never have a shorter form, so there is nothing to give back. */
void WINAPI s_RtlReleaseRelativeName(void *rel) { REAL("ntdll", "RtlReleaseRelativeName") if (p) ((void(WINAPI*)(void*))p)(rel); }
/* No transactions before Vista: drvstore.dll then works without one. */
NTSTATUS WINAPI s_NtCreateTransaction(PHANDLE h, ACCESS_MASK a, void *oa, void *id, HANDLE tm, ULONG o, ULONG il, ULONG iflags, void *t, void *text)
{ REAL("ntdll", "NtCreateTransaction") return p ? ((NTSTATUS(WINAPI*)(PHANDLE,ACCESS_MASK,void*,void*,HANDLE,ULONG,ULONG,ULONG,void*,void*))p)(h, a, oa, id, tm, o, il, iflags, t, text) : (NTSTATUS)0xC0000002; }
NTSTATUS WINAPI s_NtCommitTransaction(HANDLE h, BOOLEAN wait)
{ REAL("ntdll", "NtCommitTransaction") return p ? ((NTSTATUS(WINAPI*)(HANDLE,BOOLEAN))p)(h, wait) : (NTSTATUS)0xC0000002; }
LONG WINAPI s_RegLoadAppKeyW(LPCWSTR file, PHKEY out, REGSAM a, DWORD o, DWORD r)
{ REAL("advapi32", "RegLoadAppKeyW") return p ? ((LONG(WINAPI*)(LPCWSTR,PHKEY,REGSAM,DWORD,DWORD))p)(file, out, a, o, r) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG WINAPI s_RegCreateKeyTransactedW(HKEY k, LPCWSTR s, DWORD r, LPWSTR c, DWORD o, REGSAM a, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD did, HANDLE t, void *x)
{ REAL("advapi32", "RegCreateKeyTransactedW") return p ? ((LONG(WINAPI*)(HKEY,LPCWSTR,DWORD,LPWSTR,DWORD,REGSAM,LPSECURITY_ATTRIBUTES,PHKEY,LPDWORD,HANDLE,void*))p)(k, s, r, c, o, a, sa, out, did, t, x) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG WINAPI s_RegOpenKeyTransactedW(HKEY k, LPCWSTR s, DWORD o, REGSAM a, PHKEY out, HANDLE t, void *x)
{ REAL("advapi32", "RegOpenKeyTransactedW") return p ? ((LONG(WINAPI*)(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY,HANDLE,void*))p)(k, s, o, a, out, t, x) : ERROR_CALL_NOT_IMPLEMENTED; }
LONG WINAPI s_RegDeleteKeyTransactedW(HKEY k, LPCWSTR s, REGSAM a, DWORD r, HANDLE t, void *x)
{ REAL("advapi32", "RegDeleteKeyTransactedW") return p ? ((LONG(WINAPI*)(HKEY,LPCWSTR,REGSAM,DWORD,HANDLE,void*))p)(k, s, a, r, t, x) : ERROR_CALL_NOT_IMPLEMENTED; }
NTSTATUS WINAPI s_RtlRunOnceExecuteOnce(void *volatile *once, ULONG (WINAPI *fn)(void*volatile*, void*, void**), void *arg, void **ctx)
{
    BOOL pending = FALSE; void *v = NULL; REAL("ntdll", "RtlRunOnceExecuteOnce")
    if (p) return ((NTSTATUS(WINAPI*)(void*volatile*,void*,void*,void**))p)(once, fn, arg, ctx);
    s_InitOnceBeginInitialize(once, 0, &pending, &v);
    if (pending) {
        if (!fn(once, arg, &v)) { s_InitOnceComplete(once, 4, NULL); return (NTSTATUS)0xC0000001; }
        s_InitOnceComplete(once, 0, v);
    }
    if (ctx) *ctx = v;
    return 0;
}
BOOL WINAPI s_InitializeCriticalSectionEx(CRITICAL_SECTION *cs, DWORD spin, DWORD f)
{ REAL("kernel32", "InitializeCriticalSectionEx") if (p) return ((BOOL(WINAPI*)(CRITICAL_SECTION*,DWORD,DWORD))p)(cs, spin, f);
  return InitializeCriticalSectionAndSpinCount(cs, spin & 0xFFFFFF); }
/* These timers only collect usage data that nobody reads here: say there are none. Callers allow for that. */
void * WINAPI s_CreateThreadpoolTimer(void *fn, void *ctx, void *env)
{ REAL("kernel32", "CreateThreadpoolTimer") if (p) return ((void*(WINAPI*)(void*,void*,void*))p)(fn, ctx, env);
  SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
void WINAPI s_SetThreadpoolTimer(void *t, FILETIME *due, DWORD ms, DWORD window)
{ REAL("kernel32", "SetThreadpoolTimer") if (p) ((void(WINAPI*)(void*,FILETIME*,DWORD,DWORD))p)(t, due, ms, window); }
void WINAPI s_WaitForThreadpoolTimerCallbacks(void *t, BOOL cancel)
{ REAL("kernel32", "WaitForThreadpoolTimerCallbacks") if (p) ((void(WINAPI*)(void*,BOOL))p)(t, cancel); }
void WINAPI s_CloseThreadpoolTimer(void *t)
{ REAL("kernel32", "CloseThreadpoolTimer") if (p) ((void(WINAPI*)(void*))p)(t); }
/* A pool of its own, which 1809 only uses to send usage data: say there is none. It allows for that. */
void * WINAPI s_CreateThreadpool(void *reserved)
{ REAL("kernel32", "CreateThreadpool") if (p) return ((void*(WINAPI*)(void*))p)(reserved);
  SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
void WINAPI s_SetThreadpoolThreadMaximum(void *pool, DWORD n)
{ REAL("kernel32", "SetThreadpoolThreadMaximum") if (p) ((void(WINAPI*)(void*,DWORD))p)(pool, n); }
BOOL WINAPI s_SetThreadpoolThreadMinimum(void *pool, DWORD n)
{ REAL("kernel32", "SetThreadpoolThreadMinimum") return p ? ((BOOL(WINAPI*)(void*,DWORD))p)(pool, n) : FALSE; }
void WINAPI s_CloseThreadpool(void *pool)
{ REAL("kernel32", "CloseThreadpool") if (p) ((void(WINAPI*)(void*))p)(pool); }
/* Work for the thread pool, on the one that 2000 has */
typedef struct { void (WINAPI *fn)(void*, void*, void*); void *ctx; volatile LONG busy, refs; } POOLWORK;
static void DropWork(POOLWORK *w) { if (!InterlockedDecrement(&w->refs)) HeapFree(GetProcessHeap(), 0, w); }
static DWORD WINAPI DoWork(void *v)
{ POOLWORK *w = v; w->fn(NULL, w->ctx, w); InterlockedDecrement(&w->busy); DropWork(w); return 0; }
void * WINAPI s_CreateThreadpoolWork(void *fn, void *ctx, void *env)
{ POOLWORK *w; REAL("kernel32", "CreateThreadpoolWork") if (p) return ((void*(WINAPI*)(void*,void*,void*))p)(fn, ctx, env);
  w = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *w);
  if (w) { w->fn = (void (WINAPI *)(void*, void*, void*))fn; w->ctx = ctx; w->refs = 1; } else SetLastError(ERROR_NOT_ENOUGH_MEMORY);
  return w; }
void WINAPI s_SubmitThreadpoolWork(void *v)
{ POOLWORK *w = v; REAL("kernel32", "SubmitThreadpoolWork") if (p) { ((void(WINAPI*)(void*))p)(v); return; }
  InterlockedIncrement(&w->refs); InterlockedIncrement(&w->busy);
  if (!QueueUserWorkItem(DoWork, w, WT_EXECUTELONGFUNCTION)) DoWork(w); }
void WINAPI s_WaitForThreadpoolWorkCallbacks(void *v, BOOL cancel)
{ POOLWORK *w = v; REAL("kernel32", "WaitForThreadpoolWorkCallbacks") if (p) { ((void(WINAPI*)(void*,BOOL))p)(v, cancel); return; }
  while (w->busy) Sleep(1); }
void WINAPI s_CloseThreadpoolWork(void *v)
{ REAL("kernel32", "CloseThreadpoolWork") if (p) ((void(WINAPI*)(void*))p)(v); else DropWork(v); }

LCID WINAPI s_LocaleNameToLCID(LPCWSTR name, DWORD f)
{
    WCHAR t[32]; DWORD prim, sub; REAL("kernel32", "LocaleNameToLCID")
    if (p) {
        LCID l = ((LCID(WINAPI*)(LPCWSTR,DWORD))p)(name, f);
        return l || !(f & NEUTRAL_NAMES) ? l : ((LCID(WINAPI*)(LPCWSTR,DWORD))p)(name, f & ~NEUTRAL_NAMES);
    }
    if (!name) return GetUserDefaultLCID();
    if (!*name) return 0x7F;
    if (!lstrcmpiW(name, L"!x-sys-default-locale")) return GetSystemDefaultLCID();
    for (sub = 1; sub < 21; sub++) for (prim = 1; prim < 0x92; prim++)
        if (LocaleText(sub << 10 | prim, t) && !lstrcmpiW(t, name)) return sub << 10 | prim;
    SetLastError(ERROR_INVALID_PARAMETER); return 0;
}
int WINAPI s_GetTimeFormatEx(LPCWSTR name, DWORD f, const SYSTEMTIME *t, LPCWSTR fmt, LPWSTR out, int cch)
{ LCID l; REAL("kernel32", "GetTimeFormatEx") if (p) return ((int(WINAPI*)(LPCWSTR,DWORD,const SYSTEMTIME*,LPCWSTR,LPWSTR,int))p)(name, f, t, fmt, out, cch);
  l = s_LocaleNameToLCID(name, 0); return l ? GetTimeFormatW(l, f, t, fmt, out, cch) : 0; }
static BOOL (CALLBACK *g_each)(LPWSTR, DWORD, LPARAM); static LPARAM g_eacharg; static void *volatile g_eachlock;
static BOOL CALLBACK EachLocale(LPWSTR hex)
{ WCHAR t[32]; LCID l = 0; for (; *hex; hex++) l = l << 4 | (*hex <= '9' ? *hex - '0' : (*hex | 32) - 'a' + 10);
  return LocaleText(l, t) ? g_each(t, 2, g_eacharg) : TRUE; }                                      /* 2 = LOCALE_WINDOWS */
BOOL WINAPI s_EnumSystemLocalesEx(void *fn, DWORD f, LPARAM arg, void *r)
{ BOOL ok; REAL("kernel32", "EnumSystemLocalesEx") 
  if (p) { ok = ((BOOL(WINAPI*)(void*,DWORD,LPARAM,void*))p)(fn, f, arg, r);              /* 0x30: kinds only Windows 7 knows */
           return ok || !(f & 0x30) || GetLastError() != ERROR_INVALID_FLAGS ? ok
                : ((BOOL(WINAPI*)(void*,DWORD,LPARAM,void*))p)(fn, f & ~0x30u, arg, r); }
  s_AcquireSRWLockExclusive(&g_eachlock); g_each = (BOOL (CALLBACK *)(LPWSTR, DWORD, LPARAM))fn; g_eacharg = arg;
  ok = EnumSystemLocalesW(EachLocale, LCID_INSTALLED); s_ReleaseSRWLockExclusive(&g_eachlock); return ok; }
LANGID WINAPI s_GetThreadUILanguage(void)
{ REAL("kernel32", "GetThreadUILanguage") return p ? ((LANGID(WINAPI*)(void))p)() : GetUserDefaultUILanguage(); }
UINT WINAPI s_GetErrorMode(void)
{ UINT m; REAL("kernel32", "GetErrorMode") if (p) return ((UINT(WINAPI*)(void))p)(); m = SetErrorMode(0); SetErrorMode(m); return m; }
ULONG WINAPI s_RtlGetThreadErrorMode(void)
{ REAL("ntdll", "RtlGetThreadErrorMode") return p ? ((ULONG(WINAPI*)(void))p)() : 0; }

/* Files by handle: the same questions in the language of the kernel. Newer kinds are refused as on Vista. */
static NTSTATUS AskFile(const char *fn, HANDLE h, void *buf, DWORD cb, ULONG cls)
{ ULONG_PTR io[2]; return ((NTSTATUS(WINAPI*)(HANDLE,void*,void*,ULONG,ULONG))Real("ntdll", fn))(h, io, buf, cb, cls); }
static BOOL FileResult(NTSTATUS st)
{ if (st >= 0) return TRUE; SetLastError(((ULONG(WINAPI*)(NTSTATUS))Real("ntdll", "RtlNtStatusToDosError"))(st)); return FALSE; }
BOOL WINAPI s_GetFileInformationByHandleEx(HANDLE h, int cls, void *buf, DWORD cb)
{
    ULONG_PTR io[2]; REAL("kernel32", "GetFileInformationByHandleEx")
    if (p) return ((BOOL(WINAPI*)(HANDLE,int,void*,DWORD))p)(h, cls, buf, cb);
    switch (cls) {
    case 0: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 4));                   /* basic */
    case 1: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 5));                   /* standard */
    case 2: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 9));                   /* name */
    case 7: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 22));                  /* streams */
    case 8: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 28));                  /* compression */
    case 9: return FileResult(AskFile("NtQueryInformationFile", h, buf, cb, 35));                  /* attributes and reparse tag */
    case 10: case 11:                                                                              /* folder: next part, from the start */
        return FileResult(((NTSTATUS(WINAPI*)(HANDLE,HANDLE,void*,void*,void*,void*,ULONG,ULONG,BOOLEAN,void*,BOOLEAN))Real("ntdll", "NtQueryDirectoryFile"))
                          (h, NULL, NULL, NULL, io, buf, cb, 37, FALSE, NULL, (BOOLEAN)(cls == 11)));
    }
    SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
}
BOOL WINAPI s_SetFileInformationByHandle(HANDLE h, int cls, void *buf, DWORD cb)
{
    static const BYTE nt[] = {4, 0, 0, 10, 13, 19, 20};                                            /* basic, -, -, rename, delete, room, end */
    typedef struct { ULONG replace; HANDLE root; ULONG bytes; WCHAR name[1]; } RENAME;
    struct { USHORT len, max; PWSTR text; } u; RENAME *r = buf, *k; WCHAR *z; BOOL ok; DWORD n;
    REAL("kernel32", "SetFileInformationByHandle")
    if (p) return ((BOOL(WINAPI*)(HANDLE,int,void*,DWORD))p)(h, cls, buf, cb);
    if (cls < 0 || cls > 6 || !nt[cls]) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cls != 3 || r->root || r->name[0] == '\\' && r->name[1] == '?') return FileResult(AskFile("NtSetInformationFile", h, buf, cb, nt[cls]));
    z = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, r->bytes + 2); if (!z) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(z, r->name, r->bytes);
    ok = ((BOOLEAN(WINAPI*)(PCWSTR,void*,PWSTR*,void*))Real("ntdll", "RtlDosPathNameToNtPathName_U"))(z, &u, NULL, NULL);
    HeapFree(GetProcessHeap(), 0, z); if (!ok) { SetLastError(ERROR_PATH_NOT_FOUND); return FALSE; }
    n = FIELD_OFFSET(RENAME, name) + u.len + 2; k = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); ok = FALSE;
    if (k) { k->replace = r->replace; k->bytes = u.len; memcpy(k->name, u.text, u.len); ok = FileResult(AskFile("NtSetInformationFile", h, k, n, 10)); HeapFree(GetProcessHeap(), 0, k); }
    ((void(WINAPI*)(void*))Real("ntdll", "RtlFreeUnicodeString"))(&u);
    return ok;
}
/* Systems before Vista cannot list the hard links of a file. Give the name it was asked by, which is one of them.
   The handle is a real one, so FindClose works. */
HANDLE WINAPI s_FindFirstFileNameW(LPCWSTR file, DWORD f, LPDWORD cch, LPWSTR out)
{
    WIN32_FIND_DATAW d; WCHAR full[1024]; LPWSTR part; DWORD n; HANDLE h; const WCHAR *t = full;
    REAL("kernel32", "FindFirstFileNameW")
    if (p) return ((HANDLE(WINAPI*)(LPCWSTR,DWORD,LPDWORD,LPWSTR))p)(file, f, cch, out);
    n = GetFullPathNameW(file, 1024, full, &part);
    if (!n || n >= 1024) { if (n) SetLastError(ERROR_FILENAME_EXCED_RANGE); return INVALID_HANDLE_VALUE; }
    if (t[0] == '\\' && t[1] == '\\' && t[2] == '?' && t[3] == '\\') t += 4;
    if (t[0] && t[1] == ':') t += 2;
    n = lstrlenW(t) + 1;
    if (*cch < n) { *cch = n; SetLastError(ERROR_MORE_DATA); return INVALID_HANDLE_VALUE; }
    h = FindFirstFileW(file, &d); if (h == INVALID_HANDLE_VALUE) return h;
    lstrcpyW(out, t); *cch = n; return h;
}
BOOL WINAPI s_FindNextFileNameW(HANDLE h, LPDWORD cch, LPWSTR out)
{ REAL("kernel32", "FindNextFileNameW") if (p) return ((BOOL(WINAPI*)(HANDLE,LPDWORD,LPWSTR))p)(h, cch, out);
  SetLastError(ERROR_HANDLE_EOF); return FALSE; }
NTSTATUS WINAPI s_RtlExpandEnvironmentStrings(void *env, PCWSTR src, SIZE_T len, PWSTR dst, SIZE_T cch, SIZE_T *got)
{
    struct { USHORT len, max; PWSTR text; } a, b; ULONG n = 0; NTSTATUS st; WCHAR none; REAL("ntdll", "RtlExpandEnvironmentStrings")
    if (p) return ((NTSTATUS(WINAPI*)(void*,PCWSTR,SIZE_T,PWSTR,SIZE_T,SIZE_T*))p)(env, src, len, dst, cch, got);
    if (len > 0x7FFE) return (NTSTATUS)0xC000000D;
    if (cch > 0x7FFE) cch = 0x7FFE;
    a.len = a.max = (USHORT)(len * 2); a.text = (PWSTR)src; b.len = 0; b.max = (USHORT)(dst ? cch * 2 : 0); b.text = dst ? dst : &none;
    st = ((NTSTATUS(WINAPI*)(void*,void*,void*,ULONG*))Real("ntdll", "RtlExpandEnvironmentStrings_U"))(env, &a, &b, &n);
    if (got) *got = n / 2;
    return st;
}
NTSTATUS WINAPI s_NtQueryOpenSubKeysEx(void *oa, ULONG cb, void *buf, ULONG *got)
{ REAL("ntdll", "NtQueryOpenSubKeysEx") return p ? ((NTSTATUS(WINAPI*)(void*,ULONG,void*,ULONG*))p)(oa, cb, buf, got) : (NTSTATUS)0xC0000002; }
NTSTATUS WINAPI s_NtOpenKeyEx(PHANDLE h, ACCESS_MASK acc, void *oa, ULONG opt)
{ REAL("ntdll", "NtOpenKeyEx") if (p) return ((NTSTATUS(WINAPI*)(PHANDLE,ACCESS_MASK,void*,ULONG))p)(h, acc, oa, opt);
  return ((NTSTATUS(WINAPI*)(PHANDLE,ACCESS_MASK,void*))Real("ntdll", "NtOpenKey"))(h, acc, oa); }
NTSTATUS WINAPI s_RtlDosPathNameToRelativeNtPathName_U_WithStatus(PCWSTR dos, void *nt, PWSTR *part, void *rel)
{ REAL("ntdll", "RtlDosPathNameToRelativeNtPathName_U_WithStatus") if (p) return ((NTSTATUS(WINAPI*)(PCWSTR,void*,PWSTR*,void*))p)(dos, nt, part, rel);
  if (rel) memset(rel, 0, 4 * sizeof(void *));                                                     /* no shorter form: use the full name */
  return s_RtlDosPathNameToNtPathName_U_WithStatus(dos, nt, part, NULL); }
NTSTATUS WINAPI s_RtlCopyMappedMemory(void *to, const void *from, SIZE_T n)
{ REAL("ntdll", "RtlCopyMappedMemory") if (p) return ((NTSTATUS(WINAPI*)(void*,const void*,SIZE_T))p)(to, from, n); memcpy(to, from, n); return 0; }
BOOLEAN WINAPI s_EventProviderEnabled(ULONG64 h, UCHAR level, ULONG64 kw)
{ REAL("advapi32", "EventProviderEnabled") return p ? ((BOOLEAN(WINAPI*)(ULONG64,UCHAR,ULONG64))p)(h, level, kw) : FALSE; }
ULONG WINAPI s_EnableTraceEx2(ULONG64 h, LPCGUID id, ULONG code, UCHAR level, ULONG64 any, ULONG64 all, ULONG ms, void *q)
{ REAL("advapi32", "EnableTraceEx2") return p ? ((ULONG(WINAPI*)(ULONG64,LPCGUID,ULONG,UCHAR,ULONG64,ULONG64,ULONG,void*))p)(h, id, code, level, any, all, ms, q) : ERROR_NOT_SUPPORTED; }
int WINAPI s_BrandingLoadString(LPCWSTR mod, ULONG id, LPWSTR out, int cch)
{ REAL("winbrand", "BrandingLoadString") if (p) return ((int(WINAPI*)(LPCWSTR,ULONG,LPWSTR,int))p)(mod, id, out, cch); if (out && cch) *out = 0; return 0; }
int __cdecl s__fseeki64(void *f, __int64 off, int from)
{
    __int64 at; REAL("msvcrt", "_fseeki64")
    if (p) return ((int(__cdecl*)(void*,__int64,int))p)(f, off, from);
    if (from == 2 && ((int(__cdecl*)(void*,long,int))Real("msvcrt", "fseek"))(f, 0, 2)) return -1;
    if (from && ((int(__cdecl*)(void*,__int64*))Real("msvcrt", "fgetpos"))(f, &at)) return -1;
    if (from) off += at;
    return off < 0 ? -1 : ((int(__cdecl*)(void*,const __int64*))Real("msvcrt", "fsetpos"))(f, &off);
}
/* Without the list of extra streams, answer that the file has none. */
HANDLE WINAPI s_FindFirstStreamW(LPCWSTR file, int level, void *out, DWORD f)
{ REAL("kernel32", "FindFirstStreamW") if (p) return ((HANDLE(WINAPI*)(LPCWSTR,int,void*,DWORD))p)(file, level, out, f);
  SetLastError(ERROR_HANDLE_EOF); return INVALID_HANDLE_VALUE; }
BOOL WINAPI s_FindNextStreamW(HANDLE h, void *out)
{ REAL("kernel32", "FindNextStreamW") if (p) return ((BOOL(WINAPI*)(HANDLE,void*))p)(h, out); SetLastError(ERROR_HANDLE_EOF); return FALSE; }
/* Vista's migration plug-ins for sound and printers: no such list, no such text */
BOOL WINAPI s_LoadStringByReference(DWORD f, LPCWSTR lang, LPCWSTR src, LPWSTR out, SIZE_T cch, LPCWSTR dir, DWORD *got)
{ REAL("kernelbase", "LoadStringByReference") if (p) return ((BOOL(WINAPI*)(DWORD,LPCWSTR,LPCWSTR,LPWSTR,SIZE_T,LPCWSTR,DWORD*))p)(f, lang, src, out, cch, dir, got);
  SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
HRESULT WINAPI s_DevCreateObjectQueryEx(int t, ULONG f, ULONG n, void *a, ULONG m, void *b, ULONG k, void *c, void *fn, void *ctx, void **out)
{ REAL("cfgmgr32", "DevCreateObjectQueryEx") if (p) return ((HRESULT(WINAPI*)(int,ULONG,ULONG,void*,ULONG,void*,ULONG,void*,void*,void*,void**))p)(t, f, n, a, m, b, k, c, fn, ctx, out);
  if (out) *out = NULL; return E_NOTIMPL; }
HRESULT WINAPI s_DevCreateObjectQueryFromIdEx(int t, LPCWSTR id, ULONG f, ULONG n, void *a, ULONG m, void *b, ULONG k, void *c, void *fn, void *ctx, void **out)
{ REAL("cfgmgr32", "DevCreateObjectQueryFromIdEx") if (p) return ((HRESULT(WINAPI*)(int,LPCWSTR,ULONG,ULONG,void*,ULONG,void*,ULONG,void*,void*,void*,void**))p)(t, id, f, n, a, m, b, k, c, fn, ctx, out);
  if (out) *out = NULL; return E_NOTIMPL; }
HRESULT WINAPI s_DevGetObjects(int t, ULONG f, ULONG n, void *a, ULONG m, void *b, ULONG *count, void **out)
{ REAL("cfgmgr32", "DevGetObjects") if (p) return ((HRESULT(WINAPI*)(int,ULONG,ULONG,void*,ULONG,void*,ULONG*,void**))p)(t, f, n, a, m, b, count, out);
  if (count) *count = 0; if (out) *out = NULL; return E_NOTIMPL; }
void WINAPI s_DevFreeObjects(ULONG n, void *list) { REAL("cfgmgr32", "DevFreeObjects") if (p) ((void(WINAPI*)(ULONG,void*))p)(n, list); }
#ifdef _M_IX86
/* Only Windows 2000 lacks these */
BOOL WINAPI s_GetModuleHandleExA(DWORD f, LPCSTR name, HMODULE *out)
{ WCHAR w[MAX_PATH]; REAL("kernel32", "GetModuleHandleExA") if (p) return ((BOOL(WINAPI*)(DWORD,LPCSTR,HMODULE*))p)(f, name, out);
  if (!name || f & 4) return s_GetModuleHandleExW(f, (LPCWSTR)name, out);                          /* 4: the name is an address */
  if (!MultiByteToWideChar(CP_ACP, 0, name, -1, w, MAX_PATH)) return FALSE; return s_GetModuleHandleExW(f, w, out); }
NTSTATUS WINAPI s_LdrGetDllHandleEx(ULONG f, PCWSTR path, PULONG chars, void *name, void **out)
{ NTSTATUS st; WCHAR w[MAX_PATH]; REAL("ntdll", "LdrGetDllHandleEx") if (p) return ((NTSTATUS(WINAPI*)(ULONG,PCWSTR,PULONG,void*,void**))p)(f, path, chars, name, out);
  st = ((NTSTATUS(WINAPI*)(PCWSTR,PULONG,void*,void**))Real("ntdll", "LdrGetDllHandle"))(path, chars, name, out);
  if (st >= 0 && !(f & 1) && GetModuleFileNameW((HMODULE)*out, w, MAX_PATH)) LoadLibraryW(w);      /* unless told not to, hold it */
  return st; }
NTSTATUS WINAPI s_NtQueryBootOptions(void *o, PULONG cb)
{ REAL("ntdll", "NtQueryBootOptions") return p ? ((NTSTATUS(WINAPI*)(void*,PULONG))p)(o, cb) : (NTSTATUS)0xC0000002; }
SNODE * WINAPI s_InterlockedFlushSList(SHEAD *h)
{ __int64 was; REAL("kernel32", "InterlockedFlushSList") if (p) return ((SNODE*(WINAPI*)(SHEAD*))p)(h);
  do was = *(volatile __int64 *)h; while (_InterlockedCompareExchange64((volatile __int64 *)h, 0, was) != was);
  return (SNODE *)(ULONG_PTR)(ULONG)was; }
/* No clean-up call when a thread ends */
DWORD WINAPI s_FlsAlloc(void *fn) { REAL("kernel32", "FlsAlloc") return p ? ((DWORD(WINAPI*)(void*))p)(fn) : TlsAlloc(); }
BOOL WINAPI s_FlsFree(DWORD i) { REAL("kernel32", "FlsFree") return p ? ((BOOL(WINAPI*)(DWORD))p)(i) : TlsFree(i); }
void * WINAPI s_FlsGetValue(DWORD i) { REAL("kernel32", "FlsGetValue") return p ? ((void*(WINAPI*)(DWORD))p)(i) : TlsGetValue(i); }
BOOL WINAPI s_FlsSetValue(DWORD i, void *v) { REAL("kernel32", "FlsSetValue") return p ? ((BOOL(WINAPI*)(DWORD,void*))p)(i, v) : TlsSetValue(i, v); }
HRESULT WINAPI s_FilterConnectCommunicationPort(LPCWSTR n, DWORD o, const void *c, WORD cb, void *sa, HANDLE *out)
{ REAL("fltlib", "FilterConnectCommunicationPort") return p ? ((HRESULT(WINAPI*)(LPCWSTR,DWORD,const void*,WORD,void*,HANDLE*))p)(n, o, c, cb, sa, out) : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); }
HRESULT WINAPI s_FilterSendMessage(HANDLE h, void *in, DWORD ci, void *out, DWORD co, DWORD *got)
{ REAL("fltlib", "FilterSendMessage") return p ? ((HRESULT(WINAPI*)(HANDLE,void*,DWORD,void*,DWORD,DWORD*))p)(h, in, ci, out, co, got) : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED); }
int __cdecl s__vsnwprintf(wchar_t *out, size_t n, const wchar_t *fmt, va_list a)
{ return ((VSNWP)Real("msvcrt", "_vsnwprintf"))(out, n, fmt, a); }
void * __fastcall s_bad_cast_text(void *self, int edx, const char *text)
{ REAL("msvcrt", "??0bad_cast@@QAE@PBD@Z") if (p) return ((void*(__fastcall*)(void*,int,const char*))p)(self, 0, text);
  return ((void*(__fastcall*)(void*,int,const char*const*))Real("msvcrt", "??0bad_cast@@QAE@ABQBD@Z"))(self, 0, &text); }
#endif
/* ---- the old system's stored secrets -------------------------------------- */
/* Systems before Vista keep the key to their stored secrets (passwords of services, the key behind protected
   data) in PolSecretEncryptionKey; later ones in PolEKList, with newer ciphers. Up to version 1703 Windows 10
   converts it when it first starts. From 1709 on it cannot: its logon service fails, and so does the start.
   Setup saves a copy of the old SECURITY file for the new Windows while it runs from its own small Windows 10.
   Convert that copy there. The old system's file stays as it is, so Setup can still go back to it. */
typedef struct { DWORD n, max; BYTE *p; } BLOB_;
typedef struct { void *alg, *key; BYTE hash[32]; } SEALER;
#ifndef _M_IX86
#define s_RegSaveKeyExW RegSaveKeyExW                             /* XP x64 has it */
#endif
static WCHAR g_config[MAX_PATH];                                   /* the old system's file, as Setup loads it */
#define SEALED(n) (60 + ((16 + (n)) / 16 + 1) * 16)
static BOOL Random_(BYTE *out, ULONG n)
{ FARPROC f = Real("bcrypt", "BCryptGenRandom"); return f && ((NTSTATUS(WINAPI*)(void*,BYTE*,ULONG,ULONG))f)(NULL, out, n, 2) >= 0; }
/* As Vista and later store it: version, name of the key, cipher (3: AES-256), flags, 32 random bytes, then the data
   with its length in front. */
static BOOL Seal(const BYTE *key, DWORD ck, const BYTE *id, const BYTE *in, DWORD n, BYTE *out)
{
    typedef NTSTATUS (WINAPI *OPEN)(void **, LPCWSTR, LPCWSTR, ULONG); typedef NTSTATUS (WINAPI *SET)(void *, LPCWSTR, const void *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *MAKE)(void *, void **, void *, ULONG, const BYTE *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *DO)(void *, BYTE *, ULONG, void *, void *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
    OPEN open = (OPEN)Real("bcrypt", "BCryptOpenAlgorithmProvider"); SET set = (SET)Real("bcrypt", "BCryptSetProperty");
    MAKE make = (MAKE)Real("bcrypt", "BCryptGenerateSymmetricKey"); DO run = (DO)Real("bcrypt", "BCryptEncrypt");
    FARPROC drop = Real("bcrypt", "BCryptDestroyKey"), shut = Real("bcrypt", "BCryptCloseAlgorithmProvider");
    static const WCHAR ecb[] = L"ChainingModeECB"; HASH h; BYTE k[32]; void *a = NULL, *s = NULL; ULONG got = 0, size = SEALED(n) - 60; int i; BOOL ok;
    if (!open || !set || !make || !run || !drop || !shut) return FALSE;
    memset(out, 0, SEALED(n)); out[3] = 1; memcpy(out + 4, id, 16); out[20] = 3;
    if (!Random_(out + 28, 32)) return FALSE;
    HashInit(&h, H_SHA256); HashAdd(&h, key, ck);
    for (i = 0; i < 1000; i++) HashAdd(&h, out + 28, 32);
    HashEnd(&h, k);
    *(DWORD *)(out + 60) = n; memcpy(out + 76, in, n);
    ok = open(&a, L"AES", NULL, 0) >= 0 && set(a, L"ChainingMode", ecb, sizeof ecb, 0) >= 0 && make(a, &s, NULL, 0, k, 32, 0) >= 0
        && run(s, out + 60, size, NULL, NULL, 0, out + 60, size, &got, 0) >= 0 && got == size;
    if (s) ((NTSTATUS(WINAPI*)(void*))drop)(s);
    if (a) ((NTSTATUS(WINAPI*)(void*, ULONG))shut)(a, 0);
    SecureZeroMemory(k, sizeof k); return ok;
}
static void Rc4(const BYTE *k, DWORD ck, BYTE *d, DWORD n)
{
    BYTE s[256], t; DWORD i, j = 0, x = 0;
    for (i = 0; i < 256; i++) s[i] = (BYTE)i;
    for (i = 0; i < 256; i++) { j = (j + s[i] + k[i % ck]) & 255; t = s[i]; s[i] = s[j]; s[j] = t; }
    for (i = j = 0; x < n; x++) { i = (i + 1) & 255; j = (j + s[i]) & 255; t = s[i]; s[i] = s[j]; s[j] = t; d[x] ^= s[(s[i] + s[j]) & 255]; }
}
/* The data of a key's unnamed value; free it with HeapFree */
static BYTE *Unnamed(HKEY k, DWORD *n)
{
    BYTE *b; *n = 0;
    if (RegQueryValueExW(k, NULL, NULL, NULL, NULL, n) || !(b = HeapAlloc(GetProcessHeap(), 0, *n + 1))) return NULL;
    if (!RegQueryValueExW(k, NULL, NULL, NULL, b, n)) return b;
    HeapFree(GetProcessHeap(), 0, b); return NULL;
}
/* Some secrets' names end in a zero character, so open them by length. */
static HKEY OpenCounted(HKEY root, WCHAR *name, DWORD chars, DWORD access)
{
    struct { ULONG size; HANDLE root; struct { USHORT n, max; WCHAR *p; } *name; ULONG flags; void *sd, *qos; } a;
    struct { USHORT n, max; WCHAR *p; } u; HANDLE k = NULL; FARPROC open = Real("ntdll", "NtOpenKey");
    u.n = u.max = (USHORT)(chars * 2); u.p = name; memset(&a, 0, sizeof a); a.size = sizeof a; a.root = root; a.name = (void *)&u; a.flags = 0x40;
    return open && ((NTSTATUS(WINAPI*)(HANDLE*, DWORD, void*))open)(&k, access, &a) >= 0 ? (HKEY)k : NULL;
}
static void ConvertSecret(HKEY k, BYTE *old, const BYTE *key, const BYTE *id)
{
    FARPROC decrypt = Real("advapi32", "SystemFunction005"); DWORD n, size; BLOB_ in, with, out; BYTE *b = Unnamed(k, &n), *plain, *sealed;
    if (b && n >= 4 && decrypt && (size = *(DWORD *)b) <= n - 4 && size && (plain = HeapAlloc(GetProcessHeap(), 0, size)) != NULL) {
        in.n = in.max = out.n = out.max = size; in.p = b + n - size; out.p = plain; with.n = with.max = 16; with.p = old;
        if (((NTSTATUS(WINAPI*)(BLOB_*, BLOB_*, BLOB_*))decrypt)(&in, &with, &out) >= 0 && out.n <= size
            && (sealed = HeapAlloc(GetProcessHeap(), 0, SEALED(out.n))) != NULL) {
            if (Seal(key, 32, id, plain, out.n, sealed)) RegSetValueExW(k, NULL, 0, REG_NONE, sealed, SEALED(out.n));
            HeapFree(GetProcessHeap(), 0, sealed);
        }
        SecureZeroMemory(plain, size); HeapFree(GetProcessHeap(), 0, plain);
    }
    if (b) HeapFree(GetProcessHeap(), 0, b);
}
/* The name that Windows gives the key it starts with */
static const BYTE START_ID[16] = {0xEC,0xFF,0xE1,0x7B,0x2A,0x99,0x74,0x40,0xAA,0x93,0x9A,0xDB,0xFF,0x26,0xF1,0xFC};
/* policy: the key SECURITY\Policy. boot: the key that Windows itself starts with. */
static BOOL ConvertKeyStore(HKEY policy, const BYTE *boot)
{
    static const BYTE check[16] = {0x80,0x3A,0xCE,0xF0,0x5F,0x15,0xD3,0x11,0xB7,0xE6,0x00,0x80,0x5F,0x48,0xCA,0xEB};
    BYTE *b = NULL, k[16], id[16], key[32], sealed[SEALED(84)]; DWORD n = 0, i, j, chars, list[21]; HASH h; HKEY old, now, s; WCHAR name[260]; BOOL ok = FALSE;
    if (RegOpenKeyExW(policy, L"PolSecretEncryptionKey", 0, KEY_QUERY_VALUE, &old)) return FALSE;
    b = Unnamed(old, &n); RegCloseKey(old);
    if (b && n >= 76) {
        HashInit(&h, H_MD5); HashAdd(&h, boot, 16);
        for (i = 0; i < 1000; i++) HashAdd(&h, b + 60, 16);
        HashEnd(&h, k); Rc4(k, 16, b + 12, 48);
        ok = !memcmp(b + 12, check, 16) && Random_(id, 16) && Random_(key, 32);
    }
    if (ok) {
        /* version, name of the current key, 3, number of keys; then for each its name, cipher, length and the key */
        memset(list, 0, sizeof list); list[0] = 3; memcpy(list + 1, id, 16); list[5] = 3; list[6] = 1;
        memcpy(list + 7, id, 16); list[11] = 3; list[12] = 32; memcpy(list + 13, key, 32);
        ok = Seal(boot, 16, START_ID, (BYTE *)list, sizeof list, sealed)
            && !RegCreateKeyExW(policy, L"PolEKList", 0, NULL, 0, KEY_SET_VALUE, NULL, &now, NULL);
        if (ok) { ok = !RegSetValueExW(now, NULL, 0, REG_NONE, sealed, sizeof sealed); RegCloseKey(now); }
    }
    if (ok && !RegOpenKeyExW(policy, L"Secrets", 0, KEY_READ, &old)) {
        for (i = 0; chars = 260, !RegEnumKeyExW(old, i, name, &chars, NULL, NULL, NULL, NULL); i++) {
            if (!(s = OpenCounted(old, name, chars, KEY_READ))) continue;
            for (j = 0; j < 2; j++)
                if (!RegOpenKeyExW(s, j ? L"OldVal" : L"CurrVal", 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &now)) { ConvertSecret(now, b + 28, key, id); RegCloseKey(now); }
            RegCloseKey(s);
        }
        RegCloseKey(old);
    }
    if (ok) RegDeleteKeyW(policy, L"PolSecretEncryptionKey");
    if (b) { SecureZeroMemory(b, n); HeapFree(GetProcessHeap(), 0, b); }
    SecureZeroMemory(key, sizeof key); SecureZeroMemory(list, sizeof list); return ok;
}
/* The key is spread over the class names of four keys. lsa: the key Control\Lsa */
static BOOL BootKey(HKEY lsa, BYTE *out)
{
    static const WCHAR *const names[4] = {L"JD", L"Skew1", L"GBG", L"Data"};
    static const BYTE order[16] = {8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7};
    BYTE raw[16]; WCHAR text[16]; DWORD n; int i, j, c; HKEY k; LONG e;
    for (i = 0; i < 4; i++) {
        if (RegOpenKeyExW(lsa, names[i], 0, KEY_QUERY_VALUE, &k)) return FALSE;
        n = 16; e = RegQueryInfoKeyW(k, text, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); RegCloseKey(k);
        if (e || n != 8) return FALSE;
        for (j = 0; j < 8; j++) {
            c = text[j] | 32; c = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (c < 0) return FALSE;
            raw[i * 4 + j / 2] = (BYTE)(j & 1 ? raw[i * 4 + j / 2] | c : c << 4);
        }
    }
    for (i = 0; i < 16; i++) out[i] = raw[order[i]];
    return TRUE;
}
static BOOL OldBootKey(BYTE *out)
{
    static const WCHAR root[] = L"UpgradeOldSystem"; WCHAR path[MAX_PATH], sub[] = L"UpgradeOldSystem\\ControlSet001\\Control\\Lsa"; DWORD now = 1, n = sizeof now; HKEY k; BOOL ok = FALSE; int i;
    lstrcpyW(path, g_config); for (i = lstrlenW(path); i && path[i - 1] != '\\'; i--) ;
    lstrcpyW(path + i, L"system");
    if (RegLoadKeyW(HKEY_LOCAL_MACHINE, root, path)) return FALSE;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"UpgradeOldSystem\\Select", 0, KEY_QUERY_VALUE, &k)) { RegQueryValueExW(k, L"Current", NULL, NULL, (BYTE *)&now, &n); RegCloseKey(k); }
    for (i = 29; i > 26; i--, now /= 10) sub[i] = (WCHAR)('0' + now % 10);
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &k)) { ok = BootKey(k, out); RegCloseKey(k); }
    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, root); return ok;
}
/* Where an account has no password of one kind (always so for the old LAN Manager kind on many systems), old systems
   store a header of 4 bytes and nothing behind it. Newer versions of Windows 10 can take the header itself for a
   password, and then no password is right any more. A length of 0 means the same and is understood by all. */
static BOOL EmptyPasswords(HKEY users)
{
    WCHAR name[16]; DWORD i, j, chars, n; HKEY k; BYTE *b; BOOL any = FALSE, change;
    for (i = 0; chars = 16, !RegEnumKeyExW(users, i, name, &chars, NULL, NULL, NULL, NULL); i++) {
        if (chars != 8 || RegOpenKeyExW(users, name, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &k)) continue;
        n = 0; b = NULL; change = FALSE;
        if (!RegQueryValueExW(k, L"V", NULL, NULL, NULL, &n) && n >= 0xCC && (b = HeapAlloc(GetProcessHeap(), 0, n)) != NULL
            && !RegQueryValueExW(k, L"V", NULL, NULL, b, &n)) {
            for (j = 0xA0; j <= 0xC4; j += 12) if (*(DWORD *)(b + j) == 4) { *(DWORD *)(b + j) = 0; change = TRUE; }
            if (change && !RegSetValueExW(k, L"V", 0, REG_BINARY, b, n)) any = TRUE;
        }
        if (b) { SecureZeroMemory(b, n); HeapFree(GetProcessHeap(), 0, b); }
        RegCloseKey(k);
    }
    return any;
}
/* Change one of the files that Setup saved for the new Windows: security (with the old boot key) or sam */
static void ConvertSaved(LPCWSTR file, DWORD format, BOOL security)
{
    static const WCHAR root[] = L"UpgradeOldFile"; WCHAR work[MAX_PATH], done[MAX_PATH]; BYTE boot[16]; HKEY k; BOOL ok = FALSE;
    if (lstrlenW(file) > MAX_PATH - 8) return;
    HivePrivileges();
    if (security && !OldBootKey(boot)) return;
    lstrcpyW(work, file); lstrcatW(work, L".old"); lstrcpyW(done, file); lstrcatW(done, L".new");
    if (CopyFileW(file, work, FALSE) && !RegLoadKeyW(HKEY_LOCAL_MACHINE, root, work)) {
        if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, security ? L"UpgradeOldFile\\Policy" : L"UpgradeOldFile\\SAM\\Domains\\Account\\Users", 0, KEY_ALL_ACCESS, &k)) {
            ok = security ? ConvertKeyStore(k, boot) : EmptyPasswords(k); RegCloseKey(k);
        }
        if (ok && !RegOpenKeyExW(HKEY_LOCAL_MACHINE, root, 0, KEY_READ, &k)) { DeleteFileW(done); ok = !s_RegSaveKeyExW(k, done, NULL, format); RegCloseKey(k); }
        RegUnLoadKeyW(HKEY_LOCAL_MACHINE, root);
        if (ok) MoveFileExW(done, file, MOVEFILE_REPLACE_EXISTING);
    }
    DeleteFileW(work); SecureZeroMemory(boot, sizeof boot);
}
LONG WINAPI s_RegLoadKeyW(HKEY k, LPCWSTR name, LPCWSTR file)
{ if (file && EndsIn(file, L"\\config\\security") && lstrlenW(file) < MAX_PATH) lstrcpyW(g_config, file);
  return RegLoadKeyW(k, name, file); }
static LONG WINAPI SaveForUpgrade(HKEY k, LPCWSTR f, LPSECURITY_ATTRIBUTES sa, DWORD fl)
{ LONG r = s_RegSaveKeyExW(k, f, sa, fl);
  if (!r && f && g_config[0] && EndsIn(f, L"\\oldconfig\\security")) ConvertSaved(f, fl, TRUE);
  if (!r && f && EndsIn(f, L"\\oldconfig\\sam")) ConvertSaved(f, fl, FALSE);
  return r; }
/* upgdriver.dll looks this one function up by name. */
FARPROC WINAPI s_GetProcAddress(HMODULE h, LPCSTR name)
{ return (ULONG_PTR)name >> 16 && !lstrcmpA(name, "RegSaveKeyExW") ? (FARPROC)SaveForUpgrade : GetProcAddress(h, name); }

/* ======== VPN profiles that connect by themselves ======== */
/* The plug-in for dial-up and VPN connections asks for one; Vista has no such thing, so there is none. */
DWORD WINAPI s_GetAutoTriggerProfileInfo(wchar_t *book, DWORD n, wchar_t *entry, DWORD m, void *guid, void *more)
{ REAL("rasapi32", "GetAutoTriggerProfileInfo")
  if (p) return ((DWORD(WINAPI*)(wchar_t*,DWORD,wchar_t*,DWORD,void*,void*))p)(book, n, entry, m, guid, more);
  return ERROR_FILE_NOT_FOUND; }
DWORD WINAPI s_RasSetAutoTriggerProfile(const wchar_t *book, const wchar_t *entry, void *guid, void *a, void *b, void *c)
{ REAL("rasapi32", "RasSetAutoTriggerProfile")
  if (p) return ((DWORD(WINAPI*)(const wchar_t*,const wchar_t*,void*,void*,void*,void*))p)(book, entry, guid, a, b, c);
  return ERROR_NOT_SUPPORTED; }
/* ---- Windows 11 version 26H2 -------------------------------------------- */
BOOL WINAPI s_InitOnceExecuteOnce(void *volatile *once, BOOL (WINAPI *fn)(void*volatile*, void*, void**), void *arg, void **ctx)
{
    BOOL pending = FALSE; void *v = NULL; REAL("kernel32", "InitOnceExecuteOnce")
    if (p) return ((BOOL(WINAPI*)(void*volatile*,void*,void*,void**))p)(once, fn, arg, ctx);
    s_InitOnceBeginInitialize(once, 0, &pending, &v);
    if (pending) {
        if (!fn(once, arg, &v)) { s_InitOnceComplete(once, 4, NULL); return FALSE; }
        s_InitOnceComplete(once, 0, v);
    }
    if (ctx) *ctx = v;
    return TRUE;
}
/* The older form returns the bytes it needs, or 0 for a bad name. */
NTSTATUS WINAPI s_RtlGetFullPathName_UEx(LPCWSTR name, ULONG size, LPWSTR out, LPWSTR *part, ULONG *need)
{
    static ULONG (WINAPI *old)(LPCWSTR, ULONG, LPWSTR, LPWSTR *); ULONG n; REAL("ntdll", "RtlGetFullPathName_UEx")
    if (p) return ((NTSTATUS(WINAPI*)(LPCWSTR,ULONG,LPWSTR,LPWSTR*,ULONG*))p)(name, size, out, part, need);
    if (!old) *(FARPROC *)&old = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetFullPathName_U");
    n = old ? old(name, size, out, part) : 0;
    if (need) *need = n;
    return n ? 0 : (NTSTATUS)0xC0000033;
}
NTSTATUS WINAPI s_ZwQueryLicenseValue(void *name, ULONG *type, void *data, ULONG size, ULONG *got)
{ REAL("ntdll", "ZwQueryLicenseValue") return p ? ((NTSTATUS(WINAPI*)(void*,ULONG*,void*,ULONG,ULONG*))p)(name, type, data, size, got) : (NTSTATUS)0xC0000034; }
NTSTATUS WINAPI s_BCryptGenRandom(void *alg, BYTE *out, ULONG n, ULONG f)
{
    static BOOLEAN (WINAPI *old)(void *, ULONG); REAL("bcrypt", "BCryptGenRandom")
    if (p) return ((NTSTATUS(WINAPI*)(void*,BYTE*,ULONG,ULONG))p)(alg, out, n, f);
    if (!old) *(FARPROC *)&old = GetProcAddress(LoadLibraryW(L"advapi32.dll"), "SystemFunction036");
    return old && old(out, n) ? 0 : (NTSTATUS)0xC0000001;
}
#ifndef _M_IX86
/* DISM works in a helper program, DismHost.exe. In version 26H2 that one still cancels its timers while
   it exits. Windows 7 calls that an error, and shows "has stopped working" until someone closes it: setup
   waits. Its work is done by then, so let it end quietly. It sets its own error mode, so that cannot be
   passed on; a job can say the same. Programs it starts stay outside. */
/* DISM's parts come out of the image that it works on. From version 27H2 on those say that they need Windows 10. Where
   the disc brings older ones, in the folder olddism next to this helper, put those in their place first. */
static void CopyTree(WCHAR *from, WCHAR *to)                 /* both have room for MAX_PATH characters */
{
    WIN32_FIND_DATAW d; HANDLE h; int n = lstrlenW(from), k = lstrlenW(to);
    if (n > MAX_PATH - 8) return;
    lstrcpyW(from + n, L"\\*");
    h = FindFirstFileW(from, &d);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            int c = lstrlenW(d.cFileName);
            if (d.cFileName[0] == '.' || n + c + 10 > MAX_PATH || k + c + 10 > MAX_PATH) continue;
            lstrcpyW(from + n, L"\\"); lstrcatW(from, d.cFileName);
            lstrcpyW(to + k, L"\\"); lstrcatW(to, d.cFileName);
            if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { CreateDirectoryW(to, NULL); CopyTree(from, to); }
            else { SetFileAttributesW(to, FILE_ATTRIBUTE_NORMAL); CopyFileW(from, to, FALSE); }
        } while (FindNextFileW(h, &d));
        FindClose(h);
    }
    from[n] = to[k] = 0;
}
static void OlderDism(LPCWSTR app, LPCWSTR line)
{
    WCHAR to[MAX_PATH], from[MAX_PATH]; HANDLE f; BYTE head[1024]; DWORD got = 0, pe; int i; WCHAR end = ' ';
    if (!app) { app = line; if (app && *app == '"') { app++; end = '"'; } } else end = 0;
    for (i = 0; app && app[i] && app[i] != end; i++) { if (i == MAX_PATH - 1) return; ((volatile WCHAR *)to)[i] = app[i]; }
    if (!app) return;
    to[i] = 0;
    if (!EndsIn(to, L"\\dismhost.exe")) return;
    f = CreateFileW(to, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    ReadFile(f, head, sizeof head, &got, NULL);
    CloseHandle(f);
    if (got != sizeof head || (pe = *(DWORD *)(head + 60)) > sizeof head - 76 || *(WORD *)(head + pe + 72) <= 6) return;
    if (!GetModuleFileNameW(g_self, from, MAX_PATH - 8)) return;
    lstrcpyW((WCHAR *)LastPart(from), L"olddism");
    ((WCHAR *)LastPart(to))[-1] = 0;
    CopyTree(from, to);
}
BOOL WINAPI s_CreateProcessW(LPCWSTR app, LPWSTR line, LPSECURITY_ATTRIBUTES ps, LPSECURITY_ATTRIBUTES ts, BOOL inherit,
                             DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim; HANDLE job; DWORD e; BYTE *z = (BYTE *)&lim; UINT i;
    if (*(volatile DWORD *)0x7FFE026C != 6 || *(volatile DWORD *)0x7FFE0270 > 1)          /* only Vista and 7 */
        return CreateProcessW(app, line, ps, ts, inherit, flags, env, dir, si, pi);
    OlderDism(app, line);
    if (!CreateProcessW(app, line, ps, ts, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi)) return FALSE;
    e = GetLastError();
    for (i = 0; i < sizeof lim; i++) ((volatile BYTE *)z)[i] = 0;
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    job = CreateJobObjectW(NULL, NULL);
    if (job) {                                             /* if any of this fails, go on without it */
        if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof lim)) AssignProcessToJobObject(job, pi->hProcess);
        CloseHandle(job);                                  /* it lives as long as the program */
    }
    if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
    SetLastError(e);
    return TRUE;
}
#endif
