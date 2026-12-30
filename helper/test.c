#include <windows.h>
#include <stdio.h>
/* exercises the helper: call each fallback-able function and an SEH4 frame routed through it */
typedef int (__cdecl *EH4)(ULONG*,void*,void*,void*,void*,void*);
EH4 g; int fin=0;
extern ULONG_PTR __security_cookie;
static int __cdecl H(void*r,void*f,void*c,void*d){ return g((ULONG*)&__security_cookie,0,r,f,c,d); }
__declspec(noinline) static void inner(volatile int*p){ void**fr; __try{ __asm{ mov eax, fs:[0]
 mov fr, eax } fr[1]=(void*)H; *p=1; } __finally{ fin++; } }
__declspec(noinline) static int outer(volatile int*p){ void**fr; int r=0; __try{ __asm{ mov eax, fs:[0]
 mov fr, eax } fr[1]=(void*)H; inner(p); r=-1; } __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION?1:0){ r=7; } return r; }
int main(){ HMODULE h=LoadLibraryA("upgshim.dll"); wchar_t b[16]; wchar_t*e; char s[8]; printf("load %p\n",h); if(!h)return 1;
 g=(EH4)GetProcAddress(h,"_except_handler4_common"); {int q=outer(NULL); printf("seh=%d finally=%d (want 7,1)\n",q,fin); q=outer(NULL); printf("seh again=%d finally=%d (want 7,2)\n",q,fin);}
 { int(__cdecl*cpy)(wchar_t*,size_t,const wchar_t*)=(void*)GetProcAddress(h,"wcscpy_s"); int(__cdecl*cat)(wchar_t*,size_t,const wchar_t*)=(void*)GetProcAddress(h,"wcscat_s"); cpy(b,16,L"abc"); cat(b,16,L"def"); printf("%ls (want abcdef)\n",b); {int q=cpy(b,3,L"toolong"); printf("%d (want 34)\n",q);} }
 { int(__cdecl*n)(char*,size_t,const char*,size_t)=(void*)GetProcAddress(h,"strncpy_s"); n(s,8,"hello",3); printf("%s (want hel)\n",s); }
 { unsigned __int64(__cdecl*u)(const wchar_t*,wchar_t**,int)=(void*)GetProcAddress(h,"_wcstoui64"); printf("%I64u %I64x (want 18446744073709551615 ff)\n",u(L"18446744073709551615",&e,10),u(L"0xFF",0,16)); }
 { int(__cdecl*v)(const wchar_t*,va_list)=(void*)GetProcAddress(h,"_vscwprintf"); int a[]={12345}; printf("%d (want 7)\n",v(L"x%dy",(va_list)a)); }
 { DWORD t=0,c=0; LONG(WINAPI*r)(HKEY,LPCWSTR,LPCWSTR,DWORD,DWORD*,void*,DWORD*)=(void*)GetProcAddress(h,"SHRegGetValueW"); {LONG q=r(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"ProductName",0xffff,&t,0,&c); printf("reg %ld type %lu (want 0,1)\n",q,t);} }
 { void*(WINAPI*al)(SIZE_T,ULONG,char*,int,int)=(void*)GetProcAddress(h,"MFHeapAlloc"); void(WINAPI*fr)(void*)=(void*)GetProcAddress(h,"MFHeapFree"); char*m=al(64,8,0,0,0); printf("heap %d (want 0)\n",m[10]); fr(m); }
 return 0; }
