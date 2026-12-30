@echo off
rem Builds upgshim.dll (32-bit) and upgshim64.dll. Run from any prompt; needs Visual Studio 2019 C++ tools.
set VC=C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvarsall.bat
cd /d "%~dp0"
setlocal
call "%VC%" x86 >nul
cl /nologo /c /O1 /GS- /Gs999999 /Zl /arch:IA32 /W3 /wd4100 upgshim.c excname.cpp || exit /b 1
link /nologo /DLL /NODEFAULTLIB /ENTRY:DllEntry /DEF:upgshim.def /SUBSYSTEM:WINDOWS,5.01 /OSVERSION:5.0 /SAFESEH:NO /MERGE:.rdata=.text /OUT:upgshim.dll upgshim.obj excname.obj kernel32.lib advapi32.lib libvcruntime.lib libcmt.lib || exit /b 1
del upgshim.obj excname.obj upgshim.exp upgshim.lib
endlocal
setlocal
call "%VC%" x64 >nul
cl /nologo /c /O1 /Gy /GS- /Gs999999 /Zl /W3 /wd4100 /Foupgshim64.obj upgshim.c || exit /b 1
link /nologo /DLL /NODEFAULTLIB /OPT:REF /ENTRY:DllEntry /DEF:upgshim64.def /SUBSYSTEM:WINDOWS,5.02 /OSVERSION:5.2 /OUT:upgshim64.dll upgshim64.obj kernel32.lib advapi32.lib libvcruntime.lib libcmt.lib || exit /b 1
del upgshim64.obj upgshim64.exp upgshim64.lib
endlocal