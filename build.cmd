@echo off
rem Builds HookChainCompat.asi and its tests with MSVC x64 (found through vswhere), static CRT.
rem "build.cmd test" also runs the tests.
setlocal
cd /d "%~dp0"
if defined VCINSTALLDIR goto build
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`call "%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (echo MSVC x64 build tools not found & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
:build
if not exist out\overlaytest mkdir out\overlaytest
set FLAGS=/nologo /O2 /MT /EHsc /std:c++17 /W3 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS
cl %FLAGS% /LD src\HookChainCompat.cpp /Fo:out\ /Fe:out\HookChainCompat.asi /link /NOLOGO || exit /b 1
copy /y src\HookChainCompat.ini out\ >nul || exit /b 1
rem Stand-ins for Steam's overlay DLL and an unrelated DLL, for the load-blocking tests.
cl /nologo /O2 /MT /LD /W3 /DUNICODE /D_UNICODE tests\overlay_dummy.cpp /Fo:out\ /Fe:out\overlaytest\gameoverlayrenderer64.dll /link /NOLOGO || exit /b 1
copy /y out\overlaytest\gameoverlayrenderer64.dll out\overlaytest\other_dummy.dll >nul || exit /b 1
cl %FLAGS% tests\test_hookchain.cpp /Fo:out\ /Fe:out\test_hookchain.exe /link /NOLOGO || exit /b 1
echo BUILD OK
if /i "%~1"=="test" out\test_hookchain.exe
