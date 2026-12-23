@echo off
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
if not defined VS echo Visual Studio C++ tools were not found.& exit /b 1
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
if not exist build mkdir build

cl /nologo /std:c++20 /O2 /MT /W4 /EHsc /utf-8 /guard:cf /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /DWINVER=0x0A00 /D_WIN32_WINNT=0x0A00 ^
  /MP /Fo"build\\" src\*.cpp ..\src\transport.cpp /Fe"..\Damn Fast SFTP Client.exe" ^
  /link /SUBSYSTEM:WINDOWS /guard:cf /CETCOMPAT /MANIFEST:EMBED /MANIFESTINPUT:..\src\app.manifest ^
  bcrypt.lib crypt32.lib ws2_32.lib user32.lib gdi32.lib shell32.lib shlwapi.lib ole32.lib comctl32.lib advapi32.lib
if errorlevel 1 exit /b 1
echo Built "Damn Fast SFTP Client.exe"
