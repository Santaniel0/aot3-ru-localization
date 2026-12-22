@echo off
setlocal
cd /d "%~dp0"

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo ERROR: .NET Framework 4.x csc.exe not found at %CSC%
    exit /b 1
)

if not exist obj mkdir obj
if not exist dist mkdir dist

echo [1/3] Compiling payload packer...
"%CSC%" /nologo /optimize+ /target:exe /out:obj\PackPayload.exe ^
  /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll ^
  src\PackPayload.cs
if errorlevel 1 exit /b 1

echo [2/3] Packing translations\ into obj\ru_translations.zip...
obj\PackPayload.exe translations obj\ru_translations.zip
if errorlevel 1 exit /b 1

echo [3/3] Compiling dist\AOT3_RuInstaller.exe...
"%CSC%" /nologo /optimize+ /codepage:65001 /target:winexe /out:dist\AOT3_RuInstaller.exe ^
  /resource:obj\ru_translations.zip,ru_translations.zip ^
  /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
  /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll ^
  src\Aot3Patcher.cs src\Aot3KeyFinder.cs src\Aot3FontPatcher.cs src\InstallerForm.cs
if errorlevel 1 exit /b 1

echo.
echo SUCCESS! Built: dist\AOT3_RuInstaller.exe
dir dist\AOT3_RuInstaller.exe | findstr /i "AOT3_RuInstaller.exe"
endlocal
