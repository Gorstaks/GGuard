@echo off
setlocal
rem Builds GGuard.exe using the C# compiler built into the .NET Framework.
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo ERROR: built-in csc.exe not found on this machine.
    exit /b 1
)
"%CSC%" /nologo /target:exe /platform:anycpu /optimize+ /out:"%~dp0GGuard.exe" "%~dp0GGuard.cs"
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)
echo Built %~dp0GGuard.exe
echo Run GGuard.exe once, approve the UAC prompt, and you are protected from then on.
