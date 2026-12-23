@echo off
cd /d "%~dp0"

set "compiler=%windir%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
"%compiler%" /nologo /optimize+ /platform:x64 /r:System.Web.Extensions.dll /out:..\lens.exe Lens.cs || exit /b 1
"%compiler%" /nologo /optimize+ /platform:x64 /r:System.Web.Extensions.dll /target:winexe /define:GUI /out:..\StorageLens.exe Lens.cs

