@echo off
rem Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout
title GhostScout setup
echo.
echo   GhostScout setup
echo.
echo   This will:
echo     1. sign the GhostScout scripts with your code signing certificate, if you have one
echo     2. check them, install them for your account only, and run the self-test
echo     3. add a GhostScout shortcut to the desktop and Start menu
echo.
echo   It needs no administrator rights, changes no security settings, and scans nothing.
echo.
choice /C YN /M "  Continue"
if errorlevel 2 exit /b
where pwsh >nul 2>nul
if errorlevel 1 (
  echo   PowerShell 7 is not installed. Install it first, then run this again.
  pause
  exit /b 1
)
pwsh -NoProfile -Command "$f = '%~dp0Setup.ps1'; Unblock-File -LiteralPath $f; $n = (Select-String -LiteralPath '%~dp0GhostScout.Settings.ps1' -Pattern 'SigningCertificate\s*=\s*''([^'']*)''').Matches[0].Groups[1].Value; $c = if ($n) { Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -eq $n | Select-Object -First 1 }; if ($c) { [void](Set-AuthenticodeSignature -LiteralPath $f -Certificate $c -HashAlgorithm SHA256) }; & $f"
echo.
pause
