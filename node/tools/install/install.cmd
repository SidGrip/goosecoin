@echo off
rem Goose3 wallet (test network): put the program in your Start menu (no admin, only your own
rem user folders). Its folder and shortcut names differ from the goosecoin-2 wallet's (%LOCALAPPDATA%\GOOSECOIN,
rem "GOOSECOIN Wallet.lnk"), so installing or removing this one never touches that one.
rem   install.cmd             copy goosecoin-wallet.exe and add a Start menu shortcut
rem   install.cmd /uninstall  remove the program and the shortcut (your wallet's data stays)
setlocal
set "DIR=%LOCALAPPDATA%\Programs\Goose3 wallet"
set "LNK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Goose3 wallet (test network).lnk"
if /i "%~1"=="/uninstall" goto uninstall
if not exist "%DIR%" mkdir "%DIR%"
copy /y "%~dp0goosecoin-wallet.exe" "%DIR%\goosecoin-wallet.exe" >nul || (echo Could not copy the program. Is the wallet still open? & exit /b 1)
rem the BOINC client that comes with the wallet (a zip made without it has no boinc folder)
if exist "%~dp0boinc\boinc.exe" (
  if not exist "%DIR%\boinc" mkdir "%DIR%\boinc"
  copy /y "%~dp0boinc\*" "%DIR%\boinc\" >nul || (echo Could not copy the science client. Quit the wallet first. & exit /b 1)
)
del /q "%LNK%" 2>nul
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:LNK); $s.TargetPath=$env:DIR+'\goosecoin-wallet.exe'; $s.Arguments=''; $s.IconLocation=$env:DIR+'\goosecoin-wallet.exe,0'; $s.WorkingDirectory=$env:DIR; $s.Description='Goose3 wallet (test network)'; $s.Save()" || exit /b 1
echo Installed. Open it from the Start menu: Goose3 wallet (test network)
exit /b 0
:uninstall
del /q "%LNK%" 2>nul
del /q "%DIR%\goosecoin-wallet.exe" 2>nul
if exist "%DIR%\boinc" rmdir /s /q "%DIR%\boinc"
rem older builds kept the web view's cache beside the program
if exist "%DIR%\goosecoin-wallet.exe.WebView2" rmdir /s /q "%DIR%\goosecoin-wallet.exe.WebView2"
rmdir "%DIR%" 2>nul
echo Removed the Goose3 wallet program and shortcut. Your wallet's data folder was not touched.
exit /b 0
