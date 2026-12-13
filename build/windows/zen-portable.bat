@echo off
setlocal
set "MOZ_LEGACY_PROFILES=1"
set "HERE=%~dp0"
set "PROFILE=%HERE%zen-profile"
start "" "%HERE%zen.exe" -profile "%PROFILE%" -no-remote %*
endlocal
