@echo off
setlocal

cl /nologo /O2 /W3 /GS- /guard:cf- /DUNICODE /D_UNICODE ^
   /LD dllmain.c hooks.c xxtea.c ^
   /Fe:eac_proxy.dll ^
   /link /NODEFAULTLIB:libcmt

cl /nologo /O2 /W3 /DUNICODE /D_UNICODE ^
   launcher.c ^
   /Fe:launcher.exe ^
   /link kernel32.lib user32.lib

echo.
echo Built: eac_proxy.dll  and  launcher.exe
