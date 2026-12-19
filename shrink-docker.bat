@echo off
setlocal EnableExtensions
rem Gives the space Docker no longer uses back to drive C. The platform is stopped meanwhile;
rem no image, setting or data is deleted. Double-click, and say Yes to Windows' question.
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
set "DISK=%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx"
if not exist "%DISK%" (
  echo [FAIL] Docker's disk file was not found: %DISK%
  goto :end
)
call :free Before
docker info >nul 2>&1
if errorlevel 1 (
  echo [FAIL] Docker Desktop is not running. Start it and try again.
  goto :end
)
echo [1/4] Stopping the containers...
for /f %%c in ('docker ps -q') do docker stop -t 120 %%c >nul
echo [2/4] Marking the empty space...
wsl -d docker-desktop -- fstrim -v /mnt/docker-desktop-disk
if errorlevel 1 echo       not marked; less space may come back
echo [3/4] Closing Docker...
docker desktop stop
if errorlevel 1 (
  echo [FAIL] Docker did not close. Nothing was changed; close it from its icon and try again.
  goto :end
)
wsl --shutdown
ping -n 11 127.0.0.1 >nul
echo [4/4] Shrinking the file (can take 10 minutes; do not close this window)...
set "STEPS=%TEMP%\shrink-docker.txt"
> "%STEPS%" echo select vdisk file="%DISK%"
>>"%STEPS%" echo attach vdisk readonly
>>"%STEPS%" echo compact vdisk
>>"%STEPS%" echo detach vdisk
diskpart /s "%STEPS%"
if errorlevel 1 (
  echo [FAIL] The file was not shrunk. Read the message above. Your data is not changed.
  > "%STEPS%" echo select vdisk file="%DISK%"
  >>"%STEPS%" echo detach vdisk
  diskpart /s "%STEPS%" >nul 2>&1
)
del "%STEPS%" >nul 2>&1
call :free After
rem through Explorer: Docker then starts as the user, not as administrator
explorer.exe "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe"
echo.
echo Docker is starting again. Wait until it says it is running, then use rebuild-docker.bat.
:end
pause
exit /b

:free
powershell -NoProfile -Command "'%1: drive C has ' + [math]::Round((Get-PSDrive C).Free/1GB,1) + ' GB free, Docker file ' + [math]::Round((Get-Item '%DISK%').Length/1GB,1) + ' GB'"
exit /b
