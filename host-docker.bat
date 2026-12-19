@echo off
setlocal EnableExtensions
rem The whole platform in Docker on this PC (docker-compose.yml): NDR, Kafka, SIEM, EDR, console, Caddy.
rem   host-docker.bat         host it with the images that are here
rem   host-docker.bat build   first make new images from this source (20 minutes or more)
rem   host-docker.bat stop    end it, so start-all.bat can be used again
set "ROOT=%~dp0"
set "APP=%ROOT%wazuh-rust-angular"
set "BACKEND_DIR=%APP%\backend-rust"
set "APPS=caddy ndr-ui auth-service siem-api"

docker info >nul 2>&1
if errorlevel 1 (
  echo [FAIL] Docker Desktop is not running. Start it and try again.
  goto :fail
)
rem makes the secrets in .env when missing, and finds SIEM_LAN_IP
call "%BACKEND_DIR%\service-env.bat"
if errorlevel 1 goto :fail
rem Windows itself often holds 80 and 443
if not defined HTTP_PORT set "HTTP_PORT=8081"
if not defined HTTPS_PORT set "HTTPS_PORT=9443"
rem a PC that is also worked on: the database and the SIEM may not take all of it
if not defined SIEM_API_MEM set "SIEM_API_MEM=3g"
if not defined SIEM_API_CPUS set "SIEM_API_CPUS=3"
if not defined CH_MEM set "CH_MEM=2500m"
if not defined CH_CPUS set "CH_CPUS=3"
rem the names agents know this PC by; a container has its own, which no agent can reach
set "SIEM_HOSTNAME=%COMPUTERNAME%"
if not defined GATEWAY_PUBLIC_HOSTS set "GATEWAY_PUBLIC_HOSTS=%COMPUTERNAME%,%COMPUTERNAME%.local,%SIEM_LAN_IP%"
cd /d "%APP%"

if /i "%~1"=="stop" goto :stop
if not "%~1"=="" if /i not "%~1"=="build" (
  echo Use: host-docker.bat  or  host-docker.bat build  or  host-docker.bat stop
  goto :fail
)

echo [1/4] Stopping the programs of start-all.bat...
call "%ROOT%stop-all.bat"

if /i not "%~1"=="build" goto :carry
echo [2/4] Making new images, one at a time...
rem Docker's memory does not hold the running platform and a build; step 4 starts it again
docker compose --profile ndr stop || goto :fail
for %%s in (caddy ndr-ui auth-service siem-api ndr-engine) do (
  echo       %%s
  docker compose --profile ndr build --build-arg JOBS=2 %%s || goto :fail
)

:carry
echo [3/4] Keeping this PC's agents and rules...
rem once, into the empty volumes: the agents' CA (a new one would cut them off), their database, the rules
docker compose run --rm --no-deps --entrypoint sh -v "%BACKEND_DIR%\data:/from:ro" siem-api -c "[ -f data/tls/ca.key.pem ] || [ ! -f /from/tls/ca.key.pem ] || { mkdir -p data/manager/queue; for d in etc queue/db queue/rids queue/tasks; do [ ! -d /from/manager/$d ] || cp -r /from/manager/$d data/manager/$(dirname $d)/ || exit 1; done; rm -f data/manager/queue/db/wdb.port; cp -r /from/tls/. data/tls/; }"
if errorlevel 1 goto :fail

echo [4/4] Starting everything...
docker compose --profile ndr up -d || goto :fail
echo       Waiting for the SIEM and the NDR engine (can take 10 minutes)...
for /L %%i in (1,1,240) do (
  docker inspect -f "{{.State.Health.Status}}" xdr-siem-api xdr-ndr-engine 2>nul | findstr /v /b /c:"healthy" >nul || goto :ready
  ping -n 4 127.0.0.1 >nul
)
echo [FAIL] The SIEM or the NDR engine is not ready. Their last messages:
docker logs --tail 20 xdr-siem-api
docker logs --tail 20 xdr-ndr-engine
goto :fail

:ready
color 07
echo.
echo ==============================================================================
echo [OK] Everything runs in Docker.
echo      Open:    https://%SIEM_LAN_IP%:%HTTPS_PORT%     (the browser warns once)
echo      Agents:  %SIEM_LAN_IP% ports 8443 and 8089
echo      Test link for outside:  cloudflared tunnel --url http://localhost:%HTTP_PORT%
echo      End it:  host-docker.bat stop
echo ==============================================================================
docker compose --profile ndr ps --format "table {{.Service}}\t{{.Status}}"
start "" "https://%SIEM_LAN_IP%:%HTTPS_PORT%"
pause
exit /b 0

:stop
rem removed, not only stopped: Docker would start them again with Windows. The data stays in the volumes.
docker compose rm -sf %APPS% || goto :fail
docker compose -f docker-compose.caddy.yml up -d --no-deps caddy
echo [OK] Ended. NDR, Kafka and the database keep running; start-all.bat can be used now.
pause
exit /b 0

:fail
color 07
echo [FAIL] Not hosted. Read the message above.
pause
exit /b 1
