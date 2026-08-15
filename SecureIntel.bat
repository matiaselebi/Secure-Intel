@echo off
setlocal enabledelayedexpansion

REM --- SIN auto-elevacion, y es a proposito ---
REM Los otros .bat de la suite se relanzan como administrador porque tocan el
REM firewall, el proxy del sistema o el DNS. Secure-Intel no toca nada de eso:
REM baja archivos publicos, los guarda en su propia carpeta y sirve una pagina
REM en localhost. Pedir permisos de administrador para eso seria acostumbrarte
REM a dar el "si" sin mirar, que es exactamente el habito que una herramienta
REM de seguridad no tiene que ensenarte.

cd /d "%~dp0"

set TASK_NAME=SecureIntelAutostart
set PYTHONW=%~dp0venv\Scripts\pythonw.exe
set PYTHON=%~dp0venv\Scripts\python.exe
set RUN_SCRIPT=%~dp0scripts\run_intel.py
set STOP_SCRIPT=%~dp0scripts\stop_intel.py
set UPDATE_SCRIPT=%~dp0scripts\actualizar.py
set GEOIP_SCRIPT=%~dp0scripts\actualizar_geoip.py
set PANEL_URL=http://127.0.0.1:8893/

if not exist "%PYTHON%" (
    echo.
    echo No encontre el entorno virtual ^(venv^). Antes de usar este menu, abri
    echo una consola en esta carpeta y corre una sola vez:
    echo.
    echo     python -m venv venv
    echo     venv\Scripts\activate
    echo     pip install -r requirements.txt
    echo.
    echo OJO: SecureCenter tambien necesita este venv para poder encender
    echo Secure-Intel. Sin el te va a decir que no encuentra el archivo.
    echo.
    pause
    exit /b 1
)

REM pythonw.exe no viene en todos los venv. Si falta, se usa python.exe: una
REM ventana de consola de mas es mucho mejor que no arrancar.
if not exist "%PYTHONW%" set PYTHONW=%PYTHON%

:menu
cls
echo ================================================
echo   Secure-Intel - de donde salen los feeds
echo ================================================
echo.
echo   Esto NO filtra ni bloquea nada por su cuenta. Baja los feeds
echo   de amenazas una sola vez y los deja para SecureProxy, SecureDNS
echo   y SecureHIPS. Que este apagado no te deja sin proteccion: los
echo   datos ya bajados se leen igual.
echo.
echo   1. Encender  ^(panel + actualizacion automatica^)
echo   2. Apagar
echo   3. Ver estado
echo   4. Abrir el panel
echo   5. Actualizar los feeds AHORA
echo   6. Actualizar la base de pais/ASN ^(GeoIP, una vez por mes alcanza^)
echo   7. Encender con Windows  ^(activar inicio automatico^)
echo   8. No encender con Windows  ^(quitar inicio automatico^)
echo   9. Salir
echo.
set /p opcion=Elegi una opcion (1-9):

if "%opcion%"=="1" goto encender
if "%opcion%"=="2" goto apagar
if "%opcion%"=="3" goto estado
if "%opcion%"=="4" goto panel
if "%opcion%"=="5" goto actualizar
if "%opcion%"=="6" goto geoip
if "%opcion%"=="7" goto autostart_on
if "%opcion%"=="8" goto autostart_off
if "%opcion%"=="9" exit /b 0
goto menu

:encender
echo.
echo Encendiendo Secure-Intel...
start "" "%PYTHONW%" "%RUN_SCRIPT%"
timeout /t 3 /nobreak >nul
curl -s -o nul -w "" %PANEL_URL%health 2>nul
if %errorlevel% equ 0 (
    echo OK: esta corriendo. Panel: %PANEL_URL%
) else (
    echo No pude confirmar que haya arrancado. Proba correrlo a mano para ver el error:
    echo     "%PYTHON%" "%RUN_SCRIPT%"
)
echo.
pause
goto menu

:apagar
echo.
echo Apagando...
REM Por HTTP y no matando el proceso: si justo esta actualizando, el apagado
REM ordenado la deja terminar la transaccion en vez de dejar la base a medias.
"%PYTHON%" "%STOP_SCRIPT%"
echo.
echo Recorda: los feeds que ya bajo siguen en su lugar. Las otras
echo herramientas los leen igual con esto apagado.
echo.
pause
goto menu

:estado
echo.
curl -s %PANEL_URL%api/estado 2>nul
if %errorlevel% neq 0 (
    echo El panel no esta corriendo.
    echo Igual podes ver que hay bajado abriendo el panel con la opcion 1.
)
echo.
pause
goto menu

:panel
start "" %PANEL_URL%
goto menu

:actualizar
echo.
echo Bajando los feeds ^(URLhaus, OpenPhish, Feodo, FireHOL, TOR^)...
echo Esto puede tardar un par de minutos.
echo.
REM --forzar: desde el menu se pide a mano, asi que se ignora el intervalo
REM minimo. Si lo respetara, apretar "actualizar ahora" y que no pase nada
REM seria muy confuso.
"%PYTHON%" "%UPDATE_SCRIPT%" --forzar
echo.
pause
goto menu

:geoip
echo.
echo Bajando la base de pais y ASN por IP ^(DB-IP lite^)...
echo Es grande y tarda. Con una vez por mes alcanza: las asignaciones
echo de red no cambian todos los dias.
echo.
"%PYTHON%" "%GEOIP_SCRIPT%"
echo.
pause
goto menu

:autostart_on
echo.
REM Sin /rl highest: esto no necesita permisos de administrador, y una tarea
REM programada con privilegios elevados que no los precisa es una tarea de mas
REM con la que alguien podria hacer algo.
schtasks /create /tn "%TASK_NAME%" /tr "\"%PYTHONW%\" \"%RUN_SCRIPT%\"" /sc onlogon /f >nul 2>&1
if %errorlevel% equ 0 (
    echo OK: Secure-Intel va a arrancar solo con Windows.
) else (
    echo No pude crear la tarea programada.
)
echo.
pause
goto menu

:autostart_off
echo.
schtasks /delete /tn "%TASK_NAME%" /f >nul 2>&1
if %errorlevel% equ 0 (
    echo OK: ya no arranca solo con Windows.
) else (
    echo No estaba activado.
)
echo.
pause
goto menu
