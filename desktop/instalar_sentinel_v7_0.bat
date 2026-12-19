@echo off
setlocal EnableExtensions
title SENTINEL-AEGIS v7.0 - INSTALADOR WINDOWS

echo ============================================================
echo   SENTINEL-AEGIS v7.0 - Instalador para Windows
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
  echo [ERRO] Python nao encontrado no sistema.
  echo Instale o Python 3 em https://www.python.org/downloads/
  echo e marque a opcao "Add Python to PATH".
  pause
  exit /b 1
)

if not exist "%~dp0sentinel_aegis_v7_0.py" (
  echo [ERRO] Arquivo sentinel_aegis_v7_0.py nao encontrado nesta pasta.
  echo Baixe todos os arquivos do painel na mesma pasta e tente novamente.
  pause
  exit /b 1
)

if not exist "%~dp0templates\index.html" (
  echo [ERRO] Arquivo templates\index.html nao encontrado.
  echo Crie a subpasta "templates" e coloque o index.html dentro dela.
  pause
  exit /b 1
)

if not exist "C:\SentinelCore\templates" mkdir "C:\SentinelCore\templates"
copy /Y "%~dp0sentinel_aegis_v7_0.py" "C:\SentinelCore\sentinel_aegis_v7_0.py" >nul
copy /Y "%~dp0templates\index.html" "C:\SentinelCore\templates\index.html" >nul

echo Instalando dependencias Python...
python -m pip install --upgrade pip flask psutil cryptography "requests[socks]" pystray pillow
if errorlevel 1 (
  echo [AVISO] Alguma dependencia nao pode ser instalada. Verifique sua conexao.
)

(
  echo Set WshShell = CreateObject("WScript.Shell"^)
  echo WshShell.Run "pythonw ""C:\SentinelCore\sentinel_aegis_v7_0.py""", 0, False
) > "C:\SentinelCore\Abrir_Sentinel_v7_0.vbs"

powershell -NoProfile -NonInteractive -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\SENTINEL-AEGIS v7.0.lnk'); $s.TargetPath = 'C:\SentinelCore\Abrir_Sentinel_v7_0.vbs'; $s.WorkingDirectory = 'C:\SentinelCore'; $s.IconLocation = 'shell32.dll,48'; $s.Save()"

echo.
echo CONCLUIDO! Atalho criado na Area de Trabalho.
echo Dica: para ativar o bloqueador de anuncios (arquivo hosts),
echo clique com o botao direito no atalho e escolha "Executar como administrador".
pause
