@echo off
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js nao encontrado. Instale o Node.js 18 ou superior e tente novamente.
  pause
  exit /b 1
)
echo Feche primeiro a janela do Vértice, se ele estiver aberto.
node recuperar-senha.js
pause
