@echo off
REM Panel alertow - uruchomienie w trybie DEMO (dane syntetyczne)
cd /d "%~dp0"
if not exist .venv (
  echo Tworzenie srodowiska Python...
  py -3.13 -m venv .venv 2>/dev/null || py -m venv .venv
)
call .venv\Scripts\activate.bat
echo Instalowanie bibliotek...
python -m pip install -q -r requirements.txt
if errorlevel 1 (
  echo Blad instalacji bibliotek.
  pause
  exit /b 1
)
set DEMO=1
echo Panel startuje pod adresem http://localhost:8501 - aby zatrzymac, zamknij to okno.
python -m streamlit run app.py --server.headless false
pause
