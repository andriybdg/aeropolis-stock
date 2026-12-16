@echo off
:loop
git add .
git commit -m "Auto save HTML"
git push origin main
timeout /t 30 /nobreak > nul
goto loop
