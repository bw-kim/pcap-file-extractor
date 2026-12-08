@echo off
rem pcap viewer launcher (keep this file ASCII: cmd misreads UTF-8 lines in batch files)
rem   Double-click: the viewer opens in your browser; pick a file with the open button.
rem   Drag a pcap file onto this icon: that file opens right away.
rem   Closing this window stops the viewer.
setlocal
title pcap viewer
set "PCAP_VIEWER_LAUNCHER=1"
set "PY="
python --version >nul 2>nul && set "PY=python"
if not defined PY (py -3 --version >nul 2>nul && set "PY=py -3")
if not defined PY goto nopython
%PY% "%~dp0pcap_viewer.py" "%~1"
if errorlevel 1 (
  pause
  exit /b 1
)
exit /b 0

:nopython
rem The Korean message must stay last and inside one block (read after chcp, nothing follows it).
chcp 65001 >nul
(
  echo 파이썬이 없습니다. https://www.python.org/downloads/ 에서 3.11 이상을 설치하세요.
  echo 설치 첫 화면에서 "Add python.exe to PATH"를 체크하세요.
  pause
  exit /b 1
)
