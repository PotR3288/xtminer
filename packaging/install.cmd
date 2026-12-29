@echo off
rem Copyright (c) 2026 PotR3288
rem SPDX-License-Identifier: BSD-3-Clause
rem Run install.ps1 with the execution policy bypassed for this process only:
rem a default Windows box blocks unsigned scripts, so `.\install.ps1` alone
rem fails with "running scripts is disabled on this system".
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
exit /b %ERRORLEVEL%
