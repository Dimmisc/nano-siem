@ECHO OFF
pushd %~dp0
if "%SPHINXBUILD%" == "" set SPHINXBUILD=sphinx-build
if "%SPHINXOPTS%" == "" set SPHINXOPTS=-W --keep-going
if "%1" == "" (
    %SPHINXBUILD% -M help source build %SPHINXOPTS% %O%
) else (
    %SPHINXBUILD% -M %1 source build %SPHINXOPTS% %O%
)
set BUILD_EXIT_CODE=%ERRORLEVEL%
popd
exit /b %BUILD_EXIT_CODE%
