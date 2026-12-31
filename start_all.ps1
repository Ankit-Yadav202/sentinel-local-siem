$projectRoot = $PSScriptRoot
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (!(Test-Path $pythonPath)) { throw 'Create .venv and install .server\requirements.txt first.' }
& $pythonPath (Join-Path $projectRoot 'start.py') run
