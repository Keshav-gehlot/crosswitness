param(
    [string]$ListenAddress = $(if ($env:CW_HOST) { $env:CW_HOST } else { "127.0.0.1" }),
    [ValidateRange(1, 65535)]
    [int]$Port = $(if ($env:CW_PORT) { [int]$env:CW_PORT } else { 8000 })
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    $PythonLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($PythonLauncher) { & py -3 -m venv .venv }
    else { & python -m venv .venv }
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv. Install Python 3.10 or newer and retry." }
}

& $VenvPython -c "import crosswitness_app, fastapi, sqlalchemy, botocore" 2>$null
if ($LASTEXITCODE -ne 0) {
    & $VenvPython -m pip install -e ".[app]"
    if ($LASTEXITCODE -ne 0) { throw "Could not install the application dependencies." }
}

$env:CW_REPO_ROOT = $RepoRoot
& $VenvPython -m crosswitness_app --host $ListenAddress --port $Port
exit $LASTEXITCODE
