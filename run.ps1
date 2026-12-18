param([switch]$InstallOnly)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $hunterPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $hunterPython)) {
        Write-Host 'Creando entorno Python / Creating Python environment...'
        if (Get-Command py -ErrorAction SilentlyContinue) {
            & py -3 -m venv (Join-Path $PSScriptRoot '.venv')
        } else {
            & python -m venv (Join-Path $PSScriptRoot '.venv')
        }
        if ($LASTEXITCODE -ne 0) { throw 'No se pudo crear el entorno Python (requiere Python 3.11+).' }
    }
    $hunterReq = Join-Path $PSScriptRoot 'requirements.txt'
    $hunterDigest = (Get-FileHash -LiteralPath $hunterReq -Algorithm SHA256).Hash
    $hunterStamp = Join-Path $PSScriptRoot '.venv\.requirements.sha256'
    $hunterInstalled = if (Test-Path -LiteralPath $hunterStamp) { (Get-Content -LiteralPath $hunterStamp -Raw).Trim() } else { '' }
    if ($hunterInstalled -ne $hunterDigest) {
        & $hunterPython -m pip install -r $hunterReq
        if ($LASTEXITCODE -ne 0) { throw 'No se pudieron instalar las dependencias. Revisa el error de pip.' }
        Set-Content -LiteralPath $hunterStamp -Value $hunterDigest -Encoding ascii
    }
    if (-not $InstallOnly) {
        & $hunterPython -m streamlit run app.py
        if ($LASTEXITCODE -ne 0) { throw 'Streamlit terminó con un error.' }
    }
} finally {
    Pop-Location
}
