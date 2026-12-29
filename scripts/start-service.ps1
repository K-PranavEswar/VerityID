param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Backend', 'Frontend', 'Blockchain', 'NexusSocial')]
    [string]$Service
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = "VerityID - $Service"
try {
    switch ($Service) {
        'NexusSocial' {
            Set-Location (Join-Path $projectRoot 'NexusSocial')
            Remove-Item Env:SSLKEYLOGFILE -ErrorAction SilentlyContinue
            $env:VERITYID_MODE = 'api'
            & (Join-Path $projectRoot 'backend\.venv\Scripts\python.exe') server.py
        }
        'Backend' {
            Set-Location (Join-Path $projectRoot 'backend')
            # Avoid inheriting an unrelated TLS debugging output path.
            Remove-Item Env:SSLKEYLOGFILE -ErrorAction SilentlyContinue
            . .\.venv\Scripts\Activate.ps1
            python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
        }
        'Frontend' {
            Set-Location (Join-Path $projectRoot 'frontend')
            npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort
        }
        'Blockchain' {
            Set-Location (Join-Path $projectRoot 'blockchain')
            npm.cmd run node -- --port 8545
        }
    }
    Write-Host "$Service stopped with exit code $LASTEXITCODE."
} catch {
    Write-Host "$Service failed: $($_.Exception.Message)" -ForegroundColor Red
}
