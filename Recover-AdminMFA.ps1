# Local, interactive recovery only. No secrets are passed to a child process.
$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'backend'
$python = Join-Path $backend '.venv\Scripts\pythonw.exe'
$tool = Join-Path $backend 'recover_admin_mfa.py'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'The VerityID Python environment is missing.'
}
try {
    $window = Start-Process -FilePath $python -ArgumentList ('-I "' + $tool + '"') -WorkingDirectory $backend -WindowStyle Normal -Verb RunAs -PassThru
} catch {
    Write-Warning 'Windows did not start the elevated recovery window. Recovery was not performed.'
    exit 1
}
Write-Output "VerityID recovery window process $($window.Id). Complete the prompts locally."
