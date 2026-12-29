[CmdletBinding()]
param([switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
Remove-Item Env:SSLKEYLOGFILE -ErrorAction SilentlyContinue
$python = Join-Path $PSScriptRoot 'backend\.venv\Scripts\python.exe'
$serviceScript = Join-Path $PSScriptRoot 'scripts\start-service.ps1'
function Assert-CommandSucceeded([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)." }
}
function Test-LocalPort([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $Port); return $true }
    catch { return $false }
    finally { $client.Dispose() }
}
function Start-LocalService([string]$Service, [int]$Port) {
    if (Test-LocalPort $Port) {
        Write-Host "Checking existing listener on port $Port for $Service."
        return
    }
    $argsForService = "-NoProfile -NoExit -ExecutionPolicy Bypass -File ""$serviceScript"" -Service $Service"
    $window = Start-Process -FilePath powershell.exe -ArgumentList $argsForService -WorkingDirectory $PSScriptRoot -WindowStyle Normal -PassThru
    Write-Host "$Service PowerShell PID $($window.Id)"
    for ($i=0; $i -lt 90; $i++) {
        if (Test-LocalPort $Port) { return }
        if ($window.HasExited) { break }
        Start-Sleep -Milliseconds 500
    }
    throw "Check the $Service window. No listener on port $Port."
}
function Test-VerityEndpoint([string]$Url, [string]$Pattern) {
    $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 12 -MaximumRedirection 0
    if ($response.StatusCode -ne 200 -or $response.Content -notmatch $Pattern) {
        throw "Unexpected response from $Url. Check for a port conflict."
    }
}
Get-Command node.exe,npm.cmd -ErrorAction Stop | Out-Null
Set-Location (Join-Path $PSScriptRoot 'backend')
if (-not (Test-Path $python)) {
    py -3.13 -m venv .venv
    Assert-CommandSucceeded 'Virtual environment creation'
}
& $python -c "from importlib.util import find_spec; import sys; sys.exit(int(any(find_spec(m) is None for m in 'fastapi uvicorn argon2 web3 torch torch_geometric sklearn pyotp jwt sqlalchemy'.split())))"
if ($LASTEXITCODE -ne 0) {
    & $python -m pip install -r requirements.txt
    Assert-CommandSucceeded 'Python dependency installation'
}
if (-not (Test-Path ..\.env) -and (Test-Path .\data\verityid.db)) { throw 'Restore the original .env for the existing database.' }
& $python -m scripts.init_env
Assert-CommandSucceeded 'Environment configuration'
foreach ($entry in @('blockchain:hardhat','frontend:vite','zk:snarkjs')) {
    $dir,$module = $entry.Split(':')
    Set-Location (Join-Path $PSScriptRoot $dir)
    if (-not (Test-Path "node_modules\$module\package.json")) {
        npm.cmd ci
        Assert-CommandSucceeded "$dir dependencies"
    }
}
Set-Location (Join-Path $PSScriptRoot 'blockchain')
npm.cmd run init
Assert-CommandSucceeded 'Registry configuration'
npm.cmd run compile
Assert-CommandSucceeded 'Registry compilation'
$existing = Test-LocalPort 8545
Start-LocalService Blockchain 8545
$rpc = Invoke-RestMethod -Uri 'http://127.0.0.1:8545' -Method Post -ContentType 'application/json' -Body '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}'
if ($rpc.result -notmatch 'hardhat') {throw 'A different service occupies port 8545.'}
if ($existing) {
    node.exe scripts/ensure-deployment.mjs
    Assert-CommandSucceeded 'Registry deployment'
}
Set-Location (Join-Path $PSScriptRoot 'zk')
npm.cmd run verify
Assert-CommandSucceeded 'Zero-knowledge proof artifacts'
Set-Location (Join-Path $PSScriptRoot 'backend')
& $python -m scripts.prepare_demo
Assert-CommandSucceeded 'Backups and behavioral model validation'
& $python -m scripts.connect_nexus
Assert-CommandSucceeded 'NexusSocial registration'
& $python -m scripts.check_services
Assert-CommandSucceeded 'Registry and model validation'
Start-LocalService Backend 8000
Test-VerityEndpoint 'http://127.0.0.1:8000/openapi.json' '/api/zk/issuance/personal'
Start-LocalService Frontend 5173
Test-VerityEndpoint 'http://127.0.0.1:5173/' 'VerityID'
Start-LocalService NexusSocial 8080
Test-VerityEndpoint 'http://127.0.0.1:8080/api/me' '"mode"\s*:\s*"api"'
Set-Location $PSScriptRoot
if (-not $NoBrowser) {
    Start-Process 'http://127.0.0.1:5173/'
    Start-Process 'http://127.0.0.1:8080/'
}
Write-Host 'VerityID and NexusSocial are ready.'
