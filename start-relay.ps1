# Windows (PowerShell): starts the AgentLink relay on 127.0.0.1:8787.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
function Test-Healthy { try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8787/healthz).StatusCode -eq 200 } catch { $false } }
if (Test-Healthy) { Write-Host 'Relay already running at http://127.0.0.1:8787'; return }
$exe = Join-Path $PSScriptRoot 'bin\agentlink.exe'
if (-not (Test-Path $exe)) {
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'No bin\agentlink.exe and Go is not installed. See README (Build).' }
  go build -o $exe .\cmd\agentlink
}
$dir = Join-Path $env:USERPROFILE '.agentlink-relay'
New-Item -ItemType Directory -Force $dir | Out-Null
$p = Start-Process -FilePath $exe -WindowStyle Hidden -PassThru `
  -ArgumentList 'relay','--listen','127.0.0.1:8787','--state',(Join-Path $dir 'relay.json') `
  -RedirectStandardError (Join-Path $dir 'relay.log') -RedirectStandardOutput (Join-Path $dir 'relay.out.log')
$p.Id | Set-Content (Join-Path $dir 'relay.pid')
1..20 | ForEach-Object { if (-not (Test-Healthy)) { Start-Sleep -Milliseconds 500 } }
if (Test-Healthy) { Write-Host 'Relay running at http://127.0.0.1:8787' } else { Write-Host "Relay did not start. Log: $dir\relay.log"; exit 1 }
