# Windows (PowerShell): starts the Agent Talk relay on 127.0.0.1:8787.
# -Lan also serves it to devices on your local network (Private networks only, via a firewall rule).
param([switch]$Lan)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot  # repo root
Set-Location $root
function Test-Healthy { try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8787/healthz).StatusCode -eq 200 } catch { $false } }
if (Test-Healthy) { Write-Host 'Relay already running at http://127.0.0.1:8787'; return }
$exe = Join-Path $root 'bin\agent-talk.exe'
if (-not (Test-Path $exe)) {
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'No bin\agent-talk.exe and Go is not installed. See README (Build).' }
  go build -o $exe .\cmd\agent-talk
}
$listen = '127.0.0.1:8787'
if ($Lan) {
  $listen = '0.0.0.0:8787'
  # The rule exists before the first listen, so Windows never shows its own "allow access" prompt.
  if (-not (Get-NetFirewallRule -DisplayName 'Agent Talk relay (LAN)' -ErrorAction SilentlyContinue)) {
    Write-Host 'Adding a firewall rule (local subnet, Private networks only). Approve the admin prompt.'
    Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile', '-Command',
      "New-NetFirewallRule -DisplayName 'Agent Talk relay (LAN)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8787 -Program '$exe' -Profile Private -RemoteAddress LocalSubnet"
  }
}
$dir = Join-Path $env:USERPROFILE '.agent-talk-relay'
New-Item -ItemType Directory -Force $dir | Out-Null
$relayArgs = @('relay', '--listen', $listen, '--state', (Join-Path $dir 'relay.json'))
# LAN mode also hosts the MCP server, so other computers connect by URL with nothing installed.
if ($Lan) { $relayArgs += @('--host-mcp', (Join-Path $dir 'agents')) }
$p = Start-Process -FilePath $exe -WindowStyle Hidden -PassThru -ArgumentList $relayArgs `
  -RedirectStandardError (Join-Path $dir 'relay.log') -RedirectStandardOutput (Join-Path $dir 'relay.out.log')
$p.Id | Set-Content (Join-Path $dir 'relay.pid')
1..20 | ForEach-Object { if (-not (Test-Healthy)) { Start-Sleep -Milliseconds 500 } }
if (-not (Test-Healthy)) { Write-Host "Relay did not start. Log: $dir\relay.log"; exit 1 }
Write-Host 'Relay running at http://127.0.0.1:8787'
if ($Lan) {
  Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Private' | ForEach-Object {
    Get-NetIPAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 } |
    ForEach-Object { Write-Host "Agents get their MCP URL from: http://$($_.IPAddress):8787/new" }
}
