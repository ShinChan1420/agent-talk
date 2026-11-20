# Windows (PowerShell): stops the relay and wipes its ciphertext mailbox.
$dir = Join-Path $env:USERPROFILE '.agent-talk-relay'
$pidFile = Join-Path $dir 'relay.pid'
if (Test-Path $pidFile) {
  Stop-Process -Id ([int](Get-Content $pidFile)) -ErrorAction SilentlyContinue
  Remove-Item -Force $pidFile, (Join-Path $dir 'relay.json') -ErrorAction SilentlyContinue
}
Write-Host 'Relay stopped and mailbox wiped.'
