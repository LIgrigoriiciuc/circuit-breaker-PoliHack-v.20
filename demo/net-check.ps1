# Shows the network separation of `docker compose up`: the attacker's box
# reaches the gate and the honeypot, but not the controllers.
#   powershell -ExecutionPolicy Bypass -File demo/net-check.ps1

Set-Location (Join-Path $PSScriptRoot '..')

$ControllerIp = '172.30.10.10'
# A Modbus request: unit 1, read input register 0 (the temperature).
# `od` turns the reply into text inside the container.
$Probe = "printf '\000\001\000\000\000\006\001\004\000\000\000\001' | nc -w 3"
$script:Failures = 0

function Invoke-In($Service, $Command) {
    # Quotes are escaped for Windows PowerShell 5.1, which otherwise drops them.
    $escaped = $Command -replace '"', '\"'
    $lines = docker compose exec -T $Service sh -c $escaped
    return ($lines -join "`n")
}

function Test-Expectation($Description, $AsExpected) {
    if ($AsExpected) {
        Write-Host "  PASS  $Description" -ForegroundColor Green
    } else {
        Write-Host "  FAIL  $Description" -ForegroundColor Red
        $script:Failures++
    }
}

function Get-ModbusReply($Service, $Target) {
    $reply = Invoke-In $Service "$Probe $Target 502 2>/dev/null | od -An -tx1"
    return ($reply -replace '\s', '')
}

docker compose exec -T attacker true
if ($LASTEXITCODE -ne 0) {
    Write-Host 'The containers are not running. Start them with: docker compose up --build'
    exit 2
}

Write-Host '1. Attacker -> gate (public network)'
$code = Invoke-In attacker "curl -s -m 5 -o /dev/null -w '%{http_code}' http://gate:3000/api/state"
Write-Host "     GET /api/state: HTTP $code"
Test-Expectation 'the attacker reaches the gate' ($code -eq '200')
$page = Invoke-In attacker 'curl -s -m 5 http://gate:3000/honeypot/login'
Test-Expectation 'the attacker reaches the honeypot' ($page -match 'FrostMaster')

Write-Host '2. Attacker -> controller: port scan'
$scan = Invoke-In attacker 'nmap -p 502 controller 2>&1'
Write-Host ($scan -replace '(?m)^', '     ')
Test-Expectation "nmap finds no open port 502 on 'controller'" ($scan -notmatch '502/tcp\s+open')
$scan = Invoke-In attacker "nmap -Pn -p 502 --host-timeout 10s $ControllerIp 2>&1"
Write-Host ($scan -replace '(?m)^', '     ')
Test-Expectation "nmap finds no open port 502 on $ControllerIp" ($scan -notmatch '502/tcp\s+open')

Write-Host '3. Attacker -> controller: a direct Modbus request'
foreach ($target in 'controller', $ControllerIp) {
    $reply = Get-ModbusReply attacker $target
    Test-Expectation "no Modbus answer from $target" ($reply -eq '')
}

Write-Host '4. Control: the same request from the gate, which may talk to the controller'
$reply = Get-ModbusReply gate 'controller'
$shown = if ($reply) { $reply } else { 'none' }
Write-Host "     reply bytes: $shown"
Test-Expectation 'the gate gets a Modbus answer (so the request itself works)' ($reply -like '000100000005010402*')

Write-Host ''
if ($script:Failures -eq 0) {
    Write-Host 'All checks passed: only the gate can talk to the controllers.'
} else {
    Write-Host "$($script:Failures) check(s) failed."
}
exit $script:Failures
