# Run from D:\CyberSentinelAI\backend
param(
    [string]$MySqlUser = "root",
    [string]$MySqlPassword = "changeme"
)

$mysqlExe = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
if (-not (Test-Path $mysqlExe)) {
    $mysqlExe = "mysql"
}

& $mysqlExe -u $MySqlUser "-p$MySqlPassword" -e "CREATE DATABASE IF NOT EXISTS cybersentinel_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
Write-Host "Database cybersentinel_ai ensured."
