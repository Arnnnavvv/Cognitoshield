param(
  [string]$ZipPath = "C:\Users\Akash\Downloads\archive (1).zip",
  [string]$MySqlExe = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe",
 [string]$DbHost = "localhost",
  [int]$Port = 3306,
  [string]$Database = "cognitoshield",
  [string]$User = "root",
  [string]$Password = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ZipPath)) {
  throw "Zip file not found: $ZipPath"
}

if (-not (Test-Path $MySqlExe)) {
  throw "mysql.exe not found: $MySqlExe"
}

$workspaceRoot = Split-Path -Parent $PSScriptRoot
$extractDir = Join-Path $workspaceRoot "database\import-cache"
$schemaPath = Join-Path $workspaceRoot "database\dataset_schema.sql"
$escapedSchemaPath = ($schemaPath -replace "\\", "/")

if (Test-Path $extractDir) {
  Remove-Item -Recurse -Force $extractDir
}

New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
Expand-Archive -Path $ZipPath -DestinationPath $extractDir -Force

$emailCsv = Join-Path $extractDir "email.csv"
$psychometricCsv = Join-Path $extractDir "psychometric.csv"

if (-not (Test-Path $emailCsv)) {
  throw "email.csv was not found after extraction."
}

if (-not (Test-Path $psychometricCsv)) {
  throw "psychometric.csv was not found after extraction."
}

$mysqlArgs = @(
  "--local-infile=1",
 "-h", $DbHost,
  "-P", $Port,
  "-u", $User
)

if ($Password) {
  $mysqlArgs += "-p$Password"
}

& $MySqlExe @mysqlArgs -e "CREATE DATABASE IF NOT EXISTS $Database;"
& $MySqlExe @mysqlArgs $Database -e "SOURCE $escapedSchemaPath"

$escapedPsychometric = ($psychometricCsv -replace "\\", "/")
$escapedEmail = ($emailCsv -replace "\\", "/")

$loadPsychometric = @"
TRUNCATE TABLE psychometric_profiles;
LOAD DATA LOCAL INFILE '$escapedPsychometric'
INTO TABLE psychometric_profiles
FIELDS TERMINATED BY ','
OPTIONALLY ENCLOSED BY '\"'
LINES TERMINATED BY '\n'
IGNORE 1 LINES
(employee_name, user_id, openness, conscientiousness, extroversion, agreeableness, neuroticism);
"@

$loadEmail = @"
TRUNCATE TABLE email_events;
LOAD DATA LOCAL INFILE '$escapedEmail'
INTO TABLE email_events
FIELDS TERMINATED BY ','
OPTIONALLY ENCLOSED BY '\"'
LINES TERMINATED BY '\n'
IGNORE 1 LINES
(event_id, @date_raw, user_id, pc, recipient_to, recipient_cc, recipient_bcc, sender_email, email_size, attachment_count, content)
SET event_timestamp = STR_TO_DATE(@date_raw, '%m/%d/%Y %H:%i:%s');
"@

& $MySqlExe @mysqlArgs $Database -e $loadPsychometric
& $MySqlExe @mysqlArgs $Database -e $loadEmail

Write-Host "Imported psychometric_profiles and email_events into $Database."
