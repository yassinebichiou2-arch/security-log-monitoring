# =====================================================================
#  Tests d'intégration (S8) - Security Log Monitoring Platform
#  Vérifie la chaîne complète sur la stack Docker qui tourne :
#  services -> rôles -> recherche -> upload/ingestion -> attaque -> alertes
#  Usage (depuis la racine du projet) :
#     powershell -ExecutionPolicy Bypass -File scripts\integration_test.ps1 -Password admin1234
# =====================================================================
param(
    [string]$BaseUrl = "http://localhost:8000",
    [string]$Password = "Passw0rd!"
)
$ErrorActionPreference = "Stop"
$script:ok = 0; $script:ko = 0

function Check($name, [scriptblock]$test) {
    try {
        $result = & $test
        if ($result) { Write-Host "  [OK]    $name" -ForegroundColor Green; $script:ok++ }
        else { Write-Host "  [ECHEC] $name" -ForegroundColor Red; $script:ko++ }
    } catch {
        Write-Host "  [ECHEC] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:ko++
    }
}

function Login($user) {
    $jar = "$env:TEMP\slm_$user.txt"
    $r = curl.exe -s -c $jar -d "username=$user" -d "password=$Password" "$BaseUrl/api/auth/login" | ConvertFrom-Json
    if ($r.role -ne $user) { throw "connexion impossible pour $user" }
    return $jar
}

function Code($jar, $url, $method = "GET") {
    return [int](curl.exe -s -o NUL -w "%{http_code}" -X $method -b $jar "$BaseUrl$url")
}

Write-Host "`n1. Services" -ForegroundColor Cyan
Check "API /api/health : Elasticsearch, MongoDB et Redis disponibles" {
    (Invoke-RestMethod "$BaseUrl/api/health").status -eq "ok" }
Check "Kibana répond (port 5601)" {
    (Invoke-WebRequest "http://localhost:5601/api/status" -UseBasicParsing).StatusCode -eq 200 }
Check "Elasticsearch contient des logs (index logs-security-*)" {
    (Invoke-RestMethod "http://localhost:9200/logs-security-*/_count").count -gt 0 }
Check "Mailpit répond (port 8025)" {
    (Invoke-WebRequest "http://localhost:8025" -UseBasicParsing).StatusCode -eq 200 }

Write-Host "`n2. Authentification et rôles" -ForegroundColor Cyan
$admin = Login "admin"; $analyste = Login "analyste"; $auditeur = Login "auditeur"
Check "Sans session : 401" { (Code "$env:TEMP\vide.txt" "/api/stats/overview") -eq 401 }
Check "Mauvais mot de passe refusé" {
    [int](curl.exe -s -o NUL -w "%{http_code}" -d "username=admin" -d "password=faux" "$BaseUrl/api/auth/login") -eq 401 }
Check "Analyste : upload interdit (403)" { (Code $analyste "/api/files") -eq 403 }
Check "Auditeur : recherche interdite (403)" { (Code $auditeur "/api/logs/search") -eq 403 }
Check "Auditeur : rapports autorisés (200)" { (Code $auditeur "/api/reports") -eq 200 }
Check "Pages Web selon le rôle (analyste : /search 200, /upload 403)" {
    (Code $analyste "/search") -eq 200 -and (Code $analyste "/upload") -eq 403 }

Write-Host "`n3. Recherche et statistiques" -ForegroundColor Cyan
Check "Recherche des logs CRITICAL" {
    (curl.exe -s -b $analyste "$BaseUrl/api/logs/search?level=CRITICAL&size=1" | ConvertFrom-Json).total -gt 0 }
Check "Export CSV" {
    (curl.exe -s -b $analyste "$BaseUrl/api/logs/export?level=ERROR" | Select-Object -First 1) -like "@timestamp,level*" }
Check "Statistiques puis cache Redis (2e appel : cached = True)" {
    curl.exe -s -b $admin "$BaseUrl/api/stats/overview?service=ssh" | Out-Null
    (curl.exe -s -b $admin "$BaseUrl/api/stats/overview?service=ssh" | ConvertFrom-Json).cached -eq $true }

Write-Host "`n4. Upload, validation et ingestion" -ForegroundColor Cyan
$tmp = "$env:TEMP\slm_test.csv"
Get-Content logs_input\security_logs.csv -TotalCount 6 | Set-Content $tmp
$f = curl.exe -s -b $admin -F "file=@$tmp" "$BaseUrl/api/files" | ConvertFrom-Json
Check "Fichier valide accepté (VALIDATED, 5 logs)" { $f.status -eq "VALIDATED" -and $f.log_count -eq 5 }
Check "Aperçu des lignes" { (curl.exe -s -b $admin "$BaseUrl/api/files/$($f.id)/preview" | ConvertFrom-Json).preview.Count -eq 5 }
Check "Ingestion vers Filebeat (DONE)" {
    (curl.exe -s -X POST -b $admin "$BaseUrl/api/files/$($f.id)/ingest" | ConvertFrom-Json).status -eq "DONE" }
"ceci n'est pas un csv" | Set-Content "$env:TEMP\slm_bad.txt"
Check "Format .txt refusé" {
    (curl.exe -s -b $admin -F "file=@$env:TEMP\slm_bad.txt" "$BaseUrl/api/files" | ConvertFrom-Json).error -like "*Format*" }

Write-Host "`n5. Attaque simulée et alerting (environ 1 à 2 minutes)" -ForegroundColor Cyan
$before = (curl.exe -s -b $analyste "$BaseUrl/api/alerts" | ConvertFrom-Json).Count
docker run --rm -v "${PWD}:/app" -w /app python:3.12-slim python generator/attack.py | Out-Null
$after = $before
for ($i = 0; $i -lt 12 -and $after -lt $before + 2; $i++) {
    Start-Sleep 10
    $after = (curl.exe -s -b $analyste "$BaseUrl/api/alerts" | ConvertFrom-Json).Count
}
Check "2 nouvelles alertes créées par le worker (HIGH + CRITICAL)" { $after -ge $before + 2 }
Check "L'IP attaquante est bloquée" {
    @(curl.exe -s -b $analyste "$BaseUrl/api/blocked-ips" | ConvertFrom-Json).Count -ge 1 }
Check "Emails d'alerte reçus dans Mailpit" {
    (Invoke-RestMethod "http://localhost:8025/api/v1/messages").total -ge 2 }

Write-Host "`n6. Conformité" -ForegroundColor Cyan
$month = Get-Date -Format "yyyy-MM"
Check "Rapport PDF du mois généré" {
    $pdf = "$env:TEMP\slm_rapport.pdf"
    curl.exe -s -b $auditeur -o $pdf "$BaseUrl/api/reports/$month"
    (Get-Content $pdf -TotalCount 1) -like "%PDF*" }
Check "Journal d'audit alimenté" { @(curl.exe -s -b $auditeur "$BaseUrl/api/audit" | ConvertFrom-Json).Count -ge 1 }

Remove-Item $tmp, "$env:TEMP\slm_bad.txt" -ErrorAction SilentlyContinue
$color = if ($script:ko -eq 0) { "Green" } else { "Red" }
Write-Host "`nRésultat : $($script:ok) réussis, $($script:ko) en échec" -ForegroundColor $color
