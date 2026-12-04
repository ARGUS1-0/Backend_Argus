$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$certs = Join-Path $root '.certs/crypto-lab'
$file = Join-Path $certs 'lab.env'
$lab = ConvertFrom-StringData (Get-Content -LiteralPath $file -Raw)
$compose = @('compose','--env-file',$file,'-f',(Join-Path $root 'docker-compose.crypto-lab.yml'))
$openApi = 'https://localhost:18443/q/openapi'
$ca = Join-Path $certs 'ca/cert.pem'
$tls = @('--cacert', $ca, '--tlsv1.3', '--ssl-revoke-best-effort')

curl.exe @tls --silent --show-error --fail --output NUL $openApi
if ($LASTEXITCODE -ne 0) { throw 'La API HTTPS no respondió con TLS 1.3 y el certificado esperado.' }
Write-Output 'HTTPS API: TLS 1.3 y certificado verificado.'

function Invoke-LabSql([string]$sql) {
    $result = $sql | docker @compose exec -T mysql sh -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD exec mysql -uroot -N argus_crypto'
    if ($LASTEXITCODE -ne 0) { throw 'Falló la verificación SQL en el contenedor del laboratorio.' }
    return $result
}

$cipher = Invoke-LabSql "SELECT ENCRYPTION FROM information_schema.INNODB_TABLESPACES WHERE NAME='argus_crypto/vulnerabilities';"
if ($cipher -ne 'Y') { throw 'La tabla vulnerabilities no reportó cifrado del espacio de tablas.' }
Write-Output 'MySQL: espacio de tablas de vulnerabilities cifrado.'

$id = [Guid]::NewGuid().ToString()
try {
    Invoke-LabSql "INSERT INTO vulnerabilities (id,title,ia_severity_label,status,stix_payload) VALUES ('$id','Prueba local de cifrado','PENDING','OPEN','{}');" | Out-Null
    $base = "https://localhost:18443/api/v1/agent/findings/$id/analysis"
    $header = 'header = "X-Argus-Agent-Key: ' + $lab.ARGUS_LAB_AGENT_KEY + '"'
    $json = '{"prioridad":"ALTA","accion":"Parchear","justificacion_tecnica":"Justificacion de laboratorio","recomendacion_mitigacion":"Recomendacion de laboratorio"}'
    $payload = Join-Path $certs "crypto-check-$id.json"
    [IO.File]::WriteAllText($payload, $json)
    $header | curl.exe @tls --config - --silent --show-error --fail --output NUL `
        --header 'Content-Type: application/json' --data-binary "@$payload" $base
    if ($LASTEXITCODE -ne 0) { throw 'La API no guardó el análisis de laboratorio.' }
    $integrityRaw = $header | curl.exe @tls --config - --silent --show-error --fail "$base/integrity"
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo verificar el recibo de análisis.' }
    $integrity = $integrityRaw | ConvertFrom-Json
    if (-not $integrity.signed -or -not $integrity.verified) { throw 'El recibo no confirmó la firma.' }
    Write-Output 'ECDSA: el recibo persistido se verificó con la clave pública.'
    $encrypted = Invoke-LabSql "SELECT COUNT(*) FROM vulnerabilities WHERE id='$id' AND ia_justification LIKE 'argus-gcm-v1:%' AND ia_recommendation LIKE 'argus-gcm-v1:%';"
    if ($encrypted -ne '1') { throw 'No se encontraron las dos columnas cifradas.' }
    Write-Output 'AES-GCM: la API recuperó el texto y MySQL conserva las dos columnas cifradas.'
} finally {
    Invoke-LabSql "DELETE FROM vulnerabilities WHERE id='$id';" | Out-Null
    if ($payload -and (Test-Path -LiteralPath $payload)) { Remove-Item -LiteralPath $payload }
}
