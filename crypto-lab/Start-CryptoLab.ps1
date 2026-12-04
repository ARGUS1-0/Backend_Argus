param([switch]$ServicesOnly)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$certs = Join-Path $root '.certs/crypto-lab'
$envFile = Join-Path $certs 'lab.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw 'Primero ejecuta New-CryptoLab.ps1.' }
$lab = ConvertFrom-StringData (Get-Content -LiteralPath $envFile -Raw)
[IO.File]::WriteAllText((Join-Path $certs 'kafka/store-password'), $lab.ARGUS_TLS_STORE_PASSWORD)
$compose = @('compose','--env-file',$envFile,'-f',(Join-Path $root 'docker-compose.crypto-lab.yml'))
Push-Location $root
try {
    docker @compose up -d --wait --wait-timeout 200
    if ($LASTEXITCODE -ne 0) { throw 'No arrancaron los servicios de cifrado del laboratorio.' }
    $topics = @{'nessus-raw-events'=3;'nessus-raw-events-dlq'=1;'enriched-vulns'=3;'analyzed-risks'=3;'notifications'=3}
    foreach ($topic in $topics.Keys) {
        docker @compose exec -T kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:19093 `
            --command-config /etc/argus/client/client.properties --create --if-not-exists --topic $topic `
            --partitions $topics[$topic] --replication-factor 1
        if ($LASTEXITCODE -ne 0) { throw "Falló la creación del tópico $topic." }
    }
    if ($ServicesOnly) { return }

    $client = Join-Path $certs 'client'
    $trustUrl = [uri]::new((Join-Path $client 'trust.p12')).AbsoluteUri
    $identityUrl = [uri]::new((Join-Path $client 'identity.p12')).AbsoluteUri
    $trustArg = [uri]::EscapeDataString($trustUrl)
    $identityArg = [uri]::EscapeDataString($identityUrl)
    $password = $lab.ARGUS_TLS_STORE_PASSWORD
    $env:DB_USERNAME = 'argus'
    $env:DB_PASSWORD = $lab.ARGUS_LAB_DB_PASSWORD
    $env:DB_JDBC_URL = "jdbc:mysql://localhost:13307/argus_crypto?sslMode=VERIFY_IDENTITY&tlsVersions=TLSv1.3&trustCertificateKeyStoreType=PKCS12&trustCertificateKeyStoreUrl=$trustArg&trustCertificateKeyStorePassword=$password&clientCertificateKeyStoreType=PKCS12&clientCertificateKeyStoreUrl=$identityArg&clientCertificateKeyStorePassword=$password"
    $env:KAFKA_BOOTSTRAP_SERVERS = 'localhost:19093'
    $env:KAFKA_SECURITY_PROTOCOL = 'SSL'
    $env:KAFKA_SSL_PROTOCOL = 'TLSv1.3'
    $env:KAFKA_SSL_ENABLED_PROTOCOLS = 'TLSv1.3'
    $env:KAFKA_SSL_ENDPOINT_IDENTIFICATION_ALGORITHM = 'https'
    $env:KAFKA_SSL_KEYSTORE_TYPE = 'PKCS12'
    $env:KAFKA_SSL_KEYSTORE_LOCATION = Join-Path $client 'identity.p12'
    $env:KAFKA_SSL_KEYSTORE_PASSWORD = $password
    $env:KAFKA_SSL_KEY_PASSWORD = $password
    $env:KAFKA_SSL_TRUSTSTORE_TYPE = 'PKCS12'
    $env:KAFKA_SSL_TRUSTSTORE_LOCATION = Join-Path $client 'trust.p12'
    $env:KAFKA_SSL_TRUSTSTORE_PASSWORD = $password
    $env:ARGUS_FIELD_KEY_FILE = Join-Path $certs 'application/field-key.b64'
    $env:ARGUS_ANALYSIS_SIGNING_KEY_FILE = Join-Path $certs 'application/signer-private.der'
    $env:ARGUS_ANALYSIS_SIGNING_PUBLIC_KEY_FILE = Join-Path $certs 'application/signer-public.der'
    $env:ARGUS_AGENT_API_KEY = $lab.ARGUS_LAB_AGENT_KEY
    $env:QUARKUS_HTTP_HOST = '127.0.0.1'
    $env:QUARKUS_HTTP_SSL_PORT = '18443'
    $env:QUARKUS_HTTP_SSL_PROTOCOLS = 'TLSv1.3'
    $env:QUARKUS_HTTP_SSL_CERTIFICATE_KEY_STORE_FILE = Join-Path $certs 'https/identity.p12'
    $env:QUARKUS_HTTP_SSL_CERTIFICATE_KEY_STORE_PASSWORD = $password
    $env:QUARKUS_HTTP_INSECURE_REQUESTS = 'disabled'
    $env:QUARKUS_COMPOSE_DEV_SERVICES_ENABLED = 'false'
    $env:NESSUS_SCAN_CRON = 'off'
    $env:ARGUS_AGENT_AUTO = 'false'
    $env:SLACK_BOT_TOKEN = ' '
    .\mvnw.cmd quarkus:dev -Ddebug=false
    if ($LASTEXITCODE -ne 0) { throw 'Quarkus no pudo arrancar el perfil de laboratorio.' }
} finally {
    Pop-Location
}
