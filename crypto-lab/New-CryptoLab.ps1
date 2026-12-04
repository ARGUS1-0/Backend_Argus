param(
    [string]$OpenSsl = 'openssl',
    [string]$Keytool = 'keytool'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$certs = Join-Path $root '.certs/crypto-lab'
$envFile = Join-Path $certs 'lab.env'
if (Test-Path -LiteralPath $envFile) { throw "Ya existe $envFile. Conserva estas claves mientras uses los volúmenes de laboratorio." }
if (Test-Path -LiteralPath $certs) { throw "Ya existe $certs sin lab.env. Revisa el intento anterior antes de regenerar claves." }
$opensslCommand = Get-Command $OpenSsl -ErrorAction Stop
$keytoolCommand = Get-Command $Keytool -ErrorAction Stop

function Invoke-Native($executable, [string[]]$arguments) {
    & $executable @arguments
    if ($LASTEXITCODE -ne 0) { throw "Falló $executable con código $LASTEXITCODE." }
}

function New-RandomHex {
    $bytes = [byte[]]::new(24)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

$storePassword = New-RandomHex
$env:ARGUS_LAB_STORE_EXPORT_PASSWORD = $storePassword
$caDir = Join-Path $certs 'ca'
$appDir = Join-Path $certs 'application'
$trust = Join-Path $certs 'trust.p12'
$caCert = Join-Path $caDir 'cert.pem'
$caKey = Join-Path $caDir 'key.pem'
try {
    [void](New-Item -ItemType Directory -Path $caDir, $appDir -Force)
    Invoke-Native $opensslCommand.Source @('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
        '-nodes','-days','30','-subj','/CN=Argus Crypto Lab CA','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',$caKey,'-out',$caCert)
    Invoke-Native $keytoolCommand.Source @('-importcert','-noprompt','-alias','argus-lab-ca',
        '-file',$caCert,'-keystore',$trust,'-storetype','PKCS12','-storepass:env','ARGUS_LAB_STORE_EXPORT_PASSWORD')

    $roles = [ordered]@{
        mysql = 'serverAuth'
        kafka = 'serverAuth,clientAuth'
        client = 'clientAuth'
        https = 'serverAuth'
    }
    foreach ($role in $roles.Keys) {
        $folder = Join-Path $certs $role
        [void](New-Item -ItemType Directory -Path $folder)
        $cert = Join-Path $folder 'cert.pem'
        $key = Join-Path $folder 'key.pem'
        $request = Join-Path $caDir "$role.csr"
        $extensions = Join-Path $caDir "$role.cnf"
        $name = if ($role -eq 'client') { 'argus-quarkus' } else { 'localhost' }
        @('basicConstraints=critical,CA:FALSE','keyUsage=critical,digitalSignature',
            "extendedKeyUsage=$($roles[$role])",'subjectAltName=DNS:localhost,IP:127.0.0.1') |
            Set-Content -LiteralPath $extensions -Encoding ASCII
        Invoke-Native $opensslCommand.Source @('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-nodes','-subj',"/CN=$name",'-keyout',$key,'-out',$request)
        Invoke-Native $opensslCommand.Source @('x509','-req','-in',$request,'-CA',$caCert,'-CAkey',$caKey,
            '-CAcreateserial','-days','30','-sha256','-extfile',$extensions,'-out',$cert)
        Copy-Item -LiteralPath $caCert -Destination (Join-Path $folder 'ca.pem')
        if ($role -ne 'mysql') {
            Invoke-Native $opensslCommand.Source @('pkcs12','-export','-name',$role,'-inkey',$key,'-in',$cert,
                '-certfile',$caCert,'-out',(Join-Path $folder 'identity.p12'),'-passout','env:ARGUS_LAB_STORE_EXPORT_PASSWORD')
            Copy-Item -LiteralPath $trust -Destination (Join-Path $folder 'trust.p12')
        }
    }

    @(
        'security.protocol=SSL'
        'ssl.protocol=TLSv1.3'
        'ssl.enabled.protocols=TLSv1.3'
        'ssl.endpoint.identification.algorithm=https'
        'ssl.keystore.type=PKCS12'
        'ssl.keystore.location=/etc/argus/client/identity.p12'
        "ssl.keystore.password=$storePassword"
        "ssl.key.password=$storePassword"
        'ssl.truststore.type=PKCS12'
        'ssl.truststore.location=/etc/argus/client/trust.p12'
        "ssl.truststore.password=$storePassword"
    ) | Set-Content -LiteralPath (Join-Path $certs 'client/client.properties') -Encoding ASCII

    Invoke-Native $opensslCommand.Source @('rand','-base64','-out',(Join-Path $appDir 'field-key.b64'),'32')
    $signerPem = Join-Path $appDir 'signer.pem'
    Invoke-Native $opensslCommand.Source @('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',$signerPem)
    Invoke-Native $opensslCommand.Source @('pkcs8','-topk8','-nocrypt','-in',$signerPem,'-outform','DER',
        '-out',(Join-Path $appDir 'signer-private.der'))
    Invoke-Native $opensslCommand.Source @('pkey','-in',$signerPem,'-pubout','-outform','DER',
        '-out',(Join-Path $appDir 'signer-public.der'))
    @(
        "ARGUS_TLS_STORE_PASSWORD=$storePassword"
        "ARGUS_LAB_DB_PASSWORD=$(New-RandomHex)"
        "ARGUS_LAB_ROOT_PASSWORD=$(New-RandomHex)"
        "ARGUS_LAB_AGENT_KEY=$(New-RandomHex)"
    ) | Set-Content -LiteralPath $envFile -Encoding ASCII
    Write-Output "Credenciales de laboratorio preparadas en $certs."
} finally {
    Remove-Item Env:ARGUS_LAB_STORE_EXPORT_PASSWORD -ErrorAction SilentlyContinue
}
