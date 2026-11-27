#requires -Version 5.1
<#
.SYNOPSIS
Envía una instrucción ficticia al módulo Quarkus que notifica por Slack.
.DESCRIPTION
Lee ARGUS_AGENT_API_KEY y SLACK_CUSTODIAN_USER_ID de .env en el backend.
Las variables de entorno no vacías tienen prioridad. -DryRun no envía nada.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [ValidateRange(1, 65535)]
    [int]$Port = 8081
)

$ErrorActionPreference = 'Stop'

function Stop-SlackModuleTest {
    param([string]$Message)
    [Console]::Error.WriteLine("ERROR: $Message")
    exit 1
}

$config = @{
    ARGUS_AGENT_API_KEY = "$env:ARGUS_AGENT_API_KEY".Trim()
    SLACK_CUSTODIAN_USER_ID = "$env:SLACK_CUSTODIAN_USER_ID".Trim()
}
$envPath = Join-Path (Split-Path -Parent $PSScriptRoot) '.env'
if (Test-Path -LiteralPath $envPath -PathType Leaf) {
    try {
        $envLines = [IO.File]::ReadAllLines($envPath)
    } catch {
        Stop-SlackModuleTest 'No se pudo leer .env en la raíz del backend.'
    }
    foreach ($line in $envLines) {
        if ($line -cmatch '^\s*(?:export\s+)?(ARGUS_AGENT_API_KEY|SLACK_CUSTODIAN_USER_ID)\s*=\s*(.*)$') {
            $key = $matches[1]
            $value = $matches[2].Trim()
            if ($config[$key]) { continue }
            if ($value.StartsWith('"') -or $value.StartsWith("'")) {
                if ($value -notmatch '^(["''])(.*?)\1\s*(?:#.*)?$') {
                    Stop-SlackModuleTest "Revisa las comillas de $key en .env."
                }
                $value = $matches[2]
            } else {
                $value = $value -replace '\s+#.*$', ''
            }
            $config[$key] = $value.Trim()
        }
    }
}

$custodianId = $config['SLACK_CUSTODIAN_USER_ID']
if ($DryRun -and -not $custodianId) { $custodianId = 'U0123456789' }
if ($custodianId -cnotmatch '^[UW][A-Z0-9]+$') {
    Stop-SlackModuleTest 'Configura SLACK_CUSTODIAN_USER_ID con el ID del miembro custodio (U... o W...).'
}

$payload = [ordered]@{
    slack_target_user = $custodianId
    vulnerabilidad = '[PRUEBA] Servicio expuesto sin autenticación (datos ficticios)'
    criticidad = 'ALTA'
    cvss = 7.5
    recomendacion_mitigacion = 'Simulación: habilitar autenticación y restringir el acceso al servicio a usuarios y redes autorizados.'
} | ConvertTo-Json -Depth 5

if ($DryRun) {
    Write-Host 'Vista previa: no se llamó al backend ni a Slack; la clave no se muestra.'
    Write-Output $payload
    exit 0
}

$agentKey = $config['ARGUS_AGENT_API_KEY']
if (-not $agentKey) {
    Stop-SlackModuleTest 'Configura ARGUS_AGENT_API_KEY en .env con la misma clave usada por Quarkus.'
}

try {
    $response = Invoke-RestMethod -Method Post `
        -Uri "http://localhost:$Port/api/v1/notifications/slack" `
        -Headers @{ 'X-Argus-Agent-Key' = $agentKey } `
        -ContentType 'application/json; charset=utf-8' `
        -Body ([Text.Encoding]::UTF8.GetBytes($payload)) `
        -TimeoutSec 40
} catch {
    # No imprimir excepciones completas, headers ni claves.
    $statusCode = $_.Exception.Response.StatusCode
    if ($statusCode) {
        $reason = switch ([int]$statusCode) {
            400 { 'Revisa el destinatario y los datos del riesgo enviados al backend.' }
            401 { 'ARGUS_AGENT_API_KEY no coincide con la clave configurada en Quarkus.' }
            404 { 'Verifica el puerto y que Quarkus tenga el módulo de notificaciones actualizado.' }
            429 { 'Slack limitó los envíos. Espera antes de repetir.' }
            502 { 'Slack rechazó el envío o respondió de forma inesperada. Revisa el token, permisos y acceso al canal.' }
            503 { 'Revisa la configuración de Slack y la clave del agente en Quarkus.' }
            504 { 'El envío agotó el tiempo de espera. Revisa Slack antes de repetir para evitar duplicados.' }
            default { 'El backend no pudo completar la notificación. Revisa su estado.' }
        }
        Stop-SlackModuleTest "HTTP $([int]$statusCode): $reason"
    }
    Stop-SlackModuleTest "No se pudo confirmar el envío. Comprueba Quarkus en localhost:$Port y revisa Slack antes de repetir."
}

if ($response.status -ne 'DELIVERED' -or -not $response.channel -or -not $response.ts) {
    Stop-SlackModuleTest 'El backend devolvió una respuesta inesperada. Revisa Slack antes de repetir.'
}

Write-Output "Alerta enviada por Quarkus. Canal: $($response.channel); ts: $($response.ts)"
