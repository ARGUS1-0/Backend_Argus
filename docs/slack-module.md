# Módulo Quarkus: instrucciones del agente y alertas de Slack

El agente solicita una notificación con un JSON que identifica al responsable y
describe el riesgo. Quarkus valida los datos, construye la alerta y llama a Slack.
La frase «Notificar al responsable X sobre el riesgo Y» se representa con este
contrato; el módulo no interpreta lenguaje natural ni ejecuta texto como código.

## Ejecutar desde el backend

1. Conserva los valores existentes de `.env` y verifica la configuración descrita
   abajo. No reemplaces el archivo por `.env.example` si ya existe.
2. Inicia la infraestructura local y Quarkus desde `Backend_Argus`:

   ```powershell
   docker compose -f docker-compose.messaging.yml up -d
   .\mvnw.cmd quarkus:dev
   ```

3. Cuando Quarkus esté escuchando en el puerto 8081, abre otra terminal en
   `Backend_Argus` y ejecuta:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-slack-module.ps1
   ```

El script carga su configuración de `.env`, prepara datos ficticios y envía
**una solicitud real al backend**. El backend publica la alerta en Slack.
La consola confirma la entrega con el canal y el `ts` devueltos por Slack.
Si cambiaste `HTTP_PORT`, pasa el mismo puerto con `-Port 8082`, por ejemplo.

Maven debe usar JDK 21. Compruébalo con `.\mvnw.cmd -version`; si muestra un JDK
anterior o falla con `release version 21 not supported`, configura `JAVA_HOME`
en esa terminal con la carpeta de tu JDK 21 antes de iniciar Quarkus. Por ejemplo,
para la instalación local usada al verificar este módulo:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-21.0.11'
.\mvnw.cmd quarkus:dev
```

Para revisar solamente el JSON, sin llamar al backend ni a Slack:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-slack-module.ps1 -DryRun
```

## Configuración

| Variable | Uso |
| --- | --- |
| `SLACK_BOT_TOKEN` | Bot User OAuth Token (`xoxb-...`) con permiso `chat:write`. Solo lo usa el backend para autenticarse con Slack. |
| `SLACK_CHANNEL_ID` | Canal de pruebas donde se menciona al responsable indicado en cada solicitud. Si queda vacío, se usa el ID del responsable como destino para un mensaje directo. |
| `ARGUS_AGENT_API_KEY` | Clave compartida entre el agente y el backend. El agente la envía en `X-Argus-Agent-Key`. Debe ser distinta del token de Slack. |
| `SLACK_CUSTODIAN_USER_ID` | Destinatario de ejemplo usado por el script de prueba. El módulo recibe el destinatario en cada JSON y no depende de esta variable. |

Si `ARGUS_AGENT_API_KEY` ya está configurada en `.env`, conserva ese valor.
Para una instalación nueva, ejecuta este bloque desde el backend. Genera una
clave solo si falta y la guarda en `.env`, conservando las demás variables y
sin mostrar el secreto. Así ambas terminales usan el mismo valor:

```powershell
$configPath = Join-Path (Get-Location) '.env'
$configText = [IO.File]::ReadAllText($configPath)
$entry = [regex]::Match($configText, '(?m)^[ \t]*ARGUS_AGENT_API_KEY[ \t]*=([^\r\n]*)')
if (-not $entry.Success -or [string]::IsNullOrWhiteSpace($entry.Groups[1].Value)) {
    $randomBytes = New-Object byte[] 32
    $randomGenerator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $randomGenerator.GetBytes($randomBytes) } finally { $randomGenerator.Dispose() }
    $agentKey = [Convert]::ToBase64String($randomBytes)
    $configText = [regex]::Replace($configText, '(?m)^[ \t]*ARGUS_AGENT_API_KEY[ \t]*=[^\r\n]*', '')
    $configText = $configText.TrimEnd() + "`r`nARGUS_AGENT_API_KEY=$agentKey`r`n"
    [IO.File]::WriteAllText($configPath, $configText, [Text.UTF8Encoding]::new($false))
    Remove-Variable agentKey, randomBytes, randomGenerator
}
Remove-Variable configText, entry
```

Reinicia Quarkus si estaba iniciado y usa ese mismo valor en la configuración
privada del agente. `.env` está ignorado por Git. No guardes valores
reales en `.env.example`, en el JSON de la instrucción ni en capturas.

Quarkus lee `.env` del directorio de trabajo mediante MicroProfile Config. Las
variables exportadas en el entorno tienen prioridad. Inicia Quarkus desde la
raíz del backend; los valores de `.env` no se leen mediante `System.getenv`.
Referencia: [configuración de Quarkus](https://quarkus.io/guides/config-reference/#env-file).

## Contrato HTTP para el agente

```http
POST /api/v1/notifications/slack
Content-Type: application/json
X-Argus-Agent-Key: <clave privada del agente>
```

Ejemplo ficticio; reemplaza `slack_target_user` por el ID real del responsable:

```json
{
  "slack_target_user": "U0123456789",
  "vulnerabilidad": "[PRUEBA] Servicio expuesto sin autenticación",
  "criticidad": "ALTA",
  "cvss": 7.5,
  "recomendacion_mitigacion": "Habilitar autenticación y restringir el acceso al servicio a usuarios y redes autorizados."
}
```

| Campo | Regla |
| --- | --- |
| `slack_target_user` | ID de miembro de Slack que comienza con `U` o `W`; no usar nombre, correo ni `@nombre`. |
| `vulnerabilidad` | Texto obligatorio, hasta 300 caracteres. |
| `criticidad` | `CRITICA`, `ALTA`, `MEDIA` o `BAJA`. |
| `cvss` | Número entre 0 y 10, con hasta un decimal, o `null` cuando no se conoce. |
| `recomendacion_mitigacion` | Texto obligatorio, hasta 2000 caracteres. |

El mensaje contiene **Vulnerabilidad**, **Criticidad**, **CVSS**, **Destinatario**
y **Recomendación de Mitigación**. `cvss: null` se muestra como **No disponible**;
no se inventa una puntuación. El destinatario se convierte en una mención de
Slack. Los textos de la vulnerabilidad y la mitigación se escapan para impedir
que introduzcan menciones adicionales.

Para compatibilidad con la salida propuesta del agente, `prioridad` también se
acepta como nombre del campo `criticidad`; envía solo uno de los dos.

El agente debe aportar el Slack ID obtenido de su contexto o de la CMDB y los
datos ya evaluados del riesgo. El módulo no consulta la CMDB ni recalcula la
criticidad o el CVSS. El token de Slack permanece en el backend.

## Resultado y fallos

El endpoint responde HTTP 200 solo cuando Slack confirma la entrega:

```json
{
  "status": "DELIVERED",
  "slack_target_user": "U0123456789",
  "channel": "C0123456789",
  "ts": "1731859200.000001"
}
```

| HTTP | Significado |
| --- | --- |
| 400 | Instrucción inválida: revisa campos, ID, criticidad y puntuación. |
| 401 | Falta `X-Argus-Agent-Key` o no coincide con la clave del backend. |
| 429 | Slack limita temporalmente los envíos; respeta `Retry-After` cuando se incluya. |
| 502 | Slack rechazó la llamada o devolvió una respuesta inesperada. |
| 503 | Configuración incompleta o servicio no disponible. |
| 504 | Se agotó el tiempo de espera; revisa Slack antes de repetir. |

Los fallos controlados del módulo incluyen `error` y `message`; los errores de
validación de Quarkus pueden incluir detalles de los campos inválidos. Las
respuestas no incluyen tokens ni el cuerpo bruto de errores externos.

Slack puede devolver HTTP 200 con `ok: false`; eso se trata como un fallo.
No hay reintentos automáticos: repetir una solicitud puede generar otra alerta.
Un timeout no prueba que Slack haya rechazado el mensaje.

Referencia: [método `chat.postMessage`](https://docs.slack.dev/reference/methods/chat.postMessage/).

## Invocación desde código Java

Un agente que corre dentro de la misma aplicación puede inyectar
`SlackNotificationService` e invocar `notifyResponsible(SlackNotificationRequest)`.
La clave protege el adaptador HTTP; no es necesaria para la llamada interna CDI.
La validación y el envío están centralizados en el servicio.

Este módulo aporta el punto de entrada y el envío. La conexión de un agente de
IA real a ese contrato y la persistencia en `NotificationLog` son integraciones
posteriores; la respuesta de entrega incluye el canal y `ts` para identificarlos.
