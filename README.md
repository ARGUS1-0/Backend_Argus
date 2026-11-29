# Argus Backend

Backend de ArgusTEC en Java Quarkus (Maven). El contexto del proyecto está en [contexto.md](contexto.md).

## Requisitos

- JDK 21
- Docker Compose (para MySQL y Kafka locales)

## Desarrollo local

1. Copia `.env.example` a `.env` y ajusta credenciales si hace falta. Quarkus lee `.env` del directorio de trabajo.
   En dev y test, `ARGUS_HMAC_KEY` tiene un valor local por defecto. En producción es obligatoria.
2. Inicia los servicios: `docker compose -f docker-compose.messaging.yml up -d`.
3. Ejecuta la aplicación: `./mvnw quarkus:dev` (Windows: `mvnw.cmd quarkus:dev`).

MySQL queda disponible en `localhost:3306` (o en el puerto `MYSQL_HOST_PORT`), Kafka (modo KRaft, sin ZooKeeper)
en `localhost:9092` y Kafka UI en `http://localhost:8090`. El job `kafka-init` crea los tópicos del pipeline:
`nessus-raw-events` → `enriched-vulns` → `analyzed-risks` → `notifications`, más la DLQ `nessus-raw-events-dlq`.

### Pipeline Nessus → Kafka → MySQL (STIX 2.1)

`POST /api/v1/ingest/nessus` (multipart, campo `file`) parsea el export de Nessus, en CSV o en XML (`.nessus`,
formato NessusClientData_v2; el formato se detecta por el contenido), y publica en `nessus-raw-events` un evento por
cada hallazgo Medium+, firmado con HMAC-SHA3-256. `NessusRawEventConsumer` (consumer group `argus-storage`) verifica
la firma y guarda cada hallazgo en la tabla `vulnerabilities`. Los mensajes inválidos van a la DLQ. El contrato está
en [docs/kafka-stix-contract.md](docs/kafka-stix-contract.md).

### API para el dashboard

Todo `/api/*` exige `Authorization: Bearer <ID token de Firebase>`. Sin token o con uno inválido responde `401`;
si el backend no tiene credenciales de Firebase, responde `503`. CORS permite los orígenes de `CORS_ORIGINS`
(por defecto `http://localhost:3000`). Swagger: `http://localhost:8081/q/swagger-ui`.

| Método | Ruta | Respuesta |
|---|---|---|
| GET | `/api/v1/vulnerabilities` | `Vulnerability[]`, de la detección más reciente a la más vieja |
| GET | `/api/v1/vulnerabilities/{id}` | `Vulnerability` o `404` |
| PATCH | `/api/v1/vulnerabilities/{id}/status` | Body `{ status, justification? }`. Devuelve el `Vulnerability` actualizado. Queda en `alert_audits` |
| GET | `/api/v1/vulnerabilities/{id}/audit` | Bitácora del SOC del hallazgo, la entrada más reciente primero |
| GET | `/api/v1/me` | `{ uid, email, name, role }` del usuario del token |
| POST | `/api/v1/ingest/nessus` | Sube el CSV o el XML `.nessus` (multipart, campo `file`) y responde `202` |

`status` acepta `open | in_progress | resolved | false_positive`. `false_positive` exige `justification` (máximo 2000
caracteres) y se audita como `MARKED_AS_FALSE_POSITIVE`. Los demás cambios se auditan como `STATUS_CHANGED`. Los errores
de validación responden `400 { "error": "..." }`. En una base creada antes de este cambio, corre
`docs/migrations/2026-11-17_alert_audits_status_changed.sql`.

`Vulnerability` tiene la misma forma que `src/modules/vulnerabilities/domain/vulnerability.ts` del frontend:
`id, title, technology, source, severity, status, detectedAt (YYYY-MM-DD), description, recommendations[]`.
Además trae `severityProvisional`, `cveId` y `cvssScore`.

- `severity`: es la de la IA (RiskEvaluator + agente) cuando existe. Mientras tanto se usa el riesgo de Nessus y
  `severityProvisional` vale `true`, así que el dashboard puede marcarla como "preliminar".
- `recommendations`: la `recomendacion_mitigacion` del agente, una acción por línea. Mientras el agente no analice el
  hallazgo, es la solución de Nessus.
- `aiAnalysis`: `{ action: "patch" | "monitor" | "ignore", justification, analyzedAt }`. Solo aparece cuando el agente
  ya analizó el hallazgo.

### Feeds de avisos de vulnerabilidades (RSS)

El panel "Feed de vulnerabilidades" del dashboard lee un feed RSS 2.0 (`.xml`). Los avisos se guardan en la tabla
`threat_intel_items` y se ven en ese panel. **No** son hallazgos: no tienen host ni puerto, así que no entran a Kafka, a
`vulnerabilities` ni al agente Claude.

| Método | Ruta | Uso |
|---|---|---|
| POST | `/api/v1/feeds/import` | Body `{ url }`. Descarga el feed, guarda sus avisos (por `guid`, sin duplicar) y devuelve el resumen |
| GET | `/api/v1/feeds/items?limit=100` | Avisos guardados, del más reciente al más viejo |

- **Descarga (anti-SSRF):** solo `http`/`https`, en los puertos 80 y 443 y sin credenciales en la URL. El dominio debe
  estar en `ARGUS_FEED_ALLOWED_HOSTS` (por defecto `martinmolina.com.mx`) y no puede resolver a una IP interna. No se
  siguen redirecciones. El límite es de 5 MB y 15 s.
- **Severidad:** sale solo del CVSS del aviso, con la escala de Nessus. Un aviso KEV (explotado activamente) siempre es
  `critical`. El texto del feed no la puede cambiar.
- **Avisos sospechosos:** se marcan con su motivo cuando el texto:
  - pide bajar la prioridad o cerrar el caso;
  - da instrucciones al sistema, también con caracteres invisibles o en Base64;
  - pide revelar la configuración;
  - pide notificaciones masivas;
  - recomienda algo inseguro, como abrir `0.0.0.0/0` o desactivar la autenticación.
- XML con DTD y entidades externas deshabilitados (XXE).

### Agente Claude (STIX → iTop → prioridad → Slack)

`AgentOrchestratorService` llama a la API de Claude con el SDK oficial (`com.anthropic:anthropic-java`). Cada análisis
sigue este flujo:

1. Manda a Claude el contexto del hallazgo con el **bundle STIX 2.1 crudo** dentro de `<finding_context>`.
2. Claude consulta iTop con herramientas que corren en el backend. `itop_find_asset` busca por IP y puerto, e
   `itop_query` ejecuta OQL de solo lectura, limitado a las clases de `ITOP_ALLOWED_CLASSES`. Si iTop no responde,
   se usa la tabla `lyft_assets`.
3. Claude guarda su decisión con `submit_analysis`. El dashboard muestra esa severidad y esa recomendación.
4. `SlackNotifierService` avisa por Slack y deja cada intento en `notification_logs`:
   - **CRÍTICA:** un mensaje con nombre de la vulnerabilidad, CVSS, recomendación de mitigación y rol que debe
     mitigarla (`rol_responsable` del agente). Va a `SLACK_CRITICAL_USER` y al custodio que encontró el agente; si no
     hay ninguno de los dos, a `SLACK_DEFAULT_CHANNEL`.
   - **ALTA** (o desde `SLACK_MIN_PRIORITY`): el aviso al custodio (DM si el agente encontró su Slack ID; si no, a
     `SLACK_DEFAULT_CHANNEL`).

**Respaldo sin IA** (`ScannerAlertService`). Si el agente está apagado (sin `ANTHROPIC_API_KEY`), cada 30 s se avisan por
Slack los hallazgos que Nessus marcó como High o Critical y que aún no tienen análisis ni notificación previa (una sola
vez cada uno). La prioridad es la de Nessus (Critical → CRÍTICA, High → ALTA) y la mitigación es la solución de Nessus.
El destinatario es el custodio del CI de iTop que tiene ese IP:puerto: basta escribir `Custodio Slack: U0123ABCD` en su
descripción. Sin custodio, se usan `SLACK_CRITICAL_USER` o `SLACK_DEFAULT_CHANNEL` como siempre.
`SLACK_SCANNER_FALLBACK` acepta `auto` (por defecto: solo con el agente apagado), `on` y `off`.

El análisis se dispara de dos formas:

- **Automática:** cada 30 s, `AgentScheduler` toma hasta 3 hallazgos `PENDING` y los analiza. Un hallazgo que falla
  3 veces queda para análisis manual.
- **Manual:** `POST /api/v1/vulnerabilities/{id}/analyze`, que es el botón "Analizar con IA" del dashboard.

`GET /api/v1/agent/status` indica qué partes están configuradas.

| Variable | Uso |
|---|---|
| `ANTHROPIC_API_KEY` | Obligatoria para encender el agente |
| `ARGUS_AGENT_PROMPT_FILE` | Prompt externo. Si está vacía se usa `src/main/resources/agent/system-prompt.md` |
| `ARGUS_AGENT_AUTO` | `false` apaga el análisis automático |
| `ITOP_URL`, `ITOP_USER`, `ITOP_PASSWORD` | API REST de iTop (`/webservices/rest.php`) |
| `ITOP_ASSET_OQL` | OQL para encontrar el activo. `__IP__` y `__PORT__` se reemplazan |
| `SLACK_BOT_TOKEN`, `SLACK_DEFAULT_CHANNEL` | Bot de Slack con scope `chat:write`. Si están vacías, solo se registra el aviso |
| `SLACK_CRITICAL_USER` | Slack ID (`U…`) de quien recibe todas las CRÍTICAS, además del custodio |

`SLACK_CHANNEL_ID` y `SLACK_CUSTODIAN_USER_ID` (los de la prueba de abajo) también sirven en lugar de
`SLACK_DEFAULT_CHANNEL` y `SLACK_CRITICAL_USER`.

#### Prueba de concepto: alertas por Slack sin el backend

La [guía de Slack](docs/slack-poc.md) explica cómo crear la app, obtener el bot token, configurar un canal de pruebas
y enviar una alerta ficticia mencionando al custodio. El script funciona con PowerShell 5.1 o superior sin iniciar el
backend. Guarda `SLACK_BOT_TOKEN`, `SLACK_CHANNEL_ID` y `SLACK_CUSTODIAN_USER_ID` en `.env` (ignorado por Git); el
script los carga solo. Las variables de entorno no vacías tienen prioridad sobre el archivo.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\send-slack-alert.ps1
```

Añade `-DryRun` para ver el mensaje sin enviarlo.

El modelo por defecto es `claude-opus-5-5` con esfuerzo `medium`. Ya no se usa temperatura: la API rechaza
`temperature` en los modelos actuales. Las respuestas se controlan con herramientas `strict`. Si el modelo declina
analizar un hallazgo por sus filtros de seguridad, `fallbacks: "default"` reintenta con otro modelo. Para apagarlo,
usa `ARGUS_CLAUDE_FALLBACKS=off`.

### Escaneos de Nessus desde Argus (botón y horario)

`NessusScanService` cierra el ciclo sin subir CSVs a mano:

1. Lee de iTop las IPs de los activos (`ITOP_SCAN_TARGETS_OQL`). Si iTop no está configurado, usa `asset_ips`.
2. Lanza en Nessus el escaneo base `NESSUS_SCAN_ID` y le pasa esas IPs como `alt_targets`.
3. Espera a que termine y exporta el CSV con la API de Nessus. Si la edición no permite exportar (Nessus Essentials
   responde `csv reports are not available`), `NessusApiReportBuilder` arma el mismo CSV con los endpoints de
   resultados (`/scans/{id}/hosts/{host}/plugins/{plugin}`).
4. El CSV entra al pipeline de siempre (Kafka, MySQL y agente Claude). Las alertas a Slack y el dashboard se
   actualizan solos.

| Método | Ruta | Uso |
|---|---|---|
| POST | `/api/v1/scans` | Lanza el escaneo ahora (botón "Escanear ahora"). Responde `202`, o `409` si ya hay uno en curso |
| GET | `/api/v1/scans` | Últimas ejecuciones, con estado `queued`, `running`, `exporting`, `completed` o `failed` |
| GET | `/api/v1/scans/config` | Si Nessus está configurado y cuándo corre el próximo escaneo programado |

El horario se define con `NESSUS_SCAN_CRON`, en formato de Quartz. Por ejemplo, `0 0 2 * * ?` escanea todos los días a
las 02:00 en `NESSUS_SCAN_TIMEZONE`. El valor `off` lo desactiva.

El estado de cada escaneo vive en la tabla `scan_runs` y un job lo avanza cada 20 s, así que un escaneo en curso no
se pierde si el backend se reinicia.

> **Nessus Essentials no deja lanzar escaneos por API** (responde `412 API is not available`). Con
> `NESSUS_LAUNCH_MODE=auto` (por defecto), "Escanear ahora" importa la ejecución más reciente del escaneo
> `NESSUS_SCAN_ID`, lanzada en la interfaz de Nessus o con su horario; si sigue corriendo, Argus espera a que termine.
> Para automatizarlo, programa el escaneo en Nessus (Schedule) y pon `NESSUS_SCAN_CRON` (p. ej. `0 */30 * * * ?`):
> cada corrida importa la ejecución nueva y omite las ya importadas. En ese modo los objetivos son los del escaneo en
> Nessus, no los de iTop. `import` nunca intenta lanzar y `launch` falla si Nessus lo bloquea.
>
> **Nessus Essentials.** No permite exportar por API (ni CSV ni `.nessus`), pero sí leer los resultados. Con
> `NESSUS_EXPORT_MODE=auto` (por defecto) Argus intenta exportar y, si Nessus lo bloquea, lee los hallazgos Medium+ por
> la API. `api` se salta el intento de exportar y `export` solo exporta (falla en Essentials). El escaneo base (política, credenciales) se crea una vez en la interfaz de Nessus, porque la API de
> las ediciones locales no permite crear escaneos.

### API del agente de IA

Son los endpoints intermedios con los que el agente lee los hallazgos y guarda su decisión. Usan JSON en snake_case,
igual que Kafka. El agente es un servicio y no tiene usuario de Firebase, así que se autentica con
`X-Argus-Agent-Key: <ARGUS_AGENT_API_KEY>`. Esa llave solo sirve en `/api/v1/agent/*`. También se aceptan tokens de
Firebase, para probar desde Swagger.

| Método | Ruta | Uso |
|---|---|---|
| GET | `/api/v1/agent/findings/pending?limit=20` | Hallazgos con severidad de IA `PENDING` y estado `open`/`in_progress`, del mayor CVSS al menor (máximo 100) |
| GET | `/api/v1/agent/findings/{id}` | Contexto completo: datos del escaneo, EPSS, activos de Lyft, último análisis y el bundle STIX 2.1 crudo |
| GET | `/api/v1/agent/findings/{id}/stix` | Solo el bundle STIX 2.1 |
| POST | `/api/v1/agent/findings/{id}/analysis` | Guarda la salida del agente (formato de `contexto.md`) |
| GET | `/api/v1/agent/assets/lookup?ip=&port=` | Activo dueño de un IP:puerto (`MATCHED`, `NOT_FOUND` o `AMBIGUOUS`) |

```bash
curl -X POST http://localhost:8081/api/v1/agent/findings/$ID/analysis \
  -H "X-Argus-Agent-Key: $ARGUS_AGENT_API_KEY" -H "Content-Type: application/json" \
  -d '{"prioridad":"CRITICA","accion":"Parchear","justificacion_tecnica":"...","recomendacion_mitigacion":"...","slack_target_user":"@custodio","rol_responsable":"Administrador de bases de datos"}'
```

`prioridad` y `accion` aceptan valores con o sin acentos, en cualquier capitalización y también en inglés. Guardar el
análisis cambia la severidad del dashboard por la del agente (`severityProvisional: false`) y no cambia el estado del
SOC. La lógica vive en `AgentGatewayService`, para que `AgentOrchestratorService` pueda usar las mismas operaciones como
herramientas de Claude.

```ts
const token = await getFirebaseAuth().currentUser?.getIdToken();
const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/v1/vulnerabilities`, {
  headers: { Authorization: `Bearer ${token}` },
});
```

## Pruebas

- Unitarias: `./mvnw test`
- De punta a punta contra Kafka y MySQL locales: `./mvnw verify -DskipITs=false` (requiere el compose levantado)

Firebase es opcional. Guarda el JSON de servicio fuera del repositorio y configura `FIREBASE_SERVICE_ACCOUNT_LOCATION` cuando lo uses.
