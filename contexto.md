# ArgusTEC — Backend (Java Quarkus)

Plataforma de gestión de vulnerabilidades para Lyft. Reduce la fatiga de alertas del SOC: escanea activos con Nessus, les agrega contexto de negocio (CMDB iTop) y explotabilidad (EPSS), un agente Claude decide la prioridad y se avisa directamente al custodio del activo por Slack. El SOC supervisa desde un dashboard web.

Equipo: Josué (backend, infraestructura, PM), Samu (agente IA y algoritmo de riesgo), Ivana y Carlos (iTop/CMDB, frontend, Slack Block Kit). Plazo: 4 semanas.

## Pipeline
1. Nessus Essentials escanea periódicamente los activos (contenedores en la VM `argus1` de GCP). **No hay web scraping.**
2. Se carga el CSV de Nessus → `NessusParserService` → objetos STIX 2.1 (`vulnerability`, `infrastructure`).
3. Los eventos se firman con HMAC-SHA3-256 → Kafka.
4. Enriquecimiento:
   - CMDB iTop: criticidad, datos alojados (PII, financieros) y custodio (email/Slack ID).
   - EPSS desde FIRST.org.
5. Evaluación de riesgo (algoritmo de Samu + agente Claude) → JSON con prioridad y acción.
6. Si se supera el umbral → Slack (Block Kit) al custodio. El SOC **no** recibe alertas individuales.
7. Se guarda en MySQL → dashboard React.

## Stack
- Java Quarkus (REST Client Reactive, SmallRye Reactive Messaging para Kafka).
- Apache Kafka 3.9 en modo KRaft (sin Zookeeper: en Kafka 4 ya no existe).
- MySQL (Cloud SQL o contenedor).
- iTop como CMDB (API REST, consultas OQL). Jira para tickets.
- Anthropic Claude: `claude-opus-5-5` con effort `medium`. La API ya no acepta `temperature`. La salida JSON estricta se obtiene con herramientas `strict` (`submit_analysis`).
- Slack App con bot token (`chat.postMessage`, no Incoming Webhook) para mandar DM o etiquetar a custodios.
- Firebase Authentication (ya implementado) para proteger endpoints.
- Frontend aparte: React + Vite + Tailwind, con login Firebase.
- Infraestructura: GCP, VM `argus1` (Ubuntu 22.04), Docker Compose.

## Estado actual
- [x] Entities de la base de datos
- [x] Parser Nessus CSV y XML (.nessus) → STIX 2.1
- [x] Lectura de feeds RSS de avisos (`ThreatFeedService`, tabla `threat_intel_items`, panel del dashboard): severidad por CVSS/KEV y detección de avisos manipulados. Falta cruzarlos con hallazgos (CVE) y con iTop (tecnología)
- [x] Autenticación Firebase: login en el frontend y verificación del ID token en el backend (`FirebaseAuthFilter` sobre `/api/*`)
- [x] Tópicos Kafka (`kafka-init`), productor firmado con HMAC-SHA3-256 y consumidor `nessus-raw-events` → MySQL con DLQ, validados de punta a punta (`./mvnw verify -DskipITs=false`)
- [ ] Productores/consumidores de `enriched-vulns`, `analyzed-risks` y `notifications` (los tópicos ya existen)
- [ ] TLS en Kafka (hoy los listeners son PLAINTEXT, sirve solo para local)
- [ ] Cliente EPSS (FIRST.org) con caché en MySQL
- [x] Cliente CMDB iTop (`ItopClient`, REST `core/get` de solo lectura); falta ajustar `ITOP_ASSET_OQL` al modelo de datos real
- [ ] Interfaz `RiskEvaluator` (la lógica de criticidad la entrega Samu). Mientras tanto, el agente decide la prioridad
- [x] `AgentOrchestratorService` (API de Claude con tool use: STIX crudo → iTop → `submit_analysis`), automático (`AgentScheduler`) y manual (`POST /api/v1/vulnerabilities/{id}/analyze`)
- [x] `SlackNotifierService` (Block Kit con `chat.postMessage`, `notification_logs`); falta el bot token
- [x] Endpoints de lectura para el dashboard (`GET /api/v1/vulnerabilities`, mismo contrato que el frontend) y CORS
- [x] Endpoints de escritura del SOC (`PATCH /api/v1/vulnerabilities/{id}/status`, falso positivo con `AlertAudit`, bitácora en `/audit`)
- [x] Endpoints intermedios del agente (`/api/v1/agent/*`, autenticados con `X-Argus-Agent-Key`): pendientes, contexto con STIX crudo, guardar análisis, resolver activo
- [ ] Publicar el análisis del agente en `analyzed-risks` (TODO en `AgentGatewayService.recordAnalysis`)

## Decisiones de diseño
- **Tópicos Kafka:** `nessus-raw-events` → `enriched-vulns` → `analyzed-risks` → `notifications`, más `nessus-raw-events-dlq`. Los nombres están en `org.acme.messaging.KafkaTopics` y el contrato en `docs/kafka-stix-contract.md`.
- **Persistencia:** el consumer group `argus-storage` guarda cada evento de `nessus-raw-events` en `vulnerabilities` (una fila por `finding_key` = key de Kafka, con el bundle STIX completo en `stix_payload` y severidad `PENDING`). Las etapas siguientes actualizan esa misma fila.
- **Severidad en el dashboard:** se muestra la de la IA (`ia_severity_label`) cuando existe. Mientras siga en `PENDING` se usa el riesgo de Nessus (`scanner_risk`) y la API devuelve `severityProvisional: true` para marcarla como preliminar.
- **RabbitMQ:** descartado. Se usa el tópico `notifications` de Kafka para no agregar otro servicio.
- **Relación hallazgo ↔ activo:** todos los contenedores comparten IP en `argus1`, así que la llave es **IP + puerto**. Cada activo simulado en iTop representa un activo de Lyft (ej. Redis 6379 = "Redis Sesiones – Transporte").
- **EPSS:** `GET https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B` en lotes, con caché en MySQL. Hallazgos sin CVE → EPSS null. Viene de FIRST, no de la NVD.
- **Prioridad:** la debe calcular código determinista (`RiskEvaluator`). Claude valida, justifica y redacta la recomendación; no hace las cuentas.
- **Arquitecturas de Lyft que se analizan:** Transporte, Analítica, CRM y ERP.

## Salida esperada del agente
```json
{
  "prioridad": "CRITICA | ALTA | MEDIA | BAJA",
  "accion": "Parchear | Monitorear | Ignorar",
  "justificacion_tecnica": "string",
  "recomendacion_mitigacion": "string",
  "slack_target_user": "@custodio_id",
  "rol_responsable": "Administrador de bases de datos"
}
```

## SLA de remediación
| Prioridad | Plazo |
|---|---|
| Crítica | 24–48 h |
| Alta | 7 días |
| Media / Baja | 15–30 días o monitoreo |

## Activos vulnerables de prueba (argus1)
- Redis 3.2.0 / 4.0.14 — puerto 6379, sin contraseña (CVSS 9.8)
- MySQL 5.5 / 5.7 — puerto 3306
- MongoDB — puerto 27017, certificado autofirmado
- Juice Shop — app web vulnerable

## Seguridad
- TLS 1.3 (ECDHE + AES-256-GCM) en toda comunicación REST y Kafka.
- HMAC-SHA3-256 sobre cada payload STIX antes de enviarlo a Kafka.
- Cifrado en reposo AES-256-XTS (disco de GCP).
- Secretos (API key de Anthropic, token de Slack, credenciales de iTop, llave HMAC) solo en variables de entorno. Nunca en el repo.

## Estructura del proyecto
Paquete base `org.acme`:
- `domain/entity/`: entidades JPA (`Vulnerability`, `Asset`, `AssetIp`, `NotificationLog`, `AlertAudit`, `User`).
- `domain/stix/`: modelo STIX 2.1. `domain/event/`: sobres de los eventos Kafka.
- `service/`: lógica (`NessusParserService`, `NessusIngestionService`, `VulnerabilityStorageService`…).
- `messaging/`: Kafka (`KafkaTopics`, `EventSigner`, `NessusKafkaProducer`, `NessusRawEventConsumer`).
- `rest/`: endpoints REST. Futuro: `client/` para iTop, EPSS, Claude y Slack.

## Comandos
- Dev: `./mvnw quarkus:dev` (Maven)
- Tests unitarios: `./mvnw test`
- Tests de punta a punta (Kafka + MySQL locales): `./mvnw verify -DskipITs=false`
- Build: `./mvnw package`
- Infraestructura: `docker compose -f docker-compose.messaging.yml up -d`

## Convenciones
- Código en inglés; documentación y comentarios para el equipo en español.
- Clientes externos con REST Client Reactive y timeouts explícitos.
- TODO: estilo de commits, ramas, etc.