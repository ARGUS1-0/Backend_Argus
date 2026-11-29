# Trabajo pendiente: entrega del lunes 30 de noviembre de 2026

Estado al sábado 28 de noviembre y lo que falta para la presentación. Contexto general en [contexto.md](contexto.md).

## Lo que ya funciona (probado el 28/11)

- **Nessus → Argus:** "Escanear ahora" importa la ejecución del escaneo 16 de Nessus (24 hallazgos Medium+ de 12 contenedores).
- **iTop:** cada IP `172.30.0.x` encuentra **un solo** CI (la arquitectura), con `ITOP_ASSET_OQL=SELECT FunctionalCI WHERE description LIKE '%__IP__:%'`.
- **Slack al custodio:** el respaldo sin IA mandó 15 avisos (DM al custodio de la arquitectura y a `SLACK_CRITICAL_USER` en las CRÍTICAS). Todos quedaron como `DELIVERED` en `notification_logs`.
- **Dashboard:** lee los hallazgos con severidad preliminar de Nessus.
- **Botón "Enviar notificación"** (panel de Mitigación, 28/11): `POST /api/v1/vulnerabilities/{id}/notify` manda en ese momento el aviso al custodio de iTop, aunque ya se haya avisado antes. Muestra a quién se mandó o por qué no. Los avisos automáticos después de cada escaneo siguen igual. Con prioridad Media o Baja no se envía: queda por debajo de `SLACK_MIN_PRIORITY=HIGH`.

## La pregunta clave: ¿qué se demuestra si el escaneo siempre es el mismo?

Que el resultado sea el mismo **es justamente lo que hay que demostrar**. ArgusTEC existe para reducir la fatiga de alertas, así que repetir un escaneo no debe repetir avisos. El código ya hace esto:

| Qué pasa en el siguiente escaneo | Qué hace Argus hoy | Archivo |
|---|---|---|
| El mismo hallazgo sigue ahí | Actualiza la misma fila (`finding_key` = plugin + IP + puerto) y su `last_seen_at`. **No duplica ni vuelve a avisar** | `VulnerabilityStorageService` / `ScannerAlertService` |
| Aparece un hallazgo nuevo | Crea la fila y **solo ese** se notifica al custodio | igual |
| Un hallazgo `RESOLVED` vuelve a aparecer | Lo reabre (`OPEN`), guarda `reopened_at`, lo anota en la bitácora y **lo vuelve a avisar** por Slack | `VulnerabilityStorageService` / `ScannerAlertService` |
| Un hallazgo ya no aparece en un host escaneado (se corrigió) | Lo pasa a `RESOLVED` y lo anota en la bitácora como "Argus (automático)". El escaneo dice "N no longer detected, marked as resolved" | `ScanReconciliationService` |

**Narrativa para la demo:** "el escaneo corre solo cada X minutos; si nada cambia, nadie recibe spam. Cuando cambia la infraestructura, solo se avisa lo nuevo, al custodio correcto". Para demostrarlo hay que **cambiar algo en los activos entre dos escaneos**:

1. **Agregar un activo vulnerable** (por ejemplo, un contenedor nuevo en la arquitectura de CRM). Se vuelve a escanear y **solo** sus hallazgos llegan por Slack al custodio de CRM.
2. **Corregir un activo**, por ejemplo poner contraseña al Redis de Transporte (`172.30.0.11`). Se vuelve a escanear y el hallazgo pasa a `RESOLVED` en el dashboard (P1-2, hecha).

## Límite de Nessus Essentials: cómo se ve "automático" y "en el momento"

- Essentials **no permite lanzar escaneos por API** (`412 API is not available`). Pasó el 28/11 01:09 (ver `scan_runs`).
- Por eso Argus usa `NESSUS_LAUNCH_MODE=auto`: intenta lanzar y, si Nessus lo bloquea, **importa la ejecución más reciente** del escaneo `NESSUS_SCAN_ID`. Si esa ejecución sigue corriendo, espera a que termine.
- Con `NESSUS_SCAN_CRON`, el horario de Argus **solo importa ejecuciones nuevas** y omite las que ya importó (`409 No new Nessus run`).
- El **Schedule** de Nessus solo permite frecuencias de un día o más (Once, Daily, Weekly...), no cada pocos minutos.

**Cómo queda en la demo:**

| Requisito | Cómo se muestra |
|---|---|
| Automático cada cierto tiempo | Argus revisa Nessus cada 5 min (`NESSUS_SCAN_CRON=0 */5 * * * ?`). El escaneo de Nessus se programa con **Schedule** (diario, más uno "Once" a la hora de la presentación). En el dashboard se ve la nueva fila `SCHEDULED` en `GET /api/v1/scans` sin que nadie toque nada |
| En el momento | Se lanza el escaneo en la interfaz de Nessus (Launch) y se pulsa **"Escanear ahora"** en Argus, que espera a que termine y lo importa |
| Opcional: lanzar desde Argus de verdad | Activar la prueba gratis de **Nessus Professional/Expert** en la misma instalación. Con eso la API sí lanza escaneos y "Escanear ahora" hace todo solo, sin cambiar código (`NESSUS_LAUNCH_MODE=auto` ya lo intenta primero). Hay que validarlo antes del domingo en la noche |

## Tareas por prioridad

### P0: sin esto no hay demo (sábado)

- [ ] **P0-1. Java y Norton.** El backend debe arrancar así, o Slack falla con `SSLHandshakeException`:
  ```powershell
  .\mvnw.cmd quarkus:dev "-Djvm.args=-Djavax.net.ssl.trustStoreType=Windows-ROOT"
  ```
  Otra opción es desactivar el escaneo de conexiones cifradas de Norton. Lo mismo aplica a `gcloud` (ver P0-3).
- [ ] **P0-2. Acortar el escaneo de Nessus.** Medir cuánto tarda el escaneo 16 en los 12 hosts. Si pasa de unos 5 minutos, crear una política más ligera (Basic Network Scan, puertos conocidos, sin pruebas web) para que en la demo se vea completo.
- [ ] **P0-3. Programar Argus y Nessus.**
  - `.env`: `NESSUS_SCAN_CRON=0 */5 * * * ?` (hoy está en `off`).
  - Nessus: Schedule del escaneo 16 (Daily) y uno "Once" el lunes, unos 10 minutos antes de la presentación.
  - Probar el ciclo completo: Nessus termina → en 5 min aparece una fila `SCHEDULED` `COMPLETED` en `scan_runs`.
- [ ] **P0-4. Preparar el "cambio" para la demo.** Tener listo en `argus1` un contenedor vulnerable extra, sin levantar:
  - Ejemplo: `docker run -d --name lyft-assets-crm-elastic --network <red-de-los-assets> --ip 172.30.0.34 elasticsearch:1.4.2`. Revisar el nombre de la red con `docker network ls`.
  - Agregar `172.30.0.34:9200` a la descripción de **Argus | Arquitectura de CRM** en iTop.
  - Agregar la IP a los objetivos del escaneo 16 en Nessus (o usar el rango `172.30.0.0/24`).
- [ ] **P0-5. Ensayo completo** con todo encendido (ver "Checklist del lunes").

### P1: hace que la demo convenza (domingo)

- [ ] **P1-1. Custodio distinto por arquitectura.** Hoy las 4 arquitecturas usan `U0CJL54L6PQ`. Poner un miembro distinto del equipo en cada una (Transporte, Analítica, CRM, ERP) para mostrar que el aviso le llega al dueño correcto.
- [x] **P1-2. Cerrar automáticamente lo corregido** (hecho el 28/11). `ScanReconciliationService` corre en cada ingesta (escaneo programado, "Escanear ahora" o CSV subido). Los hallazgos `OPEN`/`IN_PROGRESS` de hosts que **sí** aparecen en el reporte (con cualquier riesgo), pero cuyo `finding_key` ya no sale, pasan a `RESOLVED` con una entrada `STATUS_CHANGED` en `alert_audits` del usuario `argus-system`. Un host caído o fuera del escaneo no cierra nada. En Essentials, `NessusApiReportBuilder` agrega una fila "None" por host sin hallazgos Medium+ para que cuente como escaneado. Se apaga con `argus.ingest.auto-resolve=false`.
- [x] **P1-3. Volver a avisar si regresa** (hecho el 28/11). Al reabrirse, `vulnerabilities.reopened_at` guarda la fecha y `ScannerAlertService` solo cuenta los avisos posteriores. Hibernate crea la columna solo; para bases manuales está `docs/migrations/2026-11-28_vulnerabilities_reopened_at.sql`. **Limitación:** con el agente Claude encendido, un hallazgo que ya tiene severidad de IA no se vuelve a analizar ni a avisar al reabrirse.
  - **Ojo en la demo:** subir un CSV viejo o parcial también cierra lo que no trae de los hosts que sí incluye. Para la demo usa siempre escaneos completos del escaneo 16.
- [ ] **P1-4. Encender el agente Claude** (`ANTHROPIC_API_KEY`). Es la parte central de la propuesta (prioridad con contexto de negocio y recomendación). Probar con 2 o 3 hallazgos y revisar costo y tiempo (10 a 60 s cada uno). Si no hay llave, la demo usa el respaldo sin IA y se dice así.
- [ ] **P1-5. Host `10.128.0.10`.** Tiene 2 hallazgos de Redis, pero no es `argus1` (`10.128.0.3`) ni está en iTop. Hay que identificarlo y asignarlo a una arquitectura, o quitarlo del escaneo.
- [ ] **P1-6. Vista de escaneos en el dashboard.** Confirmar que el botón "Escanear ahora" y la lista de `GET /api/v1/scans` (estado, trigger `MANUAL`/`SCHEDULED`, hallazgos publicados) se ven bien. Es lo que demuestra el punto "automático".

### P2: si sobra tiempo (o se mencionan como trabajo futuro)

- [ ] EPSS desde FIRST.org con caché en MySQL.
- [ ] `RiskEvaluator` determinista (algoritmo de Samu).
- [ ] Publicar en `enriched-vulns`, `analyzed-risks` y `notifications` (los tópicos ya existen).
- [ ] TLS en Kafka (hoy PLAINTEXT, solo para local).
- [ ] Llenar `managementip` de los Server en iTop (`ITOP_SCAN_TARGETS_OQL` no encuentra objetivos hoy). Solo importa con una edición de Nessus que lance escaneos por API.
- [ ] Borrar la tabla de respaldo `notification_logs_bak_20261128` cuando ya no haga falta.

## Guion sugerido para la demo (unos 10 minutos)

1. **Arquitectura** (1 min): Nessus → STIX 2.1 firmado → Kafka → MySQL → iTop (custodio) → Slack / dashboard.
2. **Escaneo programado** (2 min): mostrar `NESSUS_SCAN_CRON` y el Schedule de Nessus. En el dashboard, la última ejecución `SCHEDULED` se importó sola.
3. **Escaneo en el momento** (3 min): levantar el contenedor nuevo de CRM, lanzar el escaneo y pulsar "Escanear ahora". Mientras corre, explicar la deduplicación por `finding_key`.
4. **Resultado** (2 min): llegan por Slack **solo** los hallazgos del activo nuevo, al custodio de CRM. Los 24 anteriores no se repiten. Mostrar `notification_logs`. Variante manual: abrir un hallazgo Critical y pulsar **"Enviar notificación"**. En el panel aparece el activo de iTop y el custodio, y el DM llega en vivo.
5. **Remediación** (2 min): poner contraseña al Redis de Transporte (`172.30.0.11`) y re-escanear. El hallazgo pasa a `RESOLVED` y en su bitácora aparece "Cerrado automáticamente". Opcional: quitar la contraseña y re-escanear. Se reabre y el custodio recibe de nuevo el aviso.

Plan B: grabar el sábado o domingo un video del ciclo completo por si falla la red, GCP o Norton en vivo.

## Checklist del lunes (orden de arranque)

1. VM `argus1` encendida y los 12 contenedores arriba (`docker ps`).
2. Túnel de iTop: `gcloud compute ssh itop ... -- -N -L 127.0.0.1:8080:127.0.0.1:8080`. Comprobar con `http://127.0.0.1:8080`.
3. Servicio Tenable Nessus corriendo (`https://localhost:8834`) y el escaneo 16 con los objetivos correctos.
4. MySQL80 (servicio de Windows) y Docker Desktop con Kafka: `docker compose -f docker-compose.messaging.yml up -d kafka kafka-init`.
5. Backend con el truststore de Windows (P0-1). Comprobar `GET /api/v1/agent/status` → `slackConfigured: true`.
6. Frontend (`npm run dev`) e iniciar sesión.
7. Slack abierto con la cuenta de un custodio para mostrar el DM en vivo.
