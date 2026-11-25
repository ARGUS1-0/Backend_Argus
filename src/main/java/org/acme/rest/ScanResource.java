package org.acme.rest;

import io.quarkus.scheduler.Scheduler;
import io.quarkus.scheduler.Trigger;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.acme.domain.entity.ScanRun;
import org.acme.security.CurrentUser;
import org.acme.service.NessusScanService;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.openapi.annotations.Operation;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Escaneos de Nessus disparados desde el dashboard o por horario. Requiere token de Firebase. */
@Path("/api/v1/scans")
@Produces(MediaType.APPLICATION_JSON)
public class ScanResource {

    /** Una ejecución, en camelCase como el resto del dashboard. status: queued|running|exporting|completed|failed */
    public record ScanRunResponse(String id, String trigger, String requestedBy, String status, List<String> targets,
                                  String targetsSource, Integer published, String message, Instant createdAt,
                                  Instant finishedAt) {
        static ScanRunResponse of(ScanRun run) {
            return new ScanRunResponse(run.id, run.trigger.name().toLowerCase(Locale.ROOT), run.requestedBy,
                    run.status.name().toLowerCase(Locale.ROOT),
                    run.targets == null || run.targets.isBlank() ? List.of() : Arrays.asList(run.targets.split(",")),
                    run.targetsSource, run.published, run.message, run.createdAt, run.finishedAt);
        }
    }

    /** @param schedule cron configurado o null; nextRunAt la próxima ejecución programada */
    public record ScanConfigResponse(boolean configured, Long scanId, String schedule, String timeZone,
                                     Instant nextRunAt) {
    }

    @Inject
    NessusScanService scans;

    @Inject
    CurrentUser currentUser;

    @Inject
    Scheduler scheduler;

    @ConfigProperty(name = "argus.nessus.scan-cron", defaultValue = "off")
    String cron;

    @ConfigProperty(name = "argus.nessus.scan-timezone", defaultValue = "America/Mexico_City")
    String timeZone;

    @POST
    @Operation(summary = "Launch the Nessus scan now on the iTop assets; the CSV is ingested and analyzed when it finishes")
    public Response start() {
        ScanRun run = scans.start(ScanRun.Trigger.MANUAL, currentUser.get().email());
        return Response.accepted(ScanRunResponse.of(run)).build();
    }

    @GET
    @Operation(summary = "Most recent scan runs, newest first")
    public List<ScanRunResponse> list(@QueryParam("limit") Integer limit) {
        return scans.recent(limit == null ? 10 : limit).stream().map(ScanRunResponse::of).toList();
    }

    @GET
    @Path("/config")
    @Operation(summary = "Whether Nessus is configured and when the next scheduled scan runs")
    public ScanConfigResponse config() {
        boolean scheduled = cron != null && !cron.isBlank() && !"off".equalsIgnoreCase(cron.trim())
                && !"disabled".equalsIgnoreCase(cron.trim());
        Trigger job = scheduler.getScheduledJob(NessusScanService.SCHEDULE_IDENTITY);
        return new ScanConfigResponse(scans.configured(), scans.scanId().orElse(null),
                scheduled ? cron.trim() : null, timeZone, job == null ? null : job.getNextFireTime());
    }
}
