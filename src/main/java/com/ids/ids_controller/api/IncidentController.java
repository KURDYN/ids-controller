package com.ids.ids_controller.api;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import reactor.core.publisher.*;
import reactor.core.scheduler.Schedulers;
import com.ids.ids_controller.service.IncidentService;
import com.ids.ids_controller.model.Incident;

@RestController
@RequestMapping("/dashboard")
public class IncidentController {
    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @GetMapping(value = "/incidents/{id}/pcap", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public Mono<ResponseEntity<byte[]>> downloadPcap(@PathVariable String id) {
        return Mono.justOrEmpty(incidentService.getIncident(id))
                .filter(Incident::isPcapAvailable)
                .map(incident -> ResponseEntity.ok()
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"incident_" + incident.id().substring(0, Math.min(incident.id().length(), 8)) + ".pcap\"")
                        .body(incident.pcapData()))
                .defaultIfEmpty(ResponseEntity.notFound().build())
                .subscribeOn(Schedulers.boundedElastic());
    }

    @GetMapping("/incidents")
    public Flux<Incident> getIncidentsList() {
        return Flux.fromIterable(incidentService.getAllIncidents())
                .subscribeOn(Schedulers.boundedElastic());
    }

    @GetMapping(value = "/incidents/{id}/json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> downloadIdmefJson(@PathVariable String id) {
        return Mono.justOrEmpty(incidentService.getIncident(id))
                .filter(Incident::isAlertAvailable)
                .map(incident -> ResponseEntity.ok()
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"idmef_" + incident.id().substring(0, Math.min(incident.id().length(), 8)) + ".json\"")
                        .body(incident.idmefJson()))
                .defaultIfEmpty(ResponseEntity.notFound().build())
                .subscribeOn(Schedulers.boundedElastic());
    }

}
