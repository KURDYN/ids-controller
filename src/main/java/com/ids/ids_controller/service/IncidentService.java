package com.ids.ids_controller.service;

import com.ids.ids_controller.model.Incident;
import com.ids.ids_controller.model.SensorContext;
import com.ids.ids_controller.model.SensorMetadata;
import com.ids.ids_controller.model.TargetMetadata;
import com.ids.ids_controller.model.SiemTargetMetadata;
import org.idmefv2.IDMEFValidator;
import jakarta.annotation.PreDestroy;
import org.idmefv2.IDMEFObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import reactor.core.scheduler.Scheduler;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Service
public class IncidentService {
    private static final Logger log = LoggerFactory.getLogger(IncidentService.class);

    private final Map<String, SensorContext> sensorContexts = new ConcurrentHashMap<>();
    private final Map<String, Incident> incidentRepository = new ConcurrentHashMap<>();

    private final AssetMetadataService assetMetadataService;

    private final IDMEFValidator idmefValidator = new IDMEFValidator();
    // Jeden worker chroni współdzielony walidator; ograniczona kolejka chroni RAM.
    private final Scheduler idmefScheduler = Schedulers.newBoundedElastic(1, 256, "idmef");

    @PreDestroy
    public void stopIdmefScheduler() {
        idmefScheduler.dispose();
    }

    public IncidentService(AssetMetadataService assetMetadataService) {
        this.assetMetadataService = assetMetadataService;
    }

    private SensorContext getOrCreateContext(String sensorId) {
        return sensorContexts.computeIfAbsent(sensorId, SensorContext::new);
    }

    public void setGlobalHeader(String sensorId, byte[] header) {
        getOrCreateContext(sensorId).setGlobalHeader(header);
    }

    public void registerPacket(String sensorId, byte[] packetWithHeader) {
        getOrCreateContext(sensorId).registerPacket(packetWithHeader);
    }

    public void handleAttackDetection(String sensorId, double probability, String description,
                                      EndpointAttributionService.Result attribution) {
        SensorContext.Update update = getOrCreateContext(sensorId)
                .startAttackOrUpdate(probability, description, attribution);
        Incident incident = update.incident();
        if (update.started()) {
            incidentRepository.put(incident.id(), incident);
            generateInitialAlertAsync(incident, attribution.feature());
            log.info("Rozpoczęto incydent {} sensora {}: Source={}, Target={}, cecha={}, niepełna atrybucja={}",
                    incident.id(), sensorId, incident.sourceIps(), incident.targetIps(),
                    attribution.feature(), incident.attributionIncomplete());
        } else {
            updateRepository(incident);
        }
        for (String targetIp : incident.targetIps()) {
            assetMetadataService.registerTargetIfAbsent(targetIp);
        }
    }

    public void endAttack(String sensorId) {
        SensorContext context = sensorContexts.get(sensorId);
        if (context == null) return;
        Incident completed = context.endAttack();
        if (completed != null) {
            updateRepository(completed);
            log.info("Zakończono incydent {} sensora {}", completed.id(), sensorId);
        }
    }

    private void generateInitialAlertAsync(Incident initial, EndpointAttributionService.Feature feature) {
        Mono.fromCallable(() -> buildAndValidateIdmef(initial, feature))
                .subscribeOn(idmefScheduler)
                .subscribe(json -> {
                    incidentRepository.computeIfPresent(initial.id(), (id, latest) -> latest.withIdmefJson(json));
                    broadcastAlertToSiems(json, initial.id());
                }, error -> log.error("Nie udało się przetworzyć alertu IDMEF {}", initial.id(), error));
    }

    private void updateRepository(Incident incident) {
        incidentRepository.compute(incident.id(), (id, previous) ->
                incident.withIdmefJson(previous == null ? null : previous.idmefJson()));
    }

    private String buildAndValidateIdmef(Incident incident, EndpointAttributionService.Feature feature) {
        try {
            IDMEFObject msg = new IDMEFObject();
            msg.put("Version", "2.0.3");
            msg.put("ID", incident.id());

            String isoTimestamp = DateTimeFormatter.ISO_INSTANT
                    .format(incident.timestamp().atOffset(ZoneOffset.UTC));
            msg.put("CreateTime", DateTimeFormatter.ISO_INSTANT.format(Instant.now()));
            msg.put("StartTime", isoTimestamp);
            String description = incident.description() != null ? incident.description() : "Wykryto anomalię sieciową Z-Score";
            msg.put("Description", description + ". Source/Target: heurystyczna atrybucja z pierwszego anomalnego okna; dominująca cecha: " + feature
                    + (incident.attributionIncomplete() ? " (niepełna)." : "."));
            msg.put("Confidence", incident.maxProbability());
            msg.put("Priority", incident.maxProbability() > 85.0 ? "High" : "Medium");
            msg.put("Type", new String[]{"Cyber"});
            msg.put("Category", new String[]{"Anomaly.Deviation"});

            // ANALYZER
            IDMEFObject analyzer = new IDMEFObject();
            analyzer.put("IP", "127.0.0.1");
            analyzer.put("Name", "IDS-Controller");
            analyzer.put("Type", "Cyber");
            analyzer.put("Model", "Fuzzy-ZScore-Engine 1.0");
            analyzer.put("Category", new String[]{"IDS"});
            analyzer.put("Data", new String[]{"Netflow"});
            analyzer.put("Method", new String[]{"Statistical"});
            msg.put("Analyzer", analyzer);

            // SENSOR
            SensorMetadata sensorMeta = assetMetadataService.getSensorMetadata(incident.getSensorId());

            IDMEFObject sensor = new IDMEFObject();
            sensor.put("IP", incident.getSensorId());
            sensor.put("Name", (sensorMeta != null && sensorMeta.getName() != null && !sensorMeta.getName().equals("null")) ? sensorMeta.getName() : "Probe-Agent-Generic");
            sensor.put("Hostname", (sensorMeta != null && sensorMeta.getHostname() != null && !sensorMeta.getHostname().equals("null")) ? sensorMeta.getHostname() : "unknown-host");
            sensor.put("Model", (sensorMeta != null && sensorMeta.getModel() != null && !sensorMeta.getModel().equals("null")) ? sensorMeta.getModel() : "PcapReceiver-Hook");
            sensor.put("Location", (sensorMeta != null && sensorMeta.getLocation() != null && !sensorMeta.getLocation().equals("null")) ? sensorMeta.getLocation() : "Default DC");

            List<IDMEFObject> sensorList = new ArrayList<>();
            sensorList.add(sensor);
            msg.put("Sensor", sensorList);

            // TARGET
            List<IDMEFObject> targetList = new ArrayList<>();
            for (String targetIp : incident.targetIps()) {
                assetMetadataService.registerTargetIfAbsent(targetIp);
                TargetMetadata targetMeta = assetMetadataService.getTargetMetadata(targetIp);
                IDMEFObject target = new IDMEFObject();
                target.put("IP", targetIp);
                if (targetMeta != null) {
                    if (targetMeta.getName() != null && !targetMeta.getName().equals("null")) target.put("Name", targetMeta.getName());
                    if (targetMeta.getHostname() != null && !targetMeta.getHostname().equals("null")) target.put("Hostname", targetMeta.getHostname());
                    if (targetMeta.getLocation() != null && !targetMeta.getLocation().equals("null")) target.put("Location", targetMeta.getLocation());
                }
                targetList.add(target);
            }
            if (!targetList.isEmpty()) msg.put("Target", targetList);

            // SOURCE
            List<String> sources = incident.getSourceIps();
            if (sources != null && !sources.isEmpty()) {
                List<IDMEFObject> sourceList = new ArrayList<>();
                for (String srcIp : sources) {
                    IDMEFObject source = new IDMEFObject();
                    source.put("IP", srcIp);
                    sourceList.add(source);
                }
                msg.put("Source", sourceList);
            }

            idmefValidator.validate(msg);

            return new String(msg.serialize(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            log.error("Nie wygenerowano poprawnego IDMEFv2 dla incydentu {}. Alert nie zostanie wysłany.",
                    incident.id(), e);
            return null;
        }
    }

    /**
     * Równoległe wysyłanie alertu IDMEFv2 do wszystkich aktywnych odbiorców SIEM (Wariant Broadcast).
     */
    private void broadcastAlertToSiems(String jsonPayload, String incidentId) {
        List<SiemTargetMetadata> targets = assetMetadataService.getSiemTargets().stream()
                .filter(SiemTargetMetadata::isEnabled)
                .toList();

        if (targets.isEmpty()) {
            log.warn("Brak aktywnych celów SIEM. Alert dla incydentu [{}] nie został wysłany.", incidentId);
            return;
        }

        Flux.fromIterable(targets)
                .flatMap(target -> Mono.defer(() -> {
                            String url = String.format("http://%s:%d", target.getHost(), target.getPort());

                            // Tworzenie klienta w locie dla danego adresu URI
                            return WebClient.create(url)
                                    .post()
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .bodyValue(jsonPayload)
                                    .retrieve()
                                    .toBodilessEntity()
                                    .timeout(Duration.ofSeconds(10))
                                    .doOnSuccess(response -> log.info("Alert IDMEFv2 [{}] pomyślnie wysłany do SIEM: {} ({})", incidentId, target.getName(), url));
                        }).doOnError(error -> log.error("Błąd wysyłania alertu IDMEFv2 [{}] do SIEM {}: {}", incidentId, target.getName(), error.getMessage()))
                        .onErrorComplete())
                .subscribeOn(Schedulers.boundedElastic())
                .subscribe(ignored -> {}, error -> log.error("Błąd broadcastu IDMEFv2 {}", incidentId, error));
    }

    public Collection<Incident> getIncidentsBySensor(String sensorId) {
        return incidentRepository.values().stream()
                .filter(inc -> sensorId.equals(inc.getSensorId()))
                .collect(Collectors.toList());
    }

    public Set<String> getActiveSensors() {
        return sensorContexts.keySet();
    }

    public Set<String> getActiveTargets() {
        return assetMetadataService.getActiveTargets();
    }

    public Incident getIncident(String id) {
        return incidentRepository.get(id);
    }

    public Collection<Incident> getAllIncidents() {
        return incidentRepository.values();
    }
}
