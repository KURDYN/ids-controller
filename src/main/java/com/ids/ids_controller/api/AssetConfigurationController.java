package com.ids.ids_controller.api;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.*;
import reactor.core.scheduler.Schedulers;
import java.util.*;
import com.ids.ids_controller.dto.*;
import com.ids.ids_controller.model.*;
import com.ids.ids_controller.service.*;
import com.ids.ids_controller.security.InputValidation;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.http.codec.multipart.FilePart;
import tools.jackson.databind.ObjectMapper;

@RestController
@RequestMapping("/dashboard")
public class AssetConfigurationController {
    private final AssetMetadataService assetMetadataService;
    private final IncidentService incidentService;
    private final ObjectMapper objectMapper;

    public AssetConfigurationController(AssetMetadataService assetMetadataService, IncidentService incidentService, ObjectMapper objectMapper) {
        this.assetMetadataService = assetMetadataService;
        this.incidentService = incidentService;
        this.objectMapper = objectMapper;
    }

    @GetMapping("/configuration/sensors")
    public Flux<SensorConfigDTO> getConfigurableSensors() {
        return Flux.defer(() -> {
            List<SensorConfigDTO> dtos = new ArrayList<>();
            for (String sensorId : incidentService.getActiveSensors()) {
                SensorMetadata meta = assetMetadataService.getSensorMetadata(sensorId);
                dtos.add(new SensorConfigDTO(
                        sensorId,
                        (meta != null && meta.getName() != null) ? meta.getName() : "null",
                        (meta != null && meta.getHostname() != null) ? meta.getHostname() : "null",
                        (meta != null && meta.getModel() != null) ? meta.getModel() : "null",
                        (meta != null && meta.getLocation() != null) ? meta.getLocation() : "null"
                ));
            }
            return Flux.fromIterable(dtos);
        }).subscribeOn(Schedulers.boundedElastic());
    }

    // Zapis metadanych sensora z formularza (Wywoływany przez JS Fetch API)
    @PostMapping("/configuration/sensors/{id}")
    public Mono<ResponseEntity<String>> saveSensorMetadata(
            @PathVariable("id") String sensorId,
            @RequestBody SensorMetadata metadata) {

        InputValidation.ipv4(sensorId);
        InputValidation.sensor(metadata);
        return Mono.fromRunnable(() -> assetMetadataService.updateSensorMetadata(sensorId, metadata))
                .subscribeOn(Schedulers.boundedElastic())
                .thenReturn(ResponseEntity.ok("Zapisano metadane sensora"));
    }

    @GetMapping("/configuration/targets")
    public Flux<TargetConfigDTO> getConfigurableTargets() {
        return Flux.defer(() -> {
            List<TargetConfigDTO> dtos = new ArrayList<>();
            // Zwracamy znane targety z wykrytych incydentów lub statycznej konfiguracji
            for (String targetIp : incidentService.getActiveTargets()) {
                TargetMetadata meta = assetMetadataService.getTargetMetadata(targetIp);
                dtos.add(new TargetConfigDTO(
                        targetIp,
                        (meta != null && meta.getName() != null) ? meta.getName() : "null",
                        (meta != null && meta.getHostname() != null) ? meta.getHostname() : "null",
                        (meta != null && meta.getLocation() != null) ? meta.getLocation() : "null"
                ));
            }
            return Flux.fromIterable(dtos);
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping("/configuration/targets/{ip}")
    public Mono<ResponseEntity<String>> saveTargetMetadata(
            @PathVariable("ip") String targetIp,
            @RequestBody TargetMetadata metadata) {

        InputValidation.ipv4(targetIp);
        InputValidation.target(metadata);
        return Mono.fromRunnable(() -> assetMetadataService.updateTargetMetadata(targetIp, metadata))
                .subscribeOn(Schedulers.boundedElastic())
                .thenReturn(ResponseEntity.ok("Zapisano metadane targetu"));
    }

    @GetMapping(value = "/configuration/export", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<FullAssetMetadata>> exportConfiguration() {
        return Mono.fromSupplier(() -> ResponseEntity.ok()
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"asset_config.json\"")
                        .body(assetMetadataService.getFullConfiguration()))
                .subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping(value = "/configuration/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Mono<ResponseEntity<String>> importConfiguration(@RequestPart("file") FilePart filePart) {
        return DataBufferUtils.join(filePart.content(), InputValidation.MAX_IMPORT_BYTES)
                .switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "Pusty plik")))
                .map(buffer -> {
                    try {
                        byte[] bytes = new byte[buffer.readableByteCount()];
                        buffer.read(bytes);
                        return bytes;
                    } finally { DataBufferUtils.release(buffer); }
                })
                .publishOn(Schedulers.boundedElastic())
                .map(bytes -> {
                    final FullAssetMetadata imported;
                    try { imported = objectMapper.readValue(bytes, FullAssetMetadata.class); }
                    catch (Exception e) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nieprawidłowy JSON"); }
                    InputValidation.configuration(imported);
                    assetMetadataService.importFullConfiguration(imported);
                    return ResponseEntity.ok("Import zakończony pomyślnie.");
                })
                .onErrorMap(DataBufferLimitException.class, e -> new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Plik przekracza 1 MiB", e));
    }

    @GetMapping("/configuration/siem")
    public Flux<SiemTargetMetadata> getSiemTargets() {
        return Flux.defer(() -> Flux.fromIterable(assetMetadataService.getSiemTargets()))
                .subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping("/configuration/siem")
    public Mono<ResponseEntity<String>> saveSiemTarget(@RequestBody SiemTargetMetadata target) {
        InputValidation.siem(target, false);
        return Mono.fromRunnable(() -> assetMetadataService.addOrUpdateSiemTarget(target))
                .subscribeOn(Schedulers.boundedElastic())
                .thenReturn(ResponseEntity.ok("Zapisano konfigurację celu SIEM"));
    }

    @DeleteMapping("/configuration/siem/{id}")
    public Mono<ResponseEntity<String>> deleteSiemTarget(@PathVariable("id") String id) {
        InputValidation.siemId(id);
        return Mono.fromRunnable(() -> assetMetadataService.deleteSiemTarget(id))
                .subscribeOn(Schedulers.boundedElastic())
                .thenReturn(ResponseEntity.ok("Usunięto cel SIEM"));
    }


}
