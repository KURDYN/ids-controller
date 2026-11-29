package com.ids.ids_controller.api;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import reactor.core.publisher.*;
import reactor.core.scheduler.Schedulers;
import java.util.*;
import com.ids.ids_controller.service.*;
import java.time.Duration;

@RestController
@RequestMapping("/dashboard")
public class MetricsController {
    private final BaselineService baselineService;
    private final StatisticsAggregator aggregator;
    private final IncidentService incidentService;

    public MetricsController(BaselineService baselineService, StatisticsAggregator aggregator, IncidentService incidentService) {
        this.baselineService = baselineService;
        this.aggregator = aggregator;
        this.incidentService = incidentService;
    }

    @GetMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public Flux<Map<String, Map<String, Double>>> streamMetrics() {
        return Flux.interval(Duration.ofSeconds(1))
                .map(sequence -> {
                    Map<String, Map<String, Double>> allSensorsData = new HashMap<>();
                    // Pobieramy metryki niezależnie dla każdej wykrytej sondy
                    for (String sensorId : incidentService.getActiveSensors()) {
                        allSensorsData.put(sensorId, aggregator.getCurrentMetrics(sensorId));
                    }
                    return allSensorsData;
                })
                .take(Duration.ofMinutes(1)) // ponowne uwierzytelnienie przy automatycznym reconnect SSE
                .subscribeOn(Schedulers.boundedElastic());
    }

    @GetMapping("/history/{sensorId}")
    public List<Map<String, Object>> getSensorHistory(@PathVariable String sensorId) {
        return baselineService.getSensorHistory(sensorId);
    }

    // Pobieranie aktualnego progu detekcji
    @GetMapping("/threshold")
    public ResponseEntity<Map<String, Double>> getThreshold() {
        Map<String, Double> response = new HashMap<>();
        response.put("threshold", aggregator.getAttackThreshold());
        return ResponseEntity.ok(response);
    }

    // Zmiana progu detekcji z frontendu
    @PostMapping("/threshold")
    public ResponseEntity<String> updateThreshold(@RequestBody Map<String, Double> payload) {
        Double newThreshold = payload == null ? null : payload.get("threshold");
        if (newThreshold == null ||
                !Double.isFinite(newThreshold) ||
                newThreshold < 0 ||
                newThreshold > 100) {
            return ResponseEntity.badRequest()
                    .body("Nieprawidłowa wartość progu (musi być w zakresie 0-100)");
        }
        aggregator.setAttackThreshold(newThreshold);
        return ResponseEntity.ok("Próg został zaktualizowany pomyślnie.");
    }

}
