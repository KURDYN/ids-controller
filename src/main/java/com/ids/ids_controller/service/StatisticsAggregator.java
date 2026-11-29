package com.ids.ids_controller.service;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class StatisticsAggregator {
    private static final Logger log = LoggerFactory.getLogger(StatisticsAggregator.class);
    private final FeatureExtractor featureExtractor;
    private final BaselineService baselineService;
    private final FuzzyService fuzzyService;
    private final IncidentService incidentService;
    private final EndpointAttributionService endpointAttributionService;
    private Disposable subscription;
    private final Map<String, SensorMetrics> sensorMetricsMap = new ConcurrentHashMap<>();
    // Niezmienna migawka zapewnia spójny odczyt przez SSE.
    private record SensorMetrics(double lastProbability, double zSyn, double zIcmp,
                                 double zAvgSize, double zTrafficVolume, double zFlows,
                                 double zPortVar) {}
    private volatile double attackThreshold = 60.0;

    public double getAttackThreshold() { return attackThreshold; }
    public void setAttackThreshold(double attackThreshold) {
        this.attackThreshold = attackThreshold;
        log.info("Zmieniono próg detekcji ataku na: {}%", attackThreshold);
    }

    public StatisticsAggregator(FeatureExtractor featureExtractor, BaselineService baselineService,
                                FuzzyService fuzzyService, IncidentService incidentService,
                                EndpointAttributionService endpointAttributionService) {
        this.featureExtractor = featureExtractor;
        this.baselineService = baselineService;
        this.fuzzyService = fuzzyService;
        this.incidentService = incidentService;
        this.endpointAttributionService = endpointAttributionService;
    }

    @PostConstruct
    public void init() {
        log.info("Inicjalizacja agregatora statystyk...");
        this.subscription = Flux.interval(Duration.ofSeconds(1))
                .publishOn(Schedulers.parallel())
                .doOnNext(tick -> {
                    for (String sensorId : incidentService.getActiveSensors()) {
                        try {
                            logSnapshot(featureExtractor.drainWindow(sensorId), sensorId);
                        } catch (Exception e) {
                            baselineService.discardPending(sensorId);
                            log.error("Błąd analizy okna sensora {}", sensorId, e);
                        }
                    }
                })
                .subscribe(tick -> {}, error -> log.error("Błąd w strumieniu agregatora: ", error));
    }

    private void logSnapshot(FeatureExtractor.FeatureWindow s, String sensorId) {
        double duration = s.durationSeconds();
        if (!Double.isFinite(duration) || duration <= 0.0) return;
        String prefix = sensorId + ":";
        boolean hasFrames = s.frameCount() > 0;
        var raw = new BaselineService.Features(s.synCount() / duration, s.icmpCount() / duration,
                s.averageFrameSizeBytes(), s.trafficVolumeBytesPerSecond(), s.uniqueFlowCount(), s.portDiversity());
        BaselineService.Features z;
        double probability;
        double baselineMeanSize;
        boolean attackDetected;
        // Import profilu nie może nastąpić pomiędzy oceną okna i jego zatwierdzeniem.
        // Nie wykonujemy tu obsługi incydentu ani żadnych operacji I/O IDMEF.
        synchronized (baselineService) {
            z = new BaselineService.Features(
                    baselineService.calculateZScore(prefix + "SYNS_PER_SEC", raw.syn()),
                    baselineService.calculateZScore(prefix + "ICMPS_PER_SEC", raw.icmp()),
                    hasFrames ? baselineService.calculateZScore(prefix + "AVG_PACKET_SIZE", raw.avgSize()) : 0.0,
                    baselineService.calculateZScore(prefix + "TRAFFIC_VOLUME_BYTES_PER_SEC", raw.volume()),
                    baselineService.calculateZScore(prefix + "ACTIVE_FLOWS", raw.flows()),
                    baselineService.calculateZScore(prefix + "GLOBAL_PORT_DIVERSITY", raw.ports()));
            probability = fuzzyService.analyze(z.syn(), z.icmp(), z.avgSize(), z.volume(), z.flows(), z.ports());
            var sizeStats = baselineService.getCurrentProfile().get(prefix + "AVG_PACKET_SIZE");
            baselineMeanSize = sizeStats == null ? Double.NaN : sizeStats.getMean();
            attackDetected = probability > attackThreshold;
            baselineService.recordWindow(sensorId, raw, z, hasFrames, probability, attackDetected);
        }
        if (!Double.isFinite(probability)) {
            log.warn("Nieprawidłowy wynik FIDS dla sensora {}; odrzucono oczekujące uczenie", sensorId);
            return;
        }
        sensorMetricsMap.put(sensorId, new SensorMetrics(probability, z.syn(), z.icmp(), z.avgSize(),
                z.volume(), z.flows(), z.ports()));
        log.info("--- NETWORK SNAPSHOT - SENSOR: [{}], czas okna: {} s ---", sensorId, String.format("%.3f", duration));
        log.info("Liczników SYN:   {} pkt/s ({} w oknie), Z: {}", String.format("%.2f", raw.syn()), s.synCount(), z.syn());
        log.info("Liczników ICMP:  {} pkt/s ({} w oknie), Z: {}", String.format("%.2f", raw.icmp()), s.icmpCount(), z.icmp());
        log.info("Śr. rozm. pkt:   {} bytes, Z: {}", hasFrames ? String.format("%.2f", raw.avgSize()) : "N/A", z.avgSize());
        log.info("Wolumen ruchu:   {} B/s, Z: {}", String.format("%.2f", raw.volume()), z.volume());
        log.info("Aktywne Flowy:   {}, Z: {}", s.uniqueFlowCount(), z.flows());
        log.info("Ilość unikalnych portów: {}, Z: {}", s.portDiversity(), z.ports());
        log.info("Prawdopodobieństwo anomalii: {}%", String.format("%.2f", probability));
        if (attackDetected) {
            log.error("!!! WYKRYTO POWAŻNĄ ANOMALIĘ W SEGMENCIE: [{}] !!!", sensorId);
            var attribution = endpointAttributionService.analyze(s, z.syn(), z.icmp(), z.avgSize(),
                    z.volume(), z.flows(), z.ports(), baselineMeanSize);
            incidentService.handleAttackDetection(sensorId, probability,
                    "Wykryto anomalię w segmencie: " + sensorId, attribution);
        } else {
            incidentService.endAttack(sensorId);
        }
    }

    public Map<String, Double> getCurrentMetrics(String sensorId) {
        Map<String, Double> metrics = new HashMap<>();
        SensorMetrics sm = sensorMetricsMap.get(sensorId);
        if (sm != null) {
            metrics.put("SYNS_PER_SEC", sm.zSyn());
            metrics.put("ICMPS_PER_SEC", sm.zIcmp());
            metrics.put("AVG_PACKET_SIZE", sm.zAvgSize());
            metrics.put("TRAFFIC_VOLUME_BYTES_PER_SEC", sm.zTrafficVolume());
            metrics.put("ACTIVE_FLOWS", sm.zFlows());
            metrics.put("GLOBAL_PORT_DIVERSITY", sm.zPortVar());
            metrics.put("anomalyProbability", sm.lastProbability());
        }
        return metrics;
    }

    @PreDestroy
    public void cleanup() {
        if (subscription != null) {
            subscription.dispose();
            log.info("Strumień agregatora został zatrzymany.");
        }
    }
}
