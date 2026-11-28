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
                            log.error("Błąd analizy okna sensora {}", sensorId, e);
                        }
                    }
                })
                .subscribe(tick -> {}, error -> log.error("Błąd w strumieniu agregatora: ", error));
    }

    private void logSnapshot(FeatureExtractor.FeatureWindow s, String sensorId) {
        String prefix = sensorId + ":";
        double zSyn = baselineService.calculateZScore(prefix + "SYNS_PER_SEC", s.synCount());
        double zIcmp = baselineService.calculateZScore(prefix + "ICMPS_PER_SEC", s.icmpCount());
        double zAvgSize = baselineService.calculateZScore(prefix + "AVG_PACKET_SIZE", s.averageFrameSizeBytes());
        double zTrafficVolume = baselineService.calculateZScore(prefix + "TRAFFIC_VOLUME_BYTES_PER_SEC", s.trafficVolumeBytesPerSecond());
        double zFlows = baselineService.calculateZScore(prefix + "ACTIVE_FLOWS", s.uniqueFlowCount());
        double zPortVar = baselineService.calculateZScore(prefix + "GLOBAL_PORT_DIVERSITY", s.portDiversity());

        log.info("--- NETWORK SNAPSHOT - SENSOR: [{}] ---", sensorId);
        log.info("Liczników SYN:   {} pkt/s,     Z: {}", s.synCount(), zSyn);
        log.info("Liczników ICMP:  {} pkt/s,     Z: {}", s.icmpCount(), zIcmp);
        log.info("Śr. rozm. pkt:   {} bytes,     Z: {}", String.format("%.2f", s.averageFrameSizeBytes()), zAvgSize);
        log.info("Wolumen ruchu:   {} B/s,       Z: {}", String.format("%.2f", s.trafficVolumeBytesPerSecond()), zTrafficVolume);
        log.info("Aktywne Flowy:   {},           Z: {}", s.uniqueFlowCount(), zFlows);
        log.info("Ilość unikalnych portów:   {}, Z: {}", s.portDiversity(), zPortVar);
        log.info("------------------------------------");

        double probability = fuzzyService.analyze(zSyn, zIcmp, zAvgSize, zTrafficVolume, zFlows, zPortVar);
        sensorMetricsMap.put(sensorId, new SensorMetrics(probability, zSyn, zIcmp, zAvgSize,
                zTrafficVolume, zFlows, zPortVar));
        log.info("--- ANALIZA ZAGROŻEŃ - SENSOR: [{}] ---", sensorId);
        log.info("Prawdopodobieństwo anomalii: {}%", String.format("%.2f", probability));
        double currentThreshold = attackThreshold;
        boolean attackDetected = probability > currentThreshold;

        try {
            if (attackDetected) {
                log.error("!!! WYKRYTO POWAŻNĄ ANOMALIĘ W SEGMENCIE: [{}] !!!", sensorId);
                BaselineService.BaselineStats sizeStats = baselineService.getCurrentProfile()
                        .get(prefix + "AVG_PACKET_SIZE");
                double baselineMeanSize = sizeStats == null ? Double.NaN : sizeStats.getMean();
                var attribution = endpointAttributionService.analyze(s, zSyn, zIcmp, zAvgSize,
                        zTrafficVolume, zFlows, zPortVar, baselineMeanSize);
                incidentService.handleAttackDetection(sensorId, probability,
                        "Wykryto anomalię w segmencie: " + sensorId, attribution);
            } else {
                incidentService.endAttack(sensorId);
            }
        } finally {
            // Bez zmian w logice uczenia; błąd obsługi alertu nie rozmraża baseline.
            baselineService.addObservation(prefix + "SYNS_PER_SEC", s.synCount(), zSyn, attackDetected);
            baselineService.addObservation(prefix + "ICMPS_PER_SEC", s.icmpCount(), zIcmp, attackDetected);
            baselineService.addObservation(prefix + "AVG_PACKET_SIZE", s.averageFrameSizeBytes(), zAvgSize, attackDetected);
            baselineService.addObservation(prefix + "TRAFFIC_VOLUME_BYTES_PER_SEC", s.trafficVolumeBytesPerSecond(), zTrafficVolume, attackDetected);
            baselineService.addObservation(prefix + "ACTIVE_FLOWS", s.uniqueFlowCount(), zFlows, attackDetected);
            baselineService.addObservation(prefix + "GLOBAL_PORT_DIVERSITY", s.portDiversity(), zPortVar, attackDetected);
            baselineService.recordSensorState(sensorId, probability);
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
