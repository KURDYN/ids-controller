package com.ids.ids_controller.service;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class BaselineService {
    private static final Logger log = LoggerFactory.getLogger(BaselineService.class);
    private static final int MAX_WINDOW_SIZE = 86400;
    private static final int MIN_OBSERVATIONS = 30;
    private static final int LEARNING_DELAY_WINDOWS = 3;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final Map<String, BaselineStats> currentStats = new ConcurrentHashMap<>();

    // Dostęp pod monitorem BaselineService: wspólna decyzja dla całego okna sensora.
    private final Map<String, Deque<Observation>> pending = new HashMap<>();
    private final Map<String, Deque<HistoryPoint>> history = new ConcurrentHashMap<>();

    public record Features(double syn, double icmp, double avgSize, double volume,
                           double flows, double ports) {
        boolean finite() {
            return Double.isFinite(syn) && Double.isFinite(icmp) && Double.isFinite(avgSize)
                    && Double.isFinite(volume) && Double.isFinite(flows) && Double.isFinite(ports);
        }
    }
    private record Observation(Features raw, boolean hasFrames) {}
    private record HistoryPoint(long timestamp, double probability, Features z) {}

    // Jednostki odpowiadają cechom wejściowym; wartości początkowe do walidacji.
    private static double minStdDev(String featureName) {
        String feature = featureName.substring(featureName.lastIndexOf(':') + 1);
        return switch (feature) {
            case "SYNS_PER_SEC", "ICMPS_PER_SEC", "ACTIVE_FLOWS", "GLOBAL_PORT_DIVERSITY" -> 2.0;
            case "AVG_PACKET_SIZE" -> 20.0;
            case "TRAFFIC_VOLUME_BYTES_PER_SEC" -> 1000.0;
            default -> throw new IllegalArgumentException("Nieznana cecha: " + featureName);
        };
    }

    public synchronized double calculateZScore(String featureName, double currentValue) {
        if (!Double.isFinite(currentValue)) return 0.0;
        BaselineStats stats = currentStats.get(featureName);
        if (stats == null || stats.getCount() < MIN_OBSERVATIONS) return 0.0;
        double mean = stats.getMean();
        double stdDev = stats.getStdDev();
        if (!Double.isFinite(mean) || !Double.isFinite(stdDev)) return 0.0;
        return (currentValue - mean) / Math.max(stdDev, minStdDev(featureName));
    }

    // Historia jest aktualizowana od razu; Welford dopiero po trzech kolejnych
    // oknach bez detekcji. Wykrycie ataku usuwa wszystkie oczekujące próbki sensora.
    public synchronized void recordWindow(String sensorId, Features raw, Features z,
                                          boolean hasFrames, double probability, boolean attackDetected) {
        learnWindow(sensorId, raw, z, hasFrames, probability, attackDetected);
        if (!z.finite() || !Double.isFinite(probability)) return;
        Deque<HistoryPoint> points = history.computeIfAbsent(sensorId, id -> new ArrayDeque<>());
        synchronized (points) {
            if (points.size() >= MAX_WINDOW_SIZE) points.removeFirst();
            points.addLast(new HistoryPoint(Instant.now().toEpochMilli(), probability, z));
        }
    }

    public record LearningOutcome(boolean committed, int discarded, int pendingCount) {}

    public synchronized LearningOutcome learnWindow(String sensorId, Features raw, Features z,
                                                    boolean hasFrames, double probability, boolean attackDetected) {
        Deque<Observation> queue = pending.computeIfAbsent(sensorId, id -> new ArrayDeque<>());
        if (attackDetected || !raw.finite() || !z.finite() || !Double.isFinite(probability)) {
            int discarded = queue.size();
            queue.clear();
            return new LearningOutcome(false, discarded, 0);
        }
        queue.addLast(new Observation(raw, hasFrames));
        boolean committed = queue.size() > LEARNING_DELAY_WINDOWS;
        if (committed) commit(sensorId, queue.removeFirst());
        return new LearningOutcome(committed, 0, queue.size());
    }

    // Wyłącznie dla jawnie wydzielonego, referencyjnego zbioru uczącego benign.
    public synchronized void trainBenignWindow(String sensorId, Features raw, boolean hasFrames) {
        if (!raw.finite()) throw new IllegalArgumentException("Nieprawidłowe cechy");
        commit(sensorId, new Observation(raw, hasFrames));
    }

    public static final List<String> FEATURES = List.of("SYNS_PER_SEC", "ICMPS_PER_SEC",
            "AVG_PACKET_SIZE", "TRAFFIC_VOLUME_BYTES_PER_SEC", "ACTIVE_FLOWS", "GLOBAL_PORT_DIVERSITY");

    public record ProfileEntry(long count, double mean, double m2) {}

    public synchronized Map<String, ProfileEntry> snapshotProfile() {
        Map<String, ProfileEntry> result = new TreeMap<>();
        currentStats.forEach((key, stat) -> result.put(key,
                new ProfileEntry(stat.getCount(), stat.getMean(), stat.getM2())));
        return result;
    }

    public synchronized void replaceProfile(Map<String, ProfileEntry> profile) {
        Objects.requireNonNull(profile, "Brak profilu");
        Map<String, BaselineStats> validated = new HashMap<>();
        profile.forEach((key, v) -> {
            int sep = key == null ? -1 : key.lastIndexOf(':');
            if (sep <= 0 || !FEATURES.contains(key.substring(sep + 1)) || v == null
                    || v.count() < 0 || v.count() == Long.MAX_VALUE || !Double.isFinite(v.mean()) || v.mean() < 0
                    || !Double.isFinite(v.m2()) || v.m2() < 0 || (v.count() < 2 && v.m2() != 0)
                    || (v.count() == 0 && v.mean() != 0)) {
                throw new IllegalArgumentException("Nieprawidłowy wpis profilu: " + key);
            }
            BaselineStats stats = new BaselineStats();
            stats.setFromDTO(v.count(), v.mean(), v.m2());
            validated.put(key, stats);
        });
        currentStats.clear();
        currentStats.putAll(validated);
        pending.clear();
        history.clear();
    }

    public static int minimumObservations() { return MIN_OBSERVATIONS; }
    public static double stdDevFloor(String feature) { return minStdDev(feature); }

    public synchronized void discardPending(String sensorId) {
        Deque<Observation> queue = pending.get(sensorId);
        if (queue != null) queue.clear();
    }

    private void commit(String sensorId, Observation observation) {
        String prefix = sensorId + ":";
        Features r = observation.raw();
        update(prefix + "SYNS_PER_SEC", r.syn());
        update(prefix + "ICMPS_PER_SEC", r.icmp());
        if (observation.hasFrames()) update(prefix + "AVG_PACKET_SIZE", r.avgSize());
        update(prefix + "TRAFFIC_VOLUME_BYTES_PER_SEC", r.volume());
        update(prefix + "ACTIVE_FLOWS", r.flows());
        update(prefix + "GLOBAL_PORT_DIVERSITY", r.ports());
    }
    private void update(String feature, double value) {
        currentStats.computeIfAbsent(feature, key -> new BaselineStats()).update(value);
    }

    public List<Map<String, Object>> getSensorHistory(String sensorId) {
        Deque<HistoryPoint> points = history.get(sensorId);
        if (points == null) return List.of();
        List<HistoryPoint> snapshot;
        synchronized (points) { snapshot = new ArrayList<>(points); }
        List<Map<String, Object>> result = new ArrayList<>(snapshot.size());
        for (HistoryPoint p : snapshot) {
            Features z = p.z();
            Map<String, Object> point = new HashMap<>();
            point.put("timestamp", p.timestamp());
            point.put("anomalyProbability", p.probability());
            point.put("zSyn", z.syn());
            point.put("zIcmp", z.icmp());
            point.put("zAvgSize", z.avgSize());
            point.put("zTrafficVolume", z.volume());
            point.put("zFlows", z.flows());
            point.put("zPortVar", z.ports());
            result.add(point);
        }
        return result;
    }

    public Map<String, BaselineStats> getCurrentProfile() {
        return Collections.unmodifiableMap(currentStats);
    }

    public void exportProfile(String filePath) throws IOException {
        Map<String, BaselineStatsDTO> exportData = new HashMap<>();
        synchronized (this) {
            currentStats.forEach((key, stats) -> exportData.put(key,
                    new BaselineStatsDTO(stats.getCount(), stats.getMean(), stats.getM2())));
        }
        objectMapper.writeValue(new File(filePath), exportData);
        log.info("Wyeksportowano zatwierdzony profil baseline do: {}", filePath);
    }

    public void importProfile(String filePath) throws IOException {
        File file = new File(filePath);
        if (!file.exists()) {
            log.warn("Nie znaleziono pliku profilu baseline: {}", filePath);
            return;
        }
        Map<String, BaselineStatsDTO> importedData = objectMapper.readValue(file,
                objectMapper.getTypeFactory().constructMapType(HashMap.class, String.class, BaselineStatsDTO.class));
        synchronized (this) {
            importedData.forEach((key, dto) -> {
                if (dto == null || dto.count() < 0 || !Double.isFinite(dto.mean()) || !Double.isFinite(dto.m2()) || dto.m2() < 0) {
                    log.warn("Pominięto nieprawidłowy profil baseline: {}", key);
                    return;
                }
                BaselineStats stats = new BaselineStats();
                stats.setFromDTO(dto.count(), dto.mean(), dto.m2());
                currentStats.put(key, stats);
            });
            // Nie zatwierdzamy próbek zebranych przed zmianą profilu.
            pending.clear();
        }
        log.info("Zaimportowano profil baseline z pliku: {}", filePath);
    }

    // Welford: bez zmiany algorytmu ani formatu count/mean/m2.
    public static class BaselineStats {
        private long count;
        private double mean;
        private double m2;
        public synchronized void update(double x) {
            if (!Double.isFinite(x)) throw new IllegalArgumentException("Wartość obserwacji musi być skończona.");
            count++;
            double delta = x - mean;
            mean += delta / count;
            double delta2 = x - mean;
            m2 += delta * delta2;
        }
        public synchronized void remove(double x) {
            if (count <= 1) { count = 0; mean = 0; m2 = 0; return; }
            double oldMean = (count * mean - x) / (count - 1);
            m2 = Math.max(0, m2 - (x - mean) * (x - oldMean));
            mean = oldMean;
            count--;
        }
        public synchronized void setFromDTO(long count, double mean, double m2) {
            this.count = count; this.mean = mean; this.m2 = m2;
        }
        public synchronized long getCount() { return count; }
        public synchronized double getMean() { return mean; }
        public synchronized double getM2() { return m2; }
        public synchronized double getStdDev() { return count < 2 ? 0.0 : Math.sqrt(m2 / (count - 1)); }
    }
    private record BaselineStatsDTO(@JsonProperty("count") long count,
                                    @JsonProperty("mean") double mean,
                                    @JsonProperty("m2") double m2) {}
}
