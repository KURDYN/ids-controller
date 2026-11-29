package com.ids.ids_controller.service;

public final class WindowAnalysis {
    private WindowAnalysis() {}

    public record Decision(BaselineService.Features raw, BaselineService.Features z,
                           double score, boolean attack, double baselineMeanSize) {}

    public static BaselineService.Features raw(FeatureExtractor.FeatureWindow s) {
        double duration = s.durationSeconds();
        if (!Double.isFinite(duration) || duration <= 0) throw new IllegalArgumentException("Nieprawidłowy czas okna");
        return new BaselineService.Features(s.synCount() / duration, s.icmpCount() / duration,
                s.averageFrameSizeBytes(), s.trafficVolumeBytesPerSecond(), s.uniqueFlowCount(), s.portDiversity());
    }

    // Wywołujący synchronizuje na instancji baseline, jeżeli jest współdzielona.
    public static Decision evaluate(FeatureExtractor.FeatureWindow s, String sensorId,
                                    BaselineService baseline, FuzzyService fuzzy, double threshold) {
        var raw = raw(s);
        String p = sensorId + ":";
        var z = new BaselineService.Features(
                baseline.calculateZScore(p + "SYNS_PER_SEC", raw.syn()),
                baseline.calculateZScore(p + "ICMPS_PER_SEC", raw.icmp()),
                s.frameCount() > 0 ? baseline.calculateZScore(p + "AVG_PACKET_SIZE", raw.avgSize()) : 0.0,
                baseline.calculateZScore(p + "TRAFFIC_VOLUME_BYTES_PER_SEC", raw.volume()),
                baseline.calculateZScore(p + "ACTIVE_FLOWS", raw.flows()),
                baseline.calculateZScore(p + "GLOBAL_PORT_DIVERSITY", raw.ports()));
        double score = normalizeScore(fuzzy.analyze(z.syn(), z.icmp(), z.avgSize(), z.volume(), z.flows(), z.ports()));
        var size = baseline.getCurrentProfile().get(p + "AVG_PACKET_SIZE");
        return new Decision(raw, z, score, score >= threshold, size == null ? Double.NaN : size.getMean());
    }

    public static EndpointAttributionService.Result attribute(FeatureExtractor.FeatureWindow window,
                Decision d, EndpointAttributionService service) {
        var z = d.z();
        return service.analyze(window, z.syn(), z.icmp(), z.avgSize(), z.volume(), z.flows(), z.ports(), d.baselineMeanSize());
    }

    private static double normalizeScore(double score) {
        if (!Double.isFinite(score)) {
            throw new IllegalArgumentException(
                    "Nieprawidłowy wynik modelu rozmytego"
            );
        }

        double boundedScore = Math.max(
                0.0,
                Math.min(100.0, score)
        );

        return Math.round(boundedScore * 100.0) / 100.0;
    }
}
