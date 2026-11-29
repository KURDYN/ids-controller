package com.ids.ids_controller.service;

import java.util.*;
import org.springframework.stereotype.Service;

@Service
public class EndpointAttributionService {
    // Heurystyka, nie próg detekcji FIDS. Parametry do walidacji eksperymentalnej.
    private static final double COVERAGE = 0.90;
    private static final double MIN_RELATIVE_TO_MAX = 0.05;
    public static final int MAX_ENDPOINTS = 128;

    public enum Feature { SYN, ICMP, PORTS, FLOWS, VOLUME, SIZE, UNKNOWN }

    public record Result(List<String> sourceIps, List<String> targetIps,
                         Feature feature, boolean incomplete, List<FeatureExtractor.EndpointPair> pairs) {
        public Result(List<String> sourceIps, List<String> targetIps, Feature feature, boolean incomplete) {
            this(sourceIps, targetIps, feature, incomplete, List.of());
        }
        public Result {
            sourceIps = List.copyOf(sourceIps);
            targetIps = List.copyOf(targetIps);
            pairs = List.copyOf(pairs);
        }
    }

    private record Candidate(Feature feature, double deviation) {}
    private record ScoredPair(FeatureExtractor.EndpointPair pair, double score) {}
    private record SourcePort(String sourceIp, String port) {}

    public Result analyze(FeatureExtractor.FeatureWindow window,
                          double zSyn, double zIcmp, double zAvgSize,
                          double zTrafficVolume, double zFlows, double zPorts,
                          double baselineMeanSize) {
        // Identyczne kierunki odchyleń jak w FuzzyService. Przy remisie
        // pierwszeństwo mają cechy z bardziej jednoznacznym kierunkiem.
        List<Candidate> candidates = List.of(
                new Candidate(Feature.SYN, Math.max(0, zSyn)),
                new Candidate(Feature.ICMP, Math.max(0, zIcmp)),
                new Candidate(Feature.PORTS, Math.max(0, zPorts)),
                new Candidate(Feature.FLOWS, Math.max(0, zFlows)),
                new Candidate(Feature.VOLUME, Math.max(0, zTrafficVolume)),
                new Candidate(Feature.SIZE, Math.abs(zAvgSize)));
        Candidate dominant = new Candidate(Feature.UNKNOWN, 0);
        for (Candidate candidate : candidates) {
            if (Double.isFinite(candidate.deviation()) && candidate.deviation() > dominant.deviation()) {
                dominant = candidate;
            }
        }
        Feature feature = dominant.feature();
        if (feature == Feature.UNKNOWN || window.endpoints().isEmpty()) {
            return new Result(List.of(), List.of(), feature, true);
        }

        // GLOBAL_PORT_DIVERSITY liczy unikalne (source IP, protocol:port).
        // Gdy taki port dotyczy kilku celów, dzielimy jego udział między cele.
        Map<SourcePort, Integer> portMultiplicity = new HashMap<>();
        if (feature == Feature.PORTS) {
            for (var stats : window.endpoints()) {
                for (String port : stats.destinationPorts()) {
                    portMultiplicity.merge(new SourcePort(stats.pair().sourceIp(), port), 1, Integer::sum);
                }
            }
        }

        List<ScoredPair> ranked = new ArrayList<>();
        for (var stats : window.endpoints()) {
            double score = switch (feature) {
                case SYN -> stats.synCount();
                case ICMP -> stats.icmpCount();
                case FLOWS -> stats.uniqueFlows();
                case VOLUME -> stats.totalBytes();
                case PORTS -> stats.destinationPorts().stream().mapToDouble(port ->
                        1.0 / portMultiplicity.get(new SourcePort(stats.pair().sourceIp(), port))).sum();
                // Ważony wkład w odchylenie średniej wielkości ramki od baseline.
                // Ujemne odchylenie odwraca kierunek oceny, nie kierunek IP.
                case SIZE -> Double.isFinite(baselineMeanSize)
                        ? Math.max(0, Math.signum(zAvgSize) *
                        (stats.totalBytes() - baselineMeanSize * stats.frameCount())) : 0;
                case UNKNOWN -> 0;
            };
            if (Double.isFinite(score) && score > 0) ranked.add(new ScoredPair(stats.pair(), score));
        }
        if (ranked.isEmpty()) return new Result(List.of(), List.of(), feature, true);

        ranked.sort(Comparator.comparingDouble(ScoredPair::score).reversed()
                .thenComparing(p -> p.pair().sourceIp())
                .thenComparing(p -> p.pair().targetIp()));
        double total = ranked.stream().mapToDouble(ScoredPair::score).sum();
        double strongest = ranked.getFirst().score();
        double selected = 0;
        Set<String> sources = new LinkedHashSet<>();
        Set<String> targets = new LinkedHashSet<>();
        boolean incomplete = window.attributionTruncated();
        List<FeatureExtractor.EndpointPair> pairs = new ArrayList<>();
        for (var pair : ranked) {
            // Zachowaj pary odpowiadające za 90% obserwowanego wkładu oraz
            // wszystkie nadal istotne pary (co najmniej 5% wkładu lidera).
            if (selected >= COVERAGE * total && pair.score() < MIN_RELATIVE_TO_MAX * strongest) break;
            String src = pair.pair().sourceIp();
            String dst = pair.pair().targetIp();
            if ((!sources.contains(src) && sources.size() >= MAX_ENDPOINTS)
                    || (!targets.contains(dst) && targets.size() >= MAX_ENDPOINTS)) {
                incomplete = true;
                continue;
            }
            sources.add(src);
            targets.add(dst);
            selected += pair.score();
            pairs.add(pair.pair());
        }
        return new Result(List.copyOf(sources), List.copyOf(targets), feature, incomplete, pairs);
    }
}
