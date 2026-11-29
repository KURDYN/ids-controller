package com.ids.ids_controller.service;

import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.stream.Collectors;

@Service
public class LaboratoryService {
    private static final long MAX_PCAP_BYTES = 64L * 1024 * 1024 * 1024;
    private static final long MAX_TRUTH_BYTES = 512L * 1024 * 1024;
    private static final int MAX_TRUTH_LINE_CHARS = 256 * 1024;
    private final ObjectMapper json;
    private final Path inputDir = Path.of("laboratory-data").toAbsolutePath().normalize();
    private final Path outputDir = Path.of("laboratory-results").toAbsolutePath().normalize();
    private final BaselineService profiles = new BaselineService();
    private final Semaphore experiment = new Semaphore(1);
    public LaboratoryService(ObjectMapper json) { this.json = json; }
    public Map<String, BaselineService.ProfileEntry> profile() { return profiles.snapshotProfile(); }
    public void replaceProfile(Map<String, BaselineService.ProfileEntry> entries) { profiles.replaceProfile(entries); }
    public record TrainingRequest(String pcap, String sensorId, boolean benignConfirmed) {}
    public record RunRequest(String pcap, String groundTruth, String sensorId, Double threshold, String mode) {

        public RunRequest(String pcap, String groundTruth, String sensorId, double threshold, String mode) {
            this(pcap, groundTruth, sensorId, Double.valueOf(threshold), mode);
        }
    }
    public record Truth(long epochSecond, String label, List<String> categories,
                        List<String> sourceIps, List<String> targetIps, List<String> pairs) {}
    public record TrainingResult(PcapWindowReader.Summary capture, Map<String, BaselineService.ProfileEntry> profile) {}
    public record RunResult(String id, PcapWindowReader.Summary capture, Map<String, Long> counts,
                            List<String> columns, List<List<String>> preview) {}
    public record FilesList(List<String> pcap, List<String> truth) {}
    public FilesList inputs() throws IOException {
        Files.createDirectories(inputDir);
        try (var list = Files.list(inputDir)) {
            var names = list.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .map(p -> p.getFileName().toString()).sorted().toList();
            return new FilesList(names.stream().filter(n -> n.toLowerCase(Locale.ROOT).endsWith(".pcap")).toList(),
                    names.stream().filter(n -> n.toLowerCase(Locale.ROOT).endsWith(".jsonl")).toList());
        }
    }
    private Path input(String name, String ext) throws IOException {
        if (name == null || name.length() > 255 || name.isBlank() || name.contains("/") || name.contains("\\")
                || !name.toLowerCase(Locale.ROOT).endsWith(ext)) throw new IllegalArgumentException("Nieprawidłowa nazwa pliku");
        Path p = inputDir.resolve(name).normalize();
        if (!p.getParent().equals(inputDir) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException("Brak pliku w laboratory-data: " + name);
        long limit = ".pcap".equals(ext) ? MAX_PCAP_BYTES : MAX_TRUTH_BYTES;
        if (Files.size(p) > limit) throw new IllegalArgumentException("Plik przekracza limit rozmiaru laboratorium; podziel go");
        return p;
    }
    private static void sensor(String id) {
        if (id == null || !id.matches("[A-Za-z0-9_.:-]{1,128}")) throw new IllegalArgumentException("Nieprawidłowy sensorId");
    }
    private void acquire() { if (!experiment.tryAcquire()) throw new IllegalStateException("Trwa już eksperyment"); }
    public TrainingResult train(TrainingRequest request) throws IOException {
        if (request == null) throw new IllegalArgumentException("Brak danych eksperymentu");
        sensor(request.sensorId());
        if (!request.benignConfirmed()) throw new IllegalArgumentException("Potwierdź wydzielenie wyłącznie benign PCAP");
        acquire();
        try {
            var learned = new BaselineService();
            var info = PcapWindowReader.read(input(request.pcap(), ".pcap"), request.sensorId(), (sec, w, records, truncated, errors) -> {
                if (errors > 0) throw new IOException("Błędy dekodowania w zbiorze uczącym: " + sec);
                learned.trainBenignWindow(request.sensorId(), WindowAnalysis.raw(w), w.frameCount() > 0);
            });
            synchronized (profiles) {
                var all = profiles.snapshotProfile();
                for (String f : BaselineService.FEATURES) all.remove(request.sensorId() + ":" + f);
                all.putAll(learned.snapshotProfile());
                profiles.replaceProfile(all);
                return new TrainingResult(info, profiles.snapshotProfile());
            }
        } finally { experiment.release(); }
    }
    private static final List<String> COLS = columns();
    private static List<String> columns() {
        var c = new ArrayList<>(List.of("windowIndex", "windowStartEpochSecond", "windowStartUtc", "windowEndUtc", "sensorId", "durationSeconds",
                "capturedRecords", "truncatedRecords", "decodeErrors", "acceptedFrames", "totalFrameBytes", "synCount", "icmpCount",
                "synRate", "icmpRate", "avgPacketSize", "trafficVolume", "activeFlows", "portDiversity",
                "zSyn", "zIcmp", "zAvgSize", "zTrafficVolume", "zFlows", "zPortVar", "fidsScore", "attackThreshold", "predictedAttack",
                "incidentIndex", "dominantFeature", "predictedSources", "predictedTargets", "predictedPairs", "attributionIncomplete",
                "actualAttack", "attackCategory", "actualSources", "actualTargets", "actualPairs", "classificationResult",
                "learningMode", "learningCommittedOlderWindow", "learningDiscarded", "pendingCount"));
        for (String f : BaselineService.FEATURES) for (String suffix : List.of("count", "mean", "stdDev", "effectiveStdDev", "ready")) c.add(f + "_" + suffix);
        return List.copyOf(c);
    }
    public RunResult run(RunRequest request) throws IOException {
        if (request == null) throw new IllegalArgumentException("Brak danych eksperymentu");
        sensor(request.sensorId());
        if (request.threshold() == null || !Double.isFinite(request.threshold()) || request.threshold() < 0 || request.threshold() > 100)
            throw new IllegalArgumentException("Próg musi należeć do 0–100");
        boolean adaptive = "adaptive".equals(request.mode());
        if (!adaptive && !"frozen".equals(request.mode())) throw new IllegalArgumentException("Nieznany tryb uczenia");
        acquire();
        try {
            Files.createDirectories(outputDir);
            Path pcap = input(request.pcap(), ".pcap");
            Path gt = request.groundTruth() == null || request.groundTruth().isBlank() ? null : input(request.groundTruth(), ".jsonl");
            var startProfile = profiles.snapshotProfile();
            var baseline = new BaselineService(); baseline.replaceProfile(startProfile);
            for (String f : BaselineService.FEATURES) {
                var e = startProfile.get(request.sensorId() + ":" + f);
                if (e == null || e.count() < BaselineService.minimumObservations())
                    throw new IllegalArgumentException("Niewyuczony profil: " + f + " (minimum 30 obserwacji)");
            }
            var fuzzy = new FuzzyService(); // osobny FIS, nie współdzielony z Live
            var attributionService = new EndpointAttributionService();
            String id = UUID.randomUUID().toString();
            Path csv = outputDir.resolve(id + ".csv");
            Path manifest = outputDir.resolve(id + ".json");
            List<List<String>> preview = new ArrayList<>();
            Map<String, Long> counts = new LinkedHashMap<>();
            for (String k : List.of("TP", "TN", "FP", "FN", "UNKNOWN")) counts.put(k, 0L);
            long[] index = {0}, incident = {0}; boolean[] previousAttack = {false};
            try {
                PcapWindowReader.Summary info;
                try (var writer = Files.newBufferedWriter(csv, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
                     var truth = new TruthReader(gt)) {
                    writeCsv(writer, COLS);
                    info = PcapWindowReader.read(pcap, request.sensorId(), (sec, w, records, truncated, errors) -> {
                        var before = baseline.snapshotProfile();
                        var d = WindowAnalysis.evaluate(w, request.sensorId(), baseline, fuzzy, request.threshold());
                        if (!Double.isFinite(d.score()) || !d.z().finite()) throw new IOException("Nieprawidłowy wynik FIDS w " + sec);
                        var attr = d.attack() ? WindowAnalysis.attribute(w, d, attributionService) : null;
                        if (d.attack() && !previousAttack[0]) incident[0]++;
                        previousAttack[0] = d.attack();
                        var learning = adaptive ? baseline.learnWindow(request.sensorId(), d.raw(), d.z(), w.frameCount() > 0, d.score(), d.attack())
                                : new BaselineService.LearningOutcome(false, 0, 0);
                        // Ground truth dopiero po podjęciu decyzji i ewentualnym uczeniu.
                        Truth actual = truth.at(sec);
                        String label = actual == null ? "UNKNOWN" : actual.label();
                        String result = switch (label) { case "ATTACK" -> d.attack() ? "TP" : "FN"; case "BENIGN" -> d.attack() ? "FP" : "TN"; default -> "UNKNOWN"; };
                        counts.merge(result, 1L, Long::sum);
                        var r = d.raw(); var z = d.z();
                        List<String> row = new ArrayList<>();
                        add(row, index[0]++, sec, Instant.ofEpochSecond(sec), Instant.ofEpochSecond(sec+1), request.sensorId(), 1,
                                records, truncated, errors, w.frameCount(), w.totalFrameBytes(), w.synCount(), w.icmpCount(),
                                r.syn(), r.icmp(), w.frameCount() == 0 ? "" : r.avgSize(), r.volume(), r.flows(), r.ports(),
                                z.syn(), z.icmp(), z.avgSize(), z.volume(), z.flows(), z.ports(), d.score(), request.threshold(), d.attack(),
                                d.attack() ? incident[0] : "", attr == null ? "" : attr.feature(), attr == null ? "" : join(attr.sourceIps()),
                                attr == null ? "" : join(attr.targetIps()), attr == null ? "" : join(attr.pairs().stream().map(p -> p.sourceIp()+"->"+p.targetIp()).toList()),
                                attr == null ? "" : attr.incomplete(), label, actual == null ? "" : join(actual.categories()),
                                actual == null ? "" : join(actual.sourceIps()), actual == null ? "" : join(actual.targetIps()),
                                actual == null ? "" : join(actual.pairs()), result, request.mode(), learning.committed(), learning.discarded(), learning.pendingCount());
                        for (String f : BaselineService.FEATURES) {
                            var e = before.get(request.sensorId()+":"+f);
                            double sd = e.count() < 2 ? 0 : Math.sqrt(e.m2()/(e.count()-1));
                            add(row, e.count(), e.mean(), sd, Math.max(sd, BaselineService.stdDevFloor(f)), e.count() >= BaselineService.minimumObservations());
                        }
                        if (row.size() != COLS.size()) throw new IOException("Niespójny schemat CSV");
                        writeCsv(writer, row);
                        // Podgląd ma limit, pełny CSV nie jest ograniczony do tej liczby.
                        if (preview.size() < 100) preview.add(List.copyOf(row));
                    });
                    truth.finish();
                }
                var meta = new LinkedHashMap<String,Object>();
                meta.put("runId", id); meta.put("request", request); meta.put("capture", info);
                meta.put("initialProfile", startProfile); meta.put("finalProfile", baseline.snapshotProfile());
                meta.put("counts", counts); meta.put("windowPolicy", "UTC epoch seconds [t,t+1); first partial and last second excluded; empty interior seconds retained");
                meta.put("stdDevFloor", BaselineService.FEATURES.stream().collect(Collectors.toMap(f -> f, BaselineService::stdDevFloor)));
                meta.put("groundTruthSha256", gt == null ? null : sha256(gt));
                try (var fcl = FuzzyService.class.getClassLoader().getResourceAsStream("fuzzyIDS.fcl")) {
                    if (fcl != null) meta.put("fclSha256", java.util.HexFormat.of().formatHex(digest().digest(fcl.readAllBytes())));
                }
                baseline.discardPending(request.sensorId());
                json.writeValue(manifest.toFile(), meta);
                return new RunResult(id, info, counts, COLS, preview);
            } catch (IOException | RuntimeException e) {
                Files.deleteIfExists(csv); Files.deleteIfExists(manifest); throw e;
            }
        } finally { experiment.release(); }
    }
    public Path result(String id, String extension) {
        try { if (!UUID.fromString(id).toString().equals(id)) throw new IllegalArgumentException(); }
        catch (RuntimeException e) { throw new IllegalArgumentException("Nieprawidłowe ID eksperymentu"); }
        if (!Set.of("csv", "json").contains(extension)) throw new IllegalArgumentException("Nieznany format");
        Path p = outputDir.resolve(id + "." + extension);
        // Manifest jest publikowany dopiero po ukończeniu CSV.
        if (!Files.isRegularFile(outputDir.resolve(id + ".json"), LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("Nie znaleziono wyniku");
        return p;
    }
    private static void add(List<String> row, Object... values) { for (Object v : values) row.add(v == null ? "" : String.valueOf(v)); }
    private static String join(List<String> x) { return x == null ? "" : String.join(";", x); }
    private static void writeCsv(BufferedWriter w, List<String> row) throws IOException {
        // Cytowanie zgodne z CSV; ochrona formuł dla tekstowych metadanych z plików.
        for (int i=0; i<row.size(); i++) {
            if (i>0) w.write(',');
            String s = row.get(i);
            if (!s.isEmpty() && "=+@-\t\r".indexOf(s.charAt(0)) >= 0 && !s.matches("-?[0-9]+(\\.[0-9]+)?([Ee][+-]?[0-9]+)?")) s = "'" + s;
            w.write('"'); w.write(s.replace("\"", "\"\"")); w.write('"');
        }
        w.newLine();
    }
    private static java.security.MessageDigest digest() {
        try { return java.security.MessageDigest.getInstance("SHA-256"); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static String sha256(Path p) throws IOException {
        var d = digest(); try (var in = new java.security.DigestInputStream(Files.newInputStream(p), d)) { in.transferTo(OutputStream.nullOutputStream()); }
        return java.util.HexFormat.of().formatHex(d.digest());
    }
    private static String boundedLine(BufferedReader reader) throws IOException {
        StringBuilder line = new StringBuilder();
        int c;
        while ((c = reader.read()) != -1) {
            if (c == '\n') break;
            if (line.length() >= MAX_TRUTH_LINE_CHARS) throw new IOException("Za długa linia ground truth");
            line.append((char)c);
        }
        return c == -1 && line.isEmpty() ? null : line.toString();
    }
    private final class TruthReader implements AutoCloseable {
        private final BufferedReader reader; private Truth next; private long previous = Long.MIN_VALUE;
        TruthReader(Path p) throws IOException {
            reader = p == null ? null : Files.newBufferedReader(p, StandardCharsets.UTF_8);
            try { advance(); } catch (IOException | RuntimeException e) { close(); throw e; }
        }
        private void advance() throws IOException {
            next = null; if (reader == null) return;
            String line; do { line = boundedLine(reader); } while (line != null && line.isBlank());
            if (line == null) return;
            Truth t = json.readValue(line, Truth.class);
            if (t == null || t.epochSecond() <= previous || t.label() == null || !Set.of("ATTACK","BENIGN","UNKNOWN").contains(t.label()))
                throw new IOException("Ground truth: wymagane rosnące unikalne epochSecond i label ATTACK/BENIGN/UNKNOWN");
            previous = t.epochSecond(); next = t;
        }
        Truth at(long sec) throws IOException {
            while (next != null && next.epochSecond() < sec) advance();
            if (next == null || next.epochSecond() != sec) return null;
            Truth t = next; advance(); return t;
        }
        void finish() throws IOException { while (next != null) advance(); }
        public void close() throws IOException { if (reader != null) reader.close(); }
    }
}
