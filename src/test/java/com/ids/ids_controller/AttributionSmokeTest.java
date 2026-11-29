import com.ids.ids_controller.model.SensorContext;
import com.ids.ids_controller.service.EndpointAttributionService;
import com.ids.ids_controller.service.FeatureExtractor;
import java.util.*;

// Standalone Java 21 smoke tests. No JUnit needed.
public class AttributionSmokeTest {
    private static final EndpointAttributionService ATTRIBUTION = new EndpointAttributionService();
    private static FeatureExtractor.EndpointStats stat(String src, String dst, long syn, long icmp,
                                                        long count, long bytes, long flows, String... ports) {
        return new FeatureExtractor.EndpointStats(new FeatureExtractor.EndpointPair(src, dst),
                syn, icmp, count, bytes, flows, Set.of(ports));
    }
    private static FeatureExtractor.FeatureWindow window(boolean truncated, FeatureExtractor.EndpointStats... stats) {
        long syn=0, icmp=0, count=0, bytes=0;
        int flows=0;
        Map<String, Set<String>> ports = new HashMap<>();
        for (var s : stats) {
            syn += s.synCount(); icmp += s.icmpCount(); count += s.frameCount(); bytes += s.totalBytes();
            flows += (int)s.uniqueFlows();
            ports.computeIfAbsent(s.pair().sourceIp(), k -> new HashSet<>()).addAll(s.destinationPorts());
        }
        return new FeatureExtractor.FeatureWindow(syn, icmp, count, bytes, count == 0 ? 0 : (double)bytes/count,
                bytes, 1, flows, ports.values().stream().mapToInt(Set::size).sum(), List.of(stats), truncated);
    }
    private static void check(boolean passed, String label) {
        if (!passed) throw new AssertionError(label);
        System.out.println("PASS: " + label);
    }
    public static void main(String[] args) {
        var flood = window(false, stat("10.0.0.1", "10.0.0.2", 950, 0, 950, 57000, 50, "TCP:80"),
                stat("10.0.0.2", "10.0.0.1", 0, 0, 200, 12000, 0),
                stat("10.0.0.3", "10.0.0.4", 2, 0, 30, 2400, 2, "TCP:80", "TCP:443"));
        var r = ATTRIBUTION.analyze(flood, 9, 0, -2, 4, 3, 1, 120);
        check(r.feature() == EndpointAttributionService.Feature.SYN && r.sourceIps().equals(List.of("10.0.0.1"))
                && r.targetIps().equals(List.of("10.0.0.2")), "SYN attribution excludes victim response and unrelated host");
        var distributed = window(false, stat("10.0.0.1", "10.0.0.9", 100,0,100,6000,100,"TCP:80"),
                stat("10.0.0.2", "10.0.0.9", 100,0,100,6000,100,"TCP:80"),
                stat("10.0.0.3", "10.0.0.9", 100,0,100,6000,100,"TCP:80"));
        var d = ATTRIBUTION.analyze(distributed, 10,0,0,5,4,0,120);
        check(d.sourceIps().size() == 3 && d.targetIps().equals(List.of("10.0.0.9")), "multiple sources and common target");
        var scan = window(false, stat("10.0.0.1", "10.0.0.2", 20,0,20,1200,20,"TCP:80","TCP:443"),
                stat("10.0.0.1", "10.0.0.3", 20,0,20,1200,20,"TCP:80","TCP:443"));
        var p = ATTRIBUTION.analyze(scan, 2,0,0,0,4,9,100);
        check(p.feature() == EndpointAttributionService.Feature.PORTS && p.sourceIps().size()==1 && p.targetIps().size()==2,
                "port diversity supports several targets");
        var ping = window(false, stat("10.0.0.1", "10.0.0.2",0,100,100,9800,1),
                stat("10.0.0.2", "10.0.0.1",0,0,100,9800,0));
        var i = ATTRIBUTION.analyze(ping,0,10,1,1,0,0,120);
        check(i.sourceIps().equals(List.of("10.0.0.1")) && i.targetIps().equals(List.of("10.0.0.2")), "echo reply is not echo request");
        var size = window(false, stat("10.0.0.1", "10.0.0.2",0,0,100,6000,1),
                stat("10.0.0.3", "10.0.0.4",0,0,1,1500,1));
        var s = ATTRIBUTION.analyze(size,0,0,-10,0,0,0,120);
        check(s.feature() == EndpointAttributionService.Feature.SIZE && s.sourceIps().equals(List.of("10.0.0.1")), "negative size anomaly uses weighted signed deviation");
        var empty = ATTRIBUTION.analyze(FeatureExtractor.FeatureWindow.empty(),0,0,-10,0,0,0,120);
        check(empty.incomplete() && empty.sourceIps().isEmpty() && empty.targetIps().isEmpty(), "no fabricated endpoints");
        var limited = ATTRIBUTION.analyze(window(true, stat("10.0.0.1","10.0.0.2",10,0,10,600,1)),10,0,0,0,0,0,120);
        check(limited.incomplete(), "truncated endpoint data flagged");
        var many = new FeatureExtractor.EndpointStats[129];
        for (int n=0;n<many.length;n++) many[n]=stat("10.0.1."+(n+1),"10.0.0.9",100,0,100,6000,1);
        var capped = ATTRIBUTION.analyze(window(false,many),10,0,0,0,0,0,120);
        check(capped.incomplete() && capped.sourceIps().size()==128, "alert source cap");

        var context = new SensorContext("10.0.0.254");
        context.setGlobalHeader(new byte[24]);
        context.registerPacket(new byte[20]);
        var first = context.startAttackOrUpdate(80, "test", r);
        check(first.started() && first.incident().isOngoing() && first.incident().pcapData()==null, "start creates active incident");
        context.registerPacket(new byte[25]);
        var next = context.startAttackOrUpdate(95, "test", d);
        check(!next.started() && first.incident().id().equals(next.incident().id())
                && first.incident().timestamp().equals(next.incident().timestamp())
                && next.incident().maxProbability()==95 && next.incident().sourceIps().size()==3
                && next.incident().targetIps().size()==2, "update keeps ID and start time, merges endpoints and peak");
        var ended = context.endAttack();
        check(!ended.isOngoing() && ended.id().equals(first.incident().id()) && ended.isPcapAvailable()
                && ended.pcapData().length==69, "finalizes rolling and active PCAP");
        check(context.endAttack()==null, "end is idempotent");
        var second = context.startAttackOrUpdate(70, "test 2", empty);
        check(second.started() && !second.incident().id().equals(first.incident().id())
                && second.incident().sourceIps().isEmpty() && second.incident().maxProbability()==70, "next incident resets state");
        System.out.println("All smoke tests passed.");
    }
}
