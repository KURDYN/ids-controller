import com.ids.ids_controller.security.*;
import com.ids.ids_controller.model.*;
import com.ids.ids_controller.service.BaselineService;
import java.net.*;
import java.util.*;
public class SecuritySmokeTest {
    static int checks;
    static void check(boolean ok) { if (!ok) throw new AssertionError("check " + (checks+1)); checks++; }
    static void rejects(Runnable r) { try {r.run();} catch (RuntimeException e) {checks++;return;} throw new AssertionError("expected rejection"); }
    public static void main(String[] args) throws Exception {
        check(InputValidation.isIpv4("172.16.0.103"));
        check(!InputValidation.isIpv4("172.16.0.999"));
        check(!InputValidation.isIpv4("172.16.0.103/24"));
        check(!InputValidation.isIpv4("localhost"));
        check(!InputValidation.isIpv4("172.16.00.103"));
        var probe = new ProbeAccessPolicy("172.16.0.103, 172.16.0.104");
        check(probe.allows(new InetSocketAddress("172.16.0.103",1234)));
        check(!probe.allows(new InetSocketAddress("172.16.0.102",1234)));
        check(!probe.allows(InetSocketAddress.createUnresolved("172.16.0.103",1234)));
        check(!new ProbeAccessPolicy("").allows(new InetSocketAddress("172.16.0.103",1234)));
        rejects(()->new ProbeAccessPolicy("0.0.0.999"));
        InputValidation.sensor(new SensorMetadata("Sonda O'Brien", "probe", "RPI", "A")); checks++;
        rejects(()->InputValidation.sensor(new SensorMetadata("a".repeat(256),null,null,null)));
        rejects(()->InputValidation.sensor(new SensorMetadata("a\nb",null,null,null)));
        InputValidation.siem(new SiemTargetMetadata(null,"SIEM","siem.company.local",4690,true),false); checks++;
        rejects(()->InputValidation.siem(new SiemTargetMetadata(null,"SIEM","http://example.org",4690,true),false));
        rejects(()->InputValidation.siem(new SiemTargetMetadata(null,"SIEM","172.16.0.99",65536,true),false));
        rejects(()->InputValidation.siem(new SiemTargetMetadata(null,"SIEM","172.16.0.99",4690,true),true));
        var cfg = new FullAssetMetadata();
        cfg.getTargets().put("172.16.0.103",new TargetMetadata("x","null","null"));
        InputValidation.configuration(cfg); checks++;
        cfg.getTargets().put("bad",new TargetMetadata("x","null","null"));
        rejects(()->InputValidation.configuration(cfg));
        InputValidation.profile(Map.of("lab:ICMPS_PER_SEC",new BaselineService.ProfileEntry(30,0,0))); checks++;
        rejects(()->InputValidation.profile(Map.of("lab:INVALID",new BaselineService.ProfileEntry(30,0,0))));
        rejects(()->InputValidation.profile(Map.of("lab:ICMPS_PER_SEC",new BaselineService.ProfileEntry(30,Double.NaN,0))));
        rejects(()->InputValidation.profile(Map.of("lab:ICMPS_PER_SEC",new BaselineService.ProfileEntry(1,0,1))));
        System.out.println("PASS: "+checks+" checks (validation and IPv4 allowlist)");
    }
}
