import com.ids.ids_controller.service.BaselineService;
import com.ids.ids_controller.service.BaselineService.Features;

// Standalone Java 21 smoke tests, uruchamiane z classpath projektu.
public class BaselineSmokeTest {
    private static final Features ZERO = new Features(0,0,0,0,0,0);
    private static final Features FLOOD = new Features(0,5135,96,2039522.27,1,0);
    private static final Features PING = new Features(0,1,96,192,1,0);
    private static int passed;
    private static void check(boolean b, String label) {
        if (!b) throw new AssertionError(label);
        passed++;
        System.out.println("PASS: " + label);
    }
    private static void record(BaselineService service, String sensor, Features raw, boolean frames, boolean attack) {
        service.recordWindow(sensor, raw, ZERO, frames, attack ? 100 : 0, attack);
    }
    private static BaselineService.BaselineStats stats(BaselineService service, String sensor, String feature) {
        return service.getCurrentProfile().get(sensor + ":" + feature);
    }
    private static long count(BaselineService service, String sensor, String feature) {
        var s = stats(service,sensor,feature);
        return s == null ? 0 : s.getCount();
    }
    public static void main(String[] args) {
        var b = new BaselineService();
        for (int i=0;i<3;i++) record(b,"a",ZERO,false,false);
        check(count(b,"a","ICMPS_PER_SEC")==0,"first three windows remain pending");
        record(b,"a",ZERO,false,false);
        check(count(b,"a","ICMPS_PER_SEC")==1,"fourth normal window commits oldest");
        for (int i=0;i<29;i++) record(b,"a",ZERO,false,false);
        check(count(b,"a","ICMPS_PER_SEC")==30,"30 committed observations after 33 windows");
        check(count(b,"a","AVG_PACKET_SIZE")==0,"empty windows never train average size");
        check(b.calculateZScore("a:ICMPS_PER_SEC",5135)==2567.5,"first flood is visible on zero variance baseline");
        check(b.calculateZScore("a:ICMPS_PER_SEC",1)==0.5,"single ping has small deviation on zero baseline");
        record(b,"a",FLOOD,true,false); // hypothetical missed detection
        check(stats(b,"a","ICMPS_PER_SEC").getMean()==0,"missed flood not committed immediately");
        for (int i=0;i<4;i++) record(b,"b",ZERO,false,false);
        record(b,"a",FLOOD,true,true);
        check(stats(b,"a","ICMPS_PER_SEC").getMean()==0 && count(b,"a","ICMPS_PER_SEC")==31,"attack discards pending flood and freezes baseline");
        record(b,"b",ZERO,false,false);
        check(count(b,"b","ICMPS_PER_SEC")==2,"other sensor trains independently");
        for (int i=0;i<3;i++) record(b,"a",PING,true,false);
        check(count(b,"a","ICMPS_PER_SEC")==31,"training restarts with a fresh queue after attack");
        record(b,"a",PING,true,false);
        check(count(b,"a","AVG_PACKET_SIZE")==1 && stats(b,"a","AVG_PACKET_SIZE").getMean()==96,"nonempty window trains average size after delay");
        check(b.getSensorHistory("a").size()==39,"history records all windows including attacks immediately");
        var last=b.getSensorHistory("a").getLast();
        check(last.containsKey("zTrafficVolume") && last.containsKey("zAvgSize") && last.containsKey("timestamp"),"dashboard history schema preserved");
        var c = new BaselineService();
        for (int i=0;i<33;i++) record(c,"a",new Features(0,4,100,1000,1,0),true,false);
        check(c.calculateZScore("a:AVG_PACKET_SIZE",140)==2.0,"size floor uses 20 bytes");
        check(c.calculateZScore("a:TRAFFIC_VOLUME_BYTES_PER_SEC",3000)==2.0,"volume floor uses 1000 B/s");
        check(c.calculateZScore("a:ICMPS_PER_SEC",0)==-2.0,"signed z-score preserved");
        c.discardPending("a");
        record(c,"a",PING,true,false);
        check(count(c,"a","ICMPS_PER_SEC")==30,"discard clears pending queue after processing error");
        var d=new BaselineService();
        for(int i=0;i<33;i++) record(d,"a",new Features(0,i%2==0?0:100,100,1000,1,0),true,false);
        var st=stats(d,"a","ICMPS_PER_SEC");
        check(Math.abs(d.calculateZScore("a:ICMPS_PER_SEC",100)-(100-st.getMean())/st.getStdDev())<1e-10,"real standard deviation retained above floor");
        System.out.println("Passed: " + passed);
    }
}
