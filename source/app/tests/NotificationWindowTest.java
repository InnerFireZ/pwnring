import com.bako.ringlab.NotificationWindow;
import java.util.*;

public final class NotificationWindowTest {
    static Set<String> keys(String...values){return new HashSet<>(Arrays.asList(values));}
    static void check(boolean value,String why){if(!value)throw new AssertionError(why);}
    public static void main(String[] args){
        NotificationWindow w=new NotificationWindow(keys(),0,1000000,100);
        check(!w.active(100),"empty never blinks");
        check(w.update(keys("a"),1000000,100)&&w.active(100),"new alert starts window");
        check(w.active(300099)&&!w.active(300100),"five minute boundary");
        check(!w.update(keys("a"),1400000,400100)&&!w.active(400100),"same unread snapshot never rearms");
        NotificationWindow restored=new NotificationWindow(w.keys(),w.untilWall(),1400000,10);
        check(!restored.active(10),"process restart does not revive expired alert");
        w.update(keys("a","b"),1400000,400100);
        check(w.active(700099)&&!w.active(700100),"new alert rearms for exactly five minutes");
        long until=w.untilWall();w.update(keys("b"),1450000,450100);
        check(w.untilWall()==until,"removing one alert never extends deadline");
        NotificationWindow partial=new NotificationWindow(w.keys(),w.untilWall(),1500000,20);
        check(partial.remaining(20)==200000,"restart preserves only remaining time");
        check(!partial.update(keys("b"),900000,30)&&partial.remaining(30)==199990,"wall-clock jump cannot extend live monotonic window");
        NotificationWindow backwards=new NotificationWindow(keys("b"),2000000,1000000,20);
        check(!backwards.active(20),"invalid far-future persisted deadline cannot run indefinitely");
        w.update(keys(),1700000,700100);check(!w.active(700100)&&w.untilWall()==0,"clearing alerts stops window");
        w.update(keys("a"),1700000,700100);check(w.active(700100),"removed then reposted key is new alert");
        w.restart(1800000,800100);check(w.remaining(800100)==300000,"explicit re-enable can rearm pending alerts");
        Set<String> copy=w.keys();copy.clear();check(w.active(800100),"stored keys cannot mutate window");
        check(NotificationWindow.key("notification-key").length()==64&&!NotificationWindow.key("notification-key").contains("notification"),"persist only key digest");
        System.out.println("Notification window checks passed: five-minute cutoff, new keys only, removal, restart, monotonic time and persisted expiry.");
    }
}
