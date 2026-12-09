package com.bako.ringlab;

import android.app.Notification;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

public final class NotificationBridge extends NotificationListenerService {
    private static NotificationBridge connected;
    @Override public void onListenerConnected(){connected=this;syncIndicators();}
    @Override public void onListenerDisconnected(){clearIndicators();}
    @Override public void onDestroy(){clearIndicators();super.onDestroy();}
    private void clearIndicators(){
        if(connected!=this)return;
        connected=null;
        if(RingService.running!=null)RingService.running.setUnreadIndicators(0,0,false,"","");
    }
    static void syncIndicators(){
        RingService service=RingService.running;
        if(service==null)return;
        NotificationBridge source=connected;
        if(source==null){service.setUnreadIndicators(0,0,false,"","");return;}
        int green=0,red=0;
        long greenTime=Long.MIN_VALUE,redTime=Long.MIN_VALUE;
        String greenLabel="",redLabel="";
        Set<String> pending=new HashSet<>();
        try {
            StatusBarNotification[] items=source.getActiveNotifications();
            if(items!=null)for(StatusBarNotification item:items){
                Notification n=item.getNotification();if(n==null)continue;
                boolean messaging=false;
                try{messaging=n.extras!=null && n.extras.containsKey(Notification.EXTRA_MESSAGES);}catch(RuntimeException ignored){}
                int mask=Protocol.notificationMask(item.getPackageName(),n.category,n.getChannelId(),messaging,(n.flags&Notification.FLAG_ONGOING_EVENT)!=0,(n.flags&Notification.FLAG_GROUP_SUMMARY)!=0);
                if(mask!=0)pending.add(NotificationWindow.key(item.getKey()));
                if((mask&1)!=0){
                    green++;
                    if(item.getPostTime()>=greenTime){greenTime=item.getPostTime();greenLabel=Protocol.alertLabel(mask,source.appName(item.getPackageName()));}
                }
                if((mask&2)!=0){
                    red++;
                    if(item.getPostTime()>=redTime){redTime=item.getPostTime();redLabel=Protocol.alertLabel(mask,source.appName(item.getPackageName()));}
                }
            }
            service.setUnreadIndicators(green,red,true,greenLabel,redLabel,pending);
        } catch(RuntimeException error){service.setUnreadIndicators(0,0,false,"","");}
    }
    private String appName(String pkg){
        try{return getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(pkg,0)).toString();}
        catch(android.content.pm.PackageManager.NameNotFoundException|SecurityException ignored){return pkg;}
    }
    private final LinkedHashMap<String, String> recent = new LinkedHashMap<String, String>() {
        @Override protected boolean removeEldestEntry(Map.Entry<String,String> entry) { return size() > 32; }
    };
    @Override public void onNotificationPosted(StatusBarNotification item) {
        syncIndicators();
        RingService service = RingService.running;
        if (service == null || !service.isReady() || !service.notificationsEnabled() || getPackageName().equals(item.getPackageName())) return;
        Notification n = item.getNotification();
        if (n == null || (n.flags & (Notification.FLAG_GROUP_SUMMARY | Notification.FLAG_ONGOING_EVENT)) != 0) return;
        String text=Protocol.notificationText(appName(item.getPackageName()));
        String signature=text+":"+item.getPostTime();
        if(text.isEmpty()||signature.equals(recent.get(item.getKey())))return;
        recent.put(item.getKey(),signature);
        service.forwardNotification(text);
    }
    @Override public void onNotificationRemoved(StatusBarNotification item) { recent.remove(item.getKey());syncIndicators(); }
}
