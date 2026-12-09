package com.bako.ringlab;

import java.util.HashSet;
import java.util.Set;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

/** One bounded light window; repeated snapshots and notification updates do not renew it. */
public final class NotificationWindow {
    public static final long DURATION_MS = 300000;
    private Set<String> keys;
    private long untilWall,untilElapsed;
    public NotificationWindow(Set<String> savedKeys,long savedUntil,long wall,long elapsed){
        keys=new HashSet<>(savedKeys);untilWall=savedUntil;
        long remaining=savedUntil-wall;
        untilElapsed=remaining>0&&remaining<=DURATION_MS?elapsed+remaining:0;
    }
    public boolean update(Set<String> pending,long wall,long elapsed){
        if(keys.equals(pending))return false;
        boolean fresh=!keys.containsAll(pending);keys=new HashSet<>(pending);
        if(keys.isEmpty()){untilWall=untilElapsed=0;}
        else if(fresh)restart(wall,elapsed);
        return true;
    }
    public void restart(long wall,long elapsed){
        if(!keys.isEmpty()){untilWall=wall+DURATION_MS;untilElapsed=elapsed+DURATION_MS;}
    }
    public boolean active(long elapsed){return !keys.isEmpty()&&remaining(elapsed)>0;}
    public long remaining(long elapsed){return Math.max(0,untilElapsed-elapsed);}
    public long untilWall(){return untilWall;}
    public Set<String> keys(){return new HashSet<>(keys);}
    public static String key(String value){
        try{
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder text=new StringBuilder(64);
            for(byte b:digest)text.append(Character.forDigit((b>>>4)&15,16)).append(Character.forDigit(b&15,16));
            return text.toString();
        }catch(java.security.NoSuchAlgorithmException error){throw new IllegalStateException(error);}
    }
}
