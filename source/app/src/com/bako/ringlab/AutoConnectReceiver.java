package com.bako.ringlab;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class AutoConnectReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action=intent.getAction();
        if(!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action))return;
        android.content.SharedPreferences prefs=context.getSharedPreferences("ringlab",Context.MODE_PRIVATE);
        if(!prefs.getBoolean("auto_connect",true) || prefs.getBoolean("manual_disconnect",false))return;
        try { context.startForegroundService(new Intent(context,RingService.class).setAction("AUTO_CONNECT")); }
        catch(RuntimeException ignored) { /* Android may require the owner to reopen ORBIT. */ }
    }
}
