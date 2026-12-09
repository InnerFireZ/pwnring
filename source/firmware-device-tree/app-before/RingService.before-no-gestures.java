package com.bako.ringlab;

import android.Manifest;
import android.app.*;
import android.bluetooth.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.os.*;
import android.media.AudioManager;
import android.view.KeyEvent;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.function.Consumer;

public final class RingService extends Service {
    public interface Listener { void onUpdate(); }
    public final class LocalBinder extends Binder { public RingService getService() { return RingService.this; } }
    static RingService running;
    private final LocalBinder binder = new LocalBinder();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ArrayDeque<Op> queue = new ArrayDeque<>();
    private Listener listener;
    private SharedPreferences prefs;
    private TapController taps;
    private HidTransfer hid;
    private boolean hidTrafficPaused, hidHandoffRequested;
    private boolean hardwareVerified;
    private boolean tapRecoveryInvalid,tapDisconnectAfter,tapStopAttempted;
    private int releaseButtonMode;
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic write, notify;
    private Op active;
    private Runnable opTimeout, connectTimeout, batteryPoll, singleTap, buttonControlTimeout, disconnectTimeout, reconnect, notificationTick,tapPoll;
    private boolean desired, ready, scrolling, paused, notificationStream, ledBlankActive;
    private int battery = -1, capabilities, gestures, retries, streamToken, frameCount;
    private String deviceName = "", status = "Disconnected", firmware = "", preview = "     ", lastButton = "No button event yet", lastEvent = "Ready when you are";
    private String currentText = "", lastNotification = "", manualText = "", manualPreview = "     ", requestedDisplay = "     ";
    private boolean manualScroll, manualPaused;
    private int manualPosition;
    private List<String> windows = Collections.emptyList();
    private int position, indicatorStyle, ledToken;
    private long firstTap;
    private int buttonMode = -1, pendingButtonMode = -1;
    private boolean disconnecting, manualLedActive, notificationBlinking, notificationFramePending, notificationAccessConnected;
    private int unreadMessages, redAlerts;
    private String greenAlertLabel="",redAlertLabel="";
    private PowerManager.WakeLock notificationWake;
    private long notificationWakeRenewed;
    private NotificationWindow notificationWindow;
    private static final String CHANNEL = "orbit_connection";
    private static final int NOTICE = 41, LOW_BATTERY_NOTICE = 42;
    private static final String BATTERY_CHANNEL = "orbit_low_battery";
    private final BroadcastReceiver bluetoothState = new BroadcastReceiver() {
        @Override public void onReceive(Context context,Intent intent) {
            if(BluetoothAdapter.ACTION_STATE_CHANGED.equals(intent.getAction()) && intent.getIntExtra(BluetoothAdapter.EXTRA_STATE,-1)==BluetoothAdapter.STATE_ON && desired && !ready)beginConnect();
        }
    };
    private static final class Op {
        int kind; BluetoothGattCharacteristic characteristic; BluetoothGattDescriptor descriptor;
        byte[] value; Consumer<byte[]> success;
    }
    @Override public void onCreate() {
        super.onCreate(); running = this; prefs = getSharedPreferences("ringlab", MODE_PRIVATE);
        notificationWindow=new NotificationWindow(prefs.getStringSet("notification_led_keys",Collections.emptySet()),prefs.getLong("notification_led_until",0),System.currentTimeMillis(),SystemClock.elapsedRealtime());
        TapController.Recovery saved=null;int idleRate=-1;
        try{idleRate=prefs.getInt("tap_idle_rate",-1);if(prefs.getBoolean("tap_recovery",false)){
            saved=new TapController.Recovery(prefs.getInt("tap_restore_mode",-1),prefs.getInt("tap_restore_threshold",-1),prefs.getInt("tap_restore_extra",-1),prefs.getInt("tap_restore_rate",-1));
        }}catch(RuntimeException error){tapRecoveryInvalid=true;}
        taps=new TapController(new TapController.Port(){
            @Override public void send(byte[] frame,Runnable ack){RingService.this.send(frame,ack);}
            @Override public void timeout(Runnable action){handler.postDelayed(action,10000);}
            @Override public void changed(){tapUpdated();}
            @Override public boolean saveIdleRate(int value){return prefs.edit().putInt("tap_idle_rate",value).commit();}
            @Override public boolean saveRecovery(TapController.Recovery r){return prefs.edit().putBoolean("tap_recovery",true).putInt("tap_restore_mode",r.mode).putInt("tap_restore_threshold",r.threshold).putInt("tap_restore_extra",r.extra).putInt("tap_restore_rate",r.rate).commit();}
            @Override public boolean clearRecovery(){return prefs.edit().putBoolean("tap_recovery",false).remove("tap_restore_mode").remove("tap_restore_threshold").remove("tap_restore_extra").remove("tap_restore_rate").commit();}
        },saved,idleRate);
        hid=new HidTransfer(new HidTransfer.Port(){
            @Override public void send(byte[] frame,Runnable accepted){
                int token=(frame[3]&255)|((frame[4]&255)<<8);
                if(!prefs.edit().putInt("hid_token_high_water",token).commit())throw new IllegalStateException("Could not persist HID token");
                if(!isHidAvailable() || queue.size()>16)throw new IllegalStateException("HID connection unavailable");
                RingService.this.send(frame,accepted);
            }
            @Override public void schedule(Runnable action,long delay){handler.postDelayed(action,delay);}
            @Override public void cancel(Runnable action){handler.removeCallbacks(action);}
            @Override public boolean canQuery(){return isHidAvailable();}
            @Override public boolean canControl(){return canControlHid();}
            @Override public void changed(){hidUpdated();}
        },Math.max(0,Math.min(65535,prefs.getInt("hid_token_high_water",0))));
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Ring connection", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Keeps your ring connected for text and button actions");
        NotificationManager manager=getSystemService(NotificationManager.class);
        manager.createNotificationChannel(channel);
        NotificationChannel warning=new NotificationChannel(BATTERY_CHANNEL,"Ring battery warning",NotificationManager.IMPORTANCE_HIGH);
        warning.setDescription("Warns when your ring has 15% battery or less");
        manager.createNotificationChannel(warning);
        notificationWake=getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"ORBIT:NotificationLED");
        notificationWake.setReferenceCounted(false);
        IntentFilter filter=new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED);
        if(Build.VERSION.SDK_INT>=33)registerReceiver(bluetoothState,filter,Context.RECEIVER_EXPORTED); else registerReceiver(bluetoothState,filter);
    }
    @Override public IBinder onBind(Intent intent) { return binder; }
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && "DISCONNECT".equals(intent.getAction())) { disconnect(); return START_NOT_STICKY; }
        boolean manual=intent!=null && "CONNECT".equals(intent.getAction());
        if(!manual && (!autoConnectEnabled() || autoConnectPaused())){stopSelf();return START_NOT_STICKY;}
        if (!canConnect()) { status = "Allow Nearby devices to connect"; changed(); stopSelf(); return START_NOT_STICKY; }
        if(manual)prefs.edit().putBoolean("manual_disconnect",false).putBoolean("hid_handoff",false).apply();
        try { startForeground(NOTICE, notification()); }
        catch(RuntimeException error){status="Open PWNRing to resume connection";changed();stopSelf();return START_NOT_STICKY;}
        if(!desired || (!ready && gatt==null)){desired=true;retries=0;beginConnect();}
        return autoConnectEnabled()?START_STICKY:START_NOT_STICKY;
    }
    public void connect() {
        if (!canConnect()) { status = "Allow Nearby devices to connect"; changed(); return; }
        try { startForegroundService(new Intent(this, RingService.class).setAction("CONNECT")); }
        catch (RuntimeException error) { status = "Open the app to connect"; changed(); }
    }
    private boolean canConnect() { return Build.VERSION.SDK_INT < 31 || checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED; }
    private void beginConnect() {
        if (!desired || !canConnect()) return;
        disconnecting=false; closeLink();
        BluetoothManager manager = getSystemService(BluetoothManager.class);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null || !adapter.isEnabled()) { status = "Waiting for Bluetooth"; changed(); return; }
        status = "Connecting to your ring…"; changed();
        try {
            gatt = adapter.getRemoteDevice(Protocol.ADDRESS).connectGatt(this, false, callback, BluetoothDevice.TRANSPORT_LE);
            connectTimeout = () -> fail("Ring unavailable. Close QRing and try again.", true);
            handler.postDelayed(connectTimeout, 25000);
        } catch (SecurityException error) { fail("Allow Nearby devices to connect",false); }
        catch (RuntimeException error) { fail("Could not open the ring connection", true); }
    }
    public void disconnect() {
        prefs.edit().putBoolean("manual_disconnect",true).apply();
        if(hidTrafficPaused){disconnectNow(0);return;}
        if(ready&&!disconnecting&&taps!=null&&(taps.isBusy()||taps.hasRecovery()||(taps.isReady()&&(taps.getMode()!=0||taps.getRate()==0x74)))){
            if(!tapDisconnectAfter)tapStopAttempted=false;tapDisconnectAfter=true;status="Stopping gestures…";tapUpdated();return;
        }
        disconnectNow(0);
    }
    private void disconnectNow(int releaseMode) {
        tapDisconnectAfter=false;releaseButtonMode=releaseMode;
        prefs.edit().putBoolean("manual_disconnect",true).apply();
        desired = false; streamToken++; ledToken++; indicatorStyle=0; scrolling = paused = false;
        if(disconnecting)return;
        disconnecting=true;cancelNotificationBlink();
        if(singleTap!=null)handler.removeCallbacks(singleTap); firstTap=0;
        if(batteryPoll!=null)handler.removeCallbacks(batteryPoll);
        if(connectTimeout!=null)handler.removeCallbacks(connectTimeout);
        if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
        queue.clear();
        if(ready && !hidTrafficPaused && hasExclusiveButtonControls()) {
            status="Disconnecting…"; changed();
            disconnectTimeout=()->finishDisconnect();
            handler.postDelayed(disconnectTimeout,1500);
            send(Protocol.buttonMode(releaseButtonMode),null);
        } else finishDisconnect();
    }
    private void finishDisconnect() {
        handler.removeCallbacksAndMessages(null); closeLink(); disconnecting=false;
        status = "Disconnected"; changed(); stopForeground(STOP_FOREGROUND_REMOVE); stopSelf();
    }
    private void closeLink() {
        cancelNotificationBlink();manualLedActive=false;
        streamToken++; ledToken++; indicatorStyle=0; ledBlankActive=false; scrolling=paused=notificationStream=false;
        manualText="";manualScroll=manualPaused=false;manualPosition=0;requestedDisplay="     ";
        if(singleTap!=null)handler.removeCallbacks(singleTap); firstTap=0;
        if(reconnect!=null)handler.removeCallbacks(reconnect);
        if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
        if(disconnectTimeout!=null)handler.removeCallbacks(disconnectTimeout);
        if(tapPoll!=null)handler.removeCallbacks(tapPoll);tapPoll=null;
        buttonMode=pendingButtonMode=-1;
        ready = false; hardwareVerified=false; capabilities = gestures = 0; queue.clear(); active = null;
        if(hid!=null)hid.setConnected(false);hidHandoffRequested=false;
        tapDisconnectAfter=tapStopAttempted=false;releaseButtonMode=0;if(taps!=null)taps.setConnected(false);
        if (opTimeout != null) handler.removeCallbacks(opTimeout);
        if (connectTimeout != null) handler.removeCallbacks(connectTimeout);
        if (batteryPoll != null) handler.removeCallbacks(batteryPoll);
        BluetoothGatt old = gatt; gatt = null; write = notify = null;
        if (old != null) { try { old.disconnect(); } catch (RuntimeException ignored) {} old.close(); }
    }
    private void fail(String message, boolean retry) {
        if(disconnecting){finishDisconnect();return;}
        if(tapDisconnectAfter&&taps!=null&&taps.hasRecovery()){
            prefs.edit().putBoolean("manual_disconnect",false).apply();tapDisconnectAfter=false;
            lastEvent="Gesture recovery needs a new connection";
        }
        streamToken++; scrolling = paused = false; closeLink(); status = message; changed();
        if (retry && desired && autoConnectEnabled() && !autoConnectPaused()) {
            int delay=Protocol.reconnectDelayMs(retries);retries=Math.min(5,retries+1);
            reconnect=()->{if(desired && !ready && gatt==null)beginConnect();};
            handler.postDelayed(reconnect,delay);
        } else { desired=false;stopForeground(STOP_FOREGROUND_REMOVE);stopSelf(); }
    }
    private BluetoothGattCharacteristic find(UUID id) {
        for (BluetoothGattService service : gatt.getServices()) {
            BluetoothGattCharacteristic c = service.getCharacteristic(id); if (c != null) return c;
        }
        return null;
    }
    private void read(BluetoothGattCharacteristic c, Consumer<byte[]> success) {
        if (c == null) { fail("Ring information is unavailable", false); return; }
        Op op = new Op(); op.characteristic = c; op.success = success; enqueue(op);
    }
    private void send(byte[] value, Runnable success) {
        if (!ready || write == null || !Protocol.valid(value) || (hidTrafficPaused && !hidFrame(value))) return;
        Op op = new Op(); op.kind = 1; op.characteristic = write; op.value = value.clone();
        op.success = ignored -> { if (success != null) success.run(); }; enqueue(op);
    }
    private void enqueue(Op op) {
        if (gatt == null) return;
        if (queue.size() > 16) { lastEvent = "Ring is busy. Try again shortly."; changed(); return; }
        queue.add(op); pump();
    }
    private void pump() {
        if (active != null || queue.isEmpty() || gatt == null) return;
        active = queue.remove(); boolean accepted = false;
        try {
            if (active.kind == 0) accepted = gatt.readCharacteristic(active.characteristic);
            else if (active.kind == 1) {
                if (Build.VERSION.SDK_INT >= 33) accepted = gatt.writeCharacteristic(active.characteristic, active.value, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT) == BluetoothStatusCodes.SUCCESS;
                else { active.characteristic.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT); active.characteristic.setValue(active.value); accepted = gatt.writeCharacteristic(active.characteristic); }
            } else {
                if (Build.VERSION.SDK_INT >= 33) accepted = gatt.writeDescriptor(active.descriptor, active.value) == BluetoothStatusCodes.SUCCESS;
                else { active.descriptor.setValue(active.value); accepted = gatt.writeDescriptor(active.descriptor); }
            }
        } catch (RuntimeException ignored) {}
        if (!accepted) { fail("Bluetooth could not send the request", true); return; }
        opTimeout = () -> fail("Ring stopped responding", true); handler.postDelayed(opTimeout, 8000);
    }
    private void complete(int kind, UUID id, int result, byte[] value) {
        if (active == null || active.kind != kind) return;
        UUID expected = kind == 2 ? active.descriptor.getUuid() : active.characteristic.getUuid();
        if (!expected.equals(id)) return;
        handler.removeCallbacks(opTimeout);
        Op done = active; active = null;
        if (result != BluetoothGatt.GATT_SUCCESS) { fail("Ring rejected a Bluetooth request", true); return; }
        if (done.success != null) done.success.accept(value);
        pump();
    }
    private final BluetoothGattCallback callback = new BluetoothGattCallback() {
        @Override public void onConnectionStateChange(BluetoothGatt link, int result, int state) {
            handler.post(() -> {
                if (link != gatt) return;
                if (result == BluetoothGatt.GATT_SUCCESS && state == BluetoothProfile.STATE_CONNECTED) {
                    status = "Checking your ring…"; changed();
                    if (!link.discoverServices()) fail("Could not read ring services", true);
                } else if (state == BluetoothProfile.STATE_DISCONNECTED || result != BluetoothGatt.GATT_SUCCESS) fail("Ring disconnected", true);
            });
        }
        @Override public void onServicesDiscovered(BluetoothGatt link, int result) {
            handler.post(() -> {
                if (link != gatt) return;
                if (result != BluetoothGatt.GATT_SUCCESS) { fail("Could not read ring services", true); return; }
                write = find(Protocol.WRITE); notify = find(Protocol.NOTIFY);
                if (write == null || notify == null || (write.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE) == 0 || (notify.getProperties() & BluetoothGattCharacteristic.PROPERTY_NOTIFY) == 0) { fail("This ring does not expose the expected controls", false); return; }
                read(find(Protocol.HARDWARE_ID), hw -> {
                    if (!Protocol.HARDWARE.equals(ascii(hw))) { fail("This ring hardware is not supported", false); return; }
                    hardwareVerified=true;
                    read(find(Protocol.FIRMWARE_ID), fw -> {
                        firmware = ascii(fw);
                        if (!Protocol.supportedDevice(ascii(hw),firmware)) { fail("Unsupported firmware; custom controls are disabled", false); return; }
                        BluetoothGattDescriptor descriptor = notify.getDescriptor(Protocol.CCCD);
                        if (descriptor == null || !gatt.setCharacteristicNotification(notify, true)) { fail("Ring notifications are unavailable", false); return; }
                        Op op = new Op(); op.kind = 2; op.descriptor = descriptor; op.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE;
                        op.success = ignored -> connected(); enqueue(op);
                    });
                });
            });
        }
        @Override public void onCharacteristicRead(BluetoothGatt link, BluetoothGattCharacteristic c, int status) { readDone(link, c, status, c.getValue()); }
        @Override public void onCharacteristicRead(BluetoothGatt link, BluetoothGattCharacteristic c, byte[] value, int status) { readDone(link, c, status, value); }
        private void readDone(BluetoothGatt link, BluetoothGattCharacteristic c, int status, byte[] value) {
            byte[] copy = value == null ? new byte[0] : value.clone(); handler.post(() -> { if (link == gatt) complete(0, c.getUuid(), status, copy); });
        }
        @Override public void onCharacteristicWrite(BluetoothGatt link, BluetoothGattCharacteristic c, int status) { handler.post(() -> { if (link == gatt) complete(1, c.getUuid(), status, null); }); }
        @Override public void onDescriptorWrite(BluetoothGatt link, BluetoothGattDescriptor d, int status) { handler.post(() -> { if (link == gatt) complete(2, d.getUuid(), status, null); }); }
        @Override public void onCharacteristicChanged(BluetoothGatt link, BluetoothGattCharacteristic c) { received(link, c, c.getValue()); }
        @Override public void onCharacteristicChanged(BluetoothGatt link, BluetoothGattCharacteristic c, byte[] value) { received(link, c, value); }
        private void received(BluetoothGatt link, BluetoothGattCharacteristic c, byte[] value) {
            if (!Protocol.NOTIFY.equals(c.getUuid()) || value == null) return;
            byte[] copy = value.clone(); handler.post(() -> { if (link == gatt) onFrame(copy); });
        }
    };
    private void connected() {
        ready = true; retries = 0; status = "Connected"; handler.removeCallbacks(connectTimeout);
        hidTrafficPaused=Protocol.hidFirmware(firmware);
        hid.setConnected(Protocol.hidFirmware(firmware));
        taps.setConnected(!hidTrafficPaused);
        BluetoothGattCharacteristic name=find(Protocol.DEVICE_NAME);
        if(name!=null && (name.getProperties()&BluetoothGattCharacteristic.PROPERTY_READ)!=0)read(name,value->{deviceName=ascii(value);changed();});
        if(hidTrafficPaused){hid.refresh();changed();return;}
        startNormalControls();
    }
    private void startNormalControls(){
        if(!ready || hidTrafficPaused)return;
        taps.setConnected(!Protocol.hidFirmware(firmware));
        send(Protocol.frame(3), null);
        if (Protocol.controlsFirmware(firmware)) send(Protocol.frame(0x72, 0xf0, 1), null);
        batteryPoll = new Runnable() { public void run() { if (ready) { send(Protocol.frame(3), null); handler.postDelayed(this, 60000); } } };
        handler.postDelayed(batteryPoll, 60000); if(!tapRecoveryInvalid&&!Protocol.hidFirmware(firmware))taps.refresh();changed();
    }
    private void onFrame(byte[] b) {
        if (!Protocol.valid(b)) return;
        if(hid!=null && hid.onFrame(b))return;
        if(hidTrafficPaused)return;
        if(taps!=null&&taps.onFrame(b))return;
        int cmd = b[0] & 255;
        if (cmd == 3 && (b[1] & 255) <= 100) { battery = b[1] & 255; checkBatteryWarning(); changed(); }
        else if (cmd == 0x72 && (b[1] & 255) == 0xf2) {
            int action = b[2] & 255, result = b[3] & 255;
            if (action == 1 && result == 0 && b[4] == 1 && Protocol.controlsFirmware(firmware)) { capabilities = b[5] & 31; gestures = b[6] & 7; syncButtonMode(); NotificationBridge.syncIndicators(); changed(); }
            else if(action==4 && hasExclusiveButtonControls()) {
                int mode=b[7]&255;
                if(disconnecting){
                    if(result==0&&mode==releaseButtonMode)finishDisconnect();
                    else if(releaseButtonMode==3){
                        if(disconnectTimeout!=null)handler.removeCallbacks(disconnectTimeout);
                        disconnecting=false;releaseButtonMode=0;desired=true;prefs.edit().putBoolean("manual_disconnect",false).apply();
                        lastEvent="Ring did not confirm laptop mode";status="Connected";syncButtonMode();changed();
                    }
                    return;
                }
                if(result!=0 || mode!=pendingButtonMode){fail("Ring rejected the button mode",false);return;}
                if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
                buttonMode=mode; pendingButtonMode=-1; syncButtonMode(); changed();
            }
            else if (action == 2 || action == 3) { lastEvent = result == 0 ? "LED action sent" : result == 1 ? "Ring is busy. Try again shortly." : "LED action is unavailable"; changed(); }
        } else if (cmd == 0x72 && (b[1] & 255) == 0xf1 && b[2] == 1 && hasButtonControls() && !buttonLocked() && !disconnecting) {
            int event = b[3] & 255;
            if (event == 1 && (gestures & 1) != 0) press();
            else if (event == 3 && (gestures & 4) != 0) { if (singleTap != null) handler.removeCallbacks(singleTap); firstTap = 0; button("hold"); }
        }
    }
    private void press() {
        long now = SystemClock.elapsedRealtime();
        if (firstTap != 0 && now - firstTap <= 420) { handler.removeCallbacks(singleTap); firstTap = 0; button("double"); }
        else { firstTap = now; singleTap = () -> { firstTap = 0; button("single"); }; handler.postDelayed(singleTap, 420); }
    }
    private void button(String gesture) {
        if(hidTrafficPaused || buttonLocked() || disconnecting || tapDisconnectAfter)return;
        lastButton = "hold".equals(gesture) ? "Hold" : "double".equals(gesture) ? "Double press" : "Press";
        String action = getButtonAction(gesture);
        switch (action) {
            case "speed": { int[] speeds = {650,250,100,0}; int next = 0; for (int i=0;i<speeds.length;i++) if (speeds[i]==getPauseMs()) next=(i+1)%speeds.length; setPauseMs(speeds[next]); break; }
            case "pause": sendMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE,"Media play/pause sent"); break;
            case "next": sendMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT,"Next track sent"); break;
            case "gesture":
                if(isTapReady()&&!isTapBusy())applyTapMode(getTapMode()==0?2:0,getTapThreshold());
                else{refreshTapInfo();lastEvent="Check gesture settings, then try again";}
                break;
            case "preset": sendText(prefs.getString("preset", "HELLO FROM YOUR RING"), true); break;
            case "battery": temporary("BAT" + (battery < 0 ? "--" : battery), false); break;
            case "clock": temporary(new SimpleDateFormat("HH mm", Locale.ROOT).format(new Date()), false); break;
            case "notification": temporary(Protocol.notificationShortcut(redAlertLabel,greenAlertLabel,lastNotification), true); break;
            case "red": blinkLed("red",1,3); break;
            case "green": blinkLed("green",1,3); break;
            default: lastEvent = "Button action: none";
        }
        changed();
    }
    private void sendMediaKey(int keyCode,String success) {
        try {
            AudioManager audio=getSystemService(AudioManager.class);
            if(audio==null){lastEvent="Media controls unavailable";return;}
            audio.dispatchMediaKeyEvent(new KeyEvent(KeyEvent.ACTION_DOWN,keyCode));
            audio.dispatchMediaKeyEvent(new KeyEvent(KeyEvent.ACTION_UP,keyCode));
            lastEvent=success;
        } catch(RuntimeException error){lastEvent="Android could not control media";}
    }
    public void sendText(String value, boolean scroll) {
        String normalized = Protocol.normalize(value);
        if (normalized.isEmpty()) { lastEvent = "Enter a message first"; changed(); return; }
        if (!normalControlsAvailable()) { lastEvent = hidTrafficPaused?"Exit keyboard mode and refresh status to use text":"Connect your ring first"; changed(); return; }
        manualText = normalized; manualScroll = scroll; manualPaused=false; manualPosition=0; notificationStream = false;
        startText(normalized, scroll, false, 0); lastEvent = scroll ? "Scrolling your message" : "Text sent"; changed();
    }
    private void startText(String value, boolean scroll, boolean pauseState, int startPosition) {
        streamToken++; paused = pauseState; currentText = Protocol.normalize(value);
        scrolling = scroll; windows = scroll ? Protocol.windows(currentText) : Collections.singletonList(pad(currentText));
        position=startPosition % windows.size();
        if(!paused)nextFrame(streamToken);
    }
    private void nextFrame(int token) {
        if (token != streamToken || !ready || hidTrafficPaused || paused || windows.isEmpty()) return;
        String text = windows.get(position % windows.size());
        boolean hidden=ledBlankActive;
        sendDisplay(text, () -> {
            if (token != streamToken) return;
            if(!hidden)position++;
            if (scrolling) {
                if (notificationStream && position >= windows.size()) { notificationStream = false; restoreManual(); return; }
                handler.postDelayed(() -> nextFrame(token), getPauseMs());
            } else if (notificationStream) handler.postDelayed(() -> { if (token == streamToken) restoreManual(); }, 4000);
        });
    }
    private static String pad(String text) { String s = text.substring(0, Math.min(5,text.length())); while(s.length()<5)s+=" "; return s; }
    public void stopText() { streamToken++; scrolling = paused = notificationStream = false; manualText = ""; lastEvent = "Text stopped"; changed(); }
    private void temporary(String text, boolean scroll) {
        if(!ready || hidTrafficPaused)return;
        if(!notificationStream){manualPaused=paused;manualPosition=position;manualPreview=preview;}
        notificationStream=true;startText(text,scroll,false,0);
    }
    private void restoreManual() {
        notificationStream=false;
        if(!manualText.isEmpty()&&ready){
            startText(manualText,manualScroll,manualPaused,manualPosition);
            if(manualPaused)sendDisplay(manualPreview,null);
        } else { streamToken++;scrolling=false; }
        changed();
    }
    void forwardNotification(String text) { if (normalControlsAvailable() && notificationsEnabled()) { lastNotification = Protocol.normalize(text); temporary(lastNotification,true); lastEvent = "Notification sent to ring"; changed(); } }
    public void setPauseMs(int ms) { prefs.edit().putInt("pause",Math.max(0,Math.min(1000,ms))).apply(); lastEvent = getPauseMs()==0 ? "Speed: fastest" : String.format(Locale.ROOT,"Speed: %.2f s",getPauseMs()/1000f); changed(); }
    public boolean notificationAppOnly(){return prefs.getBoolean("notification_app_only",false);}
    public void setNotificationAppOnly(boolean value){prefs.edit().putBoolean("notification_app_only",value).apply();changed();}
    public void setNotificationsEnabled(boolean value) { prefs.edit().putBoolean("notifications",value).apply(); changed(); }
    public boolean autoConnectEnabled(){return prefs.getBoolean("auto_connect",true);}
    public boolean autoConnectPaused(){return prefs.getBoolean("manual_disconnect",false)||prefs.getBoolean("hid_handoff",false);}
    public boolean shouldStartAutomatically(){return autoConnectEnabled() && !autoConnectPaused() && !desired && !disconnecting;}
    public void setAutoConnectEnabled(boolean value){
        prefs.edit().putBoolean("auto_connect",value).putBoolean("manual_disconnect",false).apply();
        if(!value && !ready)disconnect();
        else if(value && ready)connect();
        changed();
    }
    private void checkBatteryWarning(){
        NotificationManager manager=getSystemService(NotificationManager.class);
        boolean alerted=prefs.getBoolean("low_battery_alerted",false);
        if(battery>15){
            if(alerted){prefs.edit().putBoolean("low_battery_alerted",false).apply();manager.cancel(LOW_BATTERY_NOTICE);}
        } else if(Protocol.lowBattery(battery) && !alerted && manager.areNotificationsEnabled() && manager.getNotificationChannel(BATTERY_CHANNEL).getImportance()!=NotificationManager.IMPORTANCE_NONE){
            PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
            Notification warning=new Notification.Builder(this,BATTERY_CHANNEL).setSmallIcon(com.bako.ringlab.R.drawable.ic_ring).setContentTitle("Ring battery low").setContentText(Protocol.NAME+" has "+battery+"% battery left. Charge your ring.").setContentIntent(open).setAutoCancel(true).build();
            try { manager.notify(LOW_BATTERY_NOTICE,warning);prefs.edit().putBoolean("low_battery_alerted",true).apply(); }
            catch(SecurityException ignored) { /* The battery warning remains visible in ORBIT. */ }
        }
    }
    public boolean buttonLocked(){return prefs.getBoolean("button_locked",false);}
    public boolean hasExclusiveButtonControls(){return ready&&!hidTrafficPaused&&(capabilities&8)!=0;}
    public boolean isButtonModeApplied(){
        if(!hasExclusiveButtonControls()||pendingButtonMode>=0)return false;
        if(taps!=null&&taps.isBusy()&&!buttonLocked())return buttonMode==1||buttonMode==3;
        return buttonMode==desiredButtonMode();
    }
    public boolean isGestureButtonMode(){return ready&&buttonMode==3;}
    public boolean hasStandaloneControls(){return ready&&(capabilities&16)!=0&&Protocol.standaloneFirmware(firmware)&&taps!=null&&taps.getWho()==0x44;}
    private int desiredButtonMode(){return buttonLocked()?2:hasStandaloneControls()&&getTapMode()==2&&taps.getRate()==0x74?3:1;}
    public void setButtonLocked(boolean value){
        if(!hasExclusiveButtonControls())return;
        prefs.edit().putBoolean("button_locked",value).apply();tapStopAttempted=false;
        if(singleTap!=null)handler.removeCallbacks(singleTap); firstTap=0;
        syncButtonMode(); tapUpdated();
    }
    // shortcut: a crashed app sharing an OS HID link retains its mode until the real link disconnects.
    private void syncButtonMode(){
        if(hidTrafficPaused || !desired || disconnecting || !hasExclusiveButtonControls() || pendingButtonMode>=0)return;
        if(buttonMode>=0&&!buttonLocked()&&taps!=null&&taps.isBusy())return;
        final int mode=desiredButtonMode();
        if(buttonMode==mode)return;
        pendingButtonMode=mode;
        send(Protocol.buttonMode(mode),()->{
            if(pendingButtonMode!=mode)return;
            buttonControlTimeout=()->fail("Ring did not confirm the button mode",false);
            handler.postDelayed(buttonControlTimeout,4000);
        });
    }
    public void setButtonAction(String gesture,String action) {
        if (!Arrays.asList("single","double","hold").contains(gesture) || !Arrays.asList("speed","pause","next","gesture","preset","battery","clock","notification","red","green","none").contains(action)) return;
        prefs.edit().putString("button_"+gesture,action).apply(); changed();
    }
    public boolean isTapReady(){return ready&&!hidTrafficPaused&&!Protocol.hidFirmware(firmware)&&!tapRecoveryInvalid&&taps!=null&&taps.isReady();}
    public boolean isTapBusy(){return taps!=null&&taps.isBusy();}
    public boolean supportsTapGestures(){return !Protocol.hidFirmware(firmware)&&taps!=null&&taps.isSupported();}
    public int getTapMode(){return taps==null?0:taps.getMode();}
    public int getTapThreshold(){return taps==null?1:taps.getThreshold();}
    public String getTapStatus(){return Protocol.hidFirmware(firmware)?"Gesture scrolling was replaced by the keyboard profile":tapRecoveryInvalid?"Saved gesture recovery needs review":taps==null?"Connect to check gestures":taps.getStatus();}
    public void refreshTapInfo(){
        if(!normalControlsAvailable()||Protocol.hidFirmware(firmware)||tapRecoveryInvalid||tapDisconnectAfter||taps.isBusy())return;
        tapStopAttempted=false;
        if(taps.hasRecovery()){taps.setConnected(false);taps.setConnected(true);}
        taps.refresh();
    }
    public void applyTapMode(int mode,int threshold){
        if(!normalControlsAvailable()||Protocol.hidFirmware(firmware)||tapDisconnectAfter||tapRecoveryInvalid)return;
        if(mode!=0&&buttonLocked()){lastEvent="Unlock the ring button to enable gestures";changed();return;}
        if(gatt!=null)try{gatt.requestConnectionPriority(mode==0?BluetoothGatt.CONNECTION_PRIORITY_BALANCED:BluetoothGatt.CONNECTION_PRIORITY_HIGH);}catch(RuntimeException ignored){}
        tapStopAttempted=mode==0;taps.apply(mode,threshold);
    }
    public boolean canHandoffToLaptop(){return isTapReady()&&!isTapBusy()&&!buttonLocked()&&getTapMode()==2&&taps.getRate()==0x74&&hasStandaloneControls()&&buttonMode==3&&pendingButtonMode<0;}
    public void handoffToLaptop(){
        if(!canHandoffToLaptop()){lastEvent="Laptop handoff needs Video mode and the standalone ring update";changed();return;}
        lastEvent="Disconnect "+Protocol.NAME+" in Bluetooth settings, then connect it on your laptop.";disconnectNow(3);
    }
    private void tapUpdated(){
        if(ready&&!hidTrafficPaused&&!disconnecting&&taps!=null&&!taps.isBusy()){
            boolean active=taps.isReady()&&(taps.getMode()!=0||taps.getRate()==0x74);
            if((tapDisconnectAfter||buttonLocked())&&active&&!tapStopAttempted){tapStopAttempted=true;taps.apply(0,taps.getThreshold());return;}
            if((tapDisconnectAfter||buttonLocked())&&active)lastEvent="Gestures remain active. Refresh to retry stopping them.";
            if(tapDisconnectAfter){
                if(taps.hasRecovery()||!taps.isReady()||active){
                    tapDisconnectAfter=false;prefs.edit().putBoolean("manual_disconnect",false).apply();status="Connected";
                    lastEvent="Gesture stop is unconfirmed. Refresh in Gestures before disconnecting.";
                }else{tapStopAttempted=false;disconnectNow(0);return;}
            }
            if(!active&&!taps.hasRecovery())tapStopAttempted=false;
            syncButtonMode();
        }
        updateTapPoll();changed();
    }
    private void updateTapPoll(){
        boolean active=ready&&!hidTrafficPaused&&!disconnecting&&!tapDisconnectAfter&&taps!=null&&taps.getMode()!=0&&taps.getWho()==0x44;
        if(!active){if(tapPoll!=null)handler.removeCallbacks(tapPoll);tapPoll=null;return;}
        if(tapPoll!=null)return;
        tapPoll=()->{tapPoll=null;if(ready&&!disconnecting&&!tapDisconnectAfter&&!taps.isBusy())taps.refresh();};
        handler.postDelayed(tapPoll,3000);
    }
    public void setPreset(String value) { String text=Protocol.normalize(value); if(!text.isEmpty()) prefs.edit().putString("preset",text).apply(); lastEvent="Preset saved"; changed(); }
    private static boolean hidFrame(byte[] frame){return frame!=null && frame.length==16 && frame[0]==0x72 && frame[1]==(byte)0xf3;}
    public boolean normalControlsAvailable(){return isReady() && !hidTrafficPaused;}
    public boolean isHidAvailable(){return isReady() && hardwareVerified && Protocol.hidFirmware(firmware);}
    public boolean canControlHid(){return isHidAvailable() && hid!=null && hid.isStatusKnown() && Protocol.authenticatedHidOwner(hid.getRole(),hid.getSecurityLevel());}
    public HidTransfer getHidTransfer(){return hid;}
    public boolean isHidHandoff(){return prefs.getBoolean("hid_handoff",false);}
    private boolean prepareHidOperation(){
        if(!isHidAvailable() || hid.isBusy())return false;
        if(!hidTrafficPaused && (taps.isBusy() || pendingButtonMode>=0)){
            lastEvent="Wait for the current ring settings to finish, then try again";changed();return false;
        }
        pauseHidTraffic();return true;
    }
    private void pauseHidTraffic(){
        hidTrafficPaused=true;streamToken++;ledToken++;scrolling=paused=notificationStream=false;
        manualLedActive=false;indicatorStyle=0;cancelNotificationBlink();
        if(singleTap!=null)handler.removeCallbacks(singleTap);firstTap=0;
        if(tapPoll!=null)handler.removeCallbacks(tapPoll);tapPoll=null;
        if(batteryPoll!=null)handler.removeCallbacks(batteryPoll);
        if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
        pendingButtonMode=buttonMode=-1;
        queue.removeIf(op->op.kind==1 && !hidFrame(op.value));
        taps.setConnected(false);
    }
    public String pairHidPhone(){
        if(!canConnect() || hid.isBusy())return "Allow Nearby devices permission and wait for any current transfer";
        try{
            BluetoothAdapter adapter=getSystemService(BluetoothManager.class).getAdapter();
            if(adapter==null || !adapter.isEnabled())return "Turn Bluetooth on first";
            BluetoothDevice device=adapter.getRemoteDevice(Protocol.ADDRESS);
            if(device.getBondState()==BluetoothDevice.BOND_BONDING)return "Android pairing is already in progress";
            if(device.getBondState()==BluetoothDevice.BOND_BONDED)return "Already paired. Refresh keyboard status; if authentication fails, forget this ring in Bluetooth settings and pair again";
            desired=false;prefs.edit().putBoolean("manual_disconnect",true).apply();
            if(!ready)closeLink();
            return device.createBond()?"Complete Android pairing using the six digits shown on the ring":"Android could not start pairing. Hold the ring button to reopen pairing and try again";
        }catch(SecurityException error){return "Allow Nearby devices permission to pair this phone";}
    }
    public void refreshHid(){if(prepareHidOperation())hid.refresh();}
    public void requestHidOwnerClaim(){if(prepareHidOperation())hid.requestOwnerClaim();}
    public void uploadHid(HidScript.Compiled profile){if(prepareHidOperation())hid.upload(profile);}
    public void enterHid(int target){
        if(!prepareHidOperation())return;
        hidHandoffRequested=false;
        if(hid.enter(target))hidHandoffRequested=target==HidTransfer.SEPARATE_HOST;
    }
    public void cancelHid(){
        if(!canControlHid())return;
        pauseHidTraffic();queue.removeIf(op->op.kind==1 && hidFrame(op.value));hidHandoffRequested=false;hid.cancelExecution();
    }
    public void exitHid(){if(prepareHidOperation()){hidHandoffRequested=false;hid.exitMode();}}
    private void hidUpdated(){
        if(hid==null)return;
        if(!hid.isBusy()){
            // A timed-out request must never be transmitted later from the queue.
            queue.removeIf(op->op.kind==1 && hidFrame(op.value));
            if(hid.isStatusKnown()){
                if((hid.getFlags()&HidTransfer.HID_MODE)!=0){
                    hidTrafficPaused=true;
                    if(hidHandoffRequested && hid.getCompletedOperation()==HidTransfer.ENTER){
                        hidHandoffRequested=false;
                        prefs.edit().putBoolean("hid_handoff",true).putBoolean("manual_disconnect",true).apply();
                        lastEvent="Keyboard mode confirmed. Disconnect this ring in Android Bluetooth settings, tap the ring button to open pairing, then pair the target host. Hold the ring button to return to normal mode. PWNRing auto-connect is paused.";
                        // Close only after the matching ENTER ACK; no legacy button release.
                        handler.post(()->disconnectNow(0));
                    }
                }else if(canControlHid() && hidTrafficPaused){
                    hidTrafficPaused=false;startNormalControls();NotificationBridge.syncIndicators();
                }
            }else hidHandoffRequested=false;
        }
        changed();
    }
    private void sendDisplay(String text,Runnable done) {
        requestedDisplay=ledBlankActive?"     ":text;
        writeDisplay(requestedDisplay,done);
    }
    private void writeDisplay(String output,Runnable done) {
        int style=indicatorStyle;
        if(!manualLedActive && notificationBlinking) {
            int color=Protocol.notificationSelector(unreadMessages>0,redAlerts>0,(int)(SystemClock.elapsedRealtime()/500));
            int red=prefs.getInt("red_style",2);style=color==2?red:color==1?(red==1?2:1):0;
        }
        byte[] frame = (capabilities & 4) != 0 ? Protocol.text(output,style) : Protocol.text(output);
        send(frame, () -> { boolean changedPreview=!preview.equals(output);preview=output;frameCount++;if(listener!=null && changedPreview)listener.onUpdate();if(done!=null)done.run(); });
    }
    public void blinkLed(String color,int pattern,int repeats) {
        if (!hasLedControls()) { lastEvent="External LED controls are not available on this firmware"; changed(); return; }
        if ((!"red".equals(color) && !"green".equals(color)) || pattern<1 || pattern>3 || repeats<1 || repeats>5) return;
        int red=prefs.getInt("red_style",2), style="red".equals(color)?red:(red==1?2:1);
        int delay=Math.max(pattern==2?600:pattern==3?150:300,getPauseMs()+120);
        manualLedActive=true;ledBlankActive=ledOnly();
        lastEvent="Blinking the "+color+" indicator"; changed();
        blinkStep(++ledToken,style,0,repeats*2,delay);
    }
    private void blinkStep(int token,int style,int step,int total,int delay) {
        if(token!=ledToken || !ready)return;
        if(step>=total){indicatorStyle=0;ledBlankActive=false;manualLedActive=false;updateNotificationBlink();lastEvent="LED pattern complete";changed();return;}
        indicatorStyle=(step&1)==0?style:0;
        Runnable next=()->handler.postDelayed(()->blinkStep(token,style,step+1,total,delay),delay);
        if(scrolling&&!paused)next.run(); else sendDisplay(preview,next);
    }
    public boolean notificationLedsEnabled(){return prefs.getBoolean("notification_leds",true);}
    public int getUnreadMessages(){return unreadMessages;}
    public int getRedAlerts(){return redAlerts;}
    public boolean isNotificationBlinking(){return notificationBlinking;}
    public void setNotificationLedsEnabled(boolean value){
        boolean wasEnabled=notificationLedsEnabled();prefs.edit().putBoolean("notification_leds",value).apply();
        if(value&&!wasEnabled){notificationWindow.restart(System.currentTimeMillis(),SystemClock.elapsedRealtime());saveNotificationWindow();}
        NotificationBridge.syncIndicators();updateNotificationBlink();changed();
    }
    void setUnreadIndicators(int green,int red,boolean connected,String greenLabel,String redLabel){
        setUnreadIndicators(green,red,connected,greenLabel,redLabel,null);
    }
    void setUnreadIndicators(int green,int red,boolean connected,String greenLabel,String redLabel,Set<String> pending){
        boolean stateChanged=unreadMessages!=green || redAlerts!=red || notificationAccessConnected!=connected || !greenAlertLabel.equals(greenLabel) || !redAlertLabel.equals(redLabel);
        unreadMessages=green;redAlerts=red;notificationAccessConnected=connected;
        greenAlertLabel=greenLabel;redAlertLabel=redLabel;
        if(connected&&pending!=null&&notificationWindow.update(pending,System.currentTimeMillis(),SystemClock.elapsedRealtime()))saveNotificationWindow();
        updateNotificationBlink();if(stateChanged)changed();
    }
    private void saveNotificationWindow(){prefs.edit().putStringSet("notification_led_keys",notificationWindow.keys()).putLong("notification_led_until",notificationWindow.untilWall()).apply();}
    public boolean notificationLightsExpired(){return (unreadMessages>0||redAlerts>0)&&!notificationWindow.active(SystemClock.elapsedRealtime());}
    private boolean shouldBlinkNotifications(){return hasLedControls() && notificationLedsEnabled() && notificationAccessConnected && (unreadMessages>0 || redAlerts>0) && notificationWindow.active(SystemClock.elapsedRealtime());}
    private String notificationDisplay(){return manualText.isEmpty() && !notificationStream?"     ":requestedDisplay;}
    private void cancelNotificationBlink(){
        if(notificationTick!=null)handler.removeCallbacks(notificationTick);
        notificationTick=null;notificationBlinking=notificationFramePending=false;
        if(notificationWake!=null && notificationWake.isHeld())notificationWake.release();
    }
    private void updateNotificationBlink(){
        if(!shouldBlinkNotifications()){
            boolean wasBlinking=notificationBlinking;cancelNotificationBlink();
            if(wasBlinking && hasLedControls() && !manualLedActive)writeDisplay(notificationDisplay(),null);
            return;
        }
        notificationBlinking=true;
        if(notificationTick!=null)return;
        notificationTick=new Runnable(){public void run(){
            if(notificationTick!=this)return;
            if(!shouldBlinkNotifications()){updateNotificationBlink();changed();return;}
            long now=SystemClock.elapsedRealtime();
            if(!notificationWake.isHeld() || now-notificationWakeRenewed>=30000){notificationWake.acquire(60000);notificationWakeRenewed=now;}
            if(!manualLedActive && !notificationFramePending && queue.size()<12){
                notificationFramePending=true;writeDisplay(notificationDisplay(),()->notificationFramePending=false);
            }
            handler.postDelayed(this,Math.min(500-SystemClock.elapsedRealtime()%500,notificationWindow.remaining(SystemClock.elapsedRealtime())));
        }};
        handler.post(notificationTick);
    }
    public boolean ledOnly(){return prefs.getBoolean("led_only",false);}
    public void setLedOnly(boolean value){prefs.edit().putBoolean("led_only",value).apply();changed();}
    public void ledsOff() { prefs.edit().putBoolean("notification_leds",false).apply();cancelNotificationBlink();ledToken++;indicatorStyle=0;manualLedActive=false;if(hasLedControls())sendDisplay(preview,null);ledBlankActive=false;lastEvent="External indicators off; notification lights paused";changed(); }
    public void setListener(Listener value) { listener=value; if(value!=null)value.onUpdate(); }
    public String getDeviceName(){return deviceName;} public String getStatus(){return status;} public String getFirmware(){return firmware;} public String getPreview(){return preview;}
    public String getLastButton(){return lastButton;} public String getLastEvent(){return lastEvent;} public int getBattery(){return battery;}
    public int getPauseMs(){return prefs.getInt("pause",100);} public int getGestureMask(){return gestures;}
    public boolean isReady(){return ready && !disconnecting;} public boolean isScrolling(){return scrolling;} public boolean isPaused(){return paused;}
    public boolean notificationsEnabled(){return prefs.getBoolean("notifications",false);} public boolean hasLedControls(){return normalControlsAvailable()&&(capabilities&4)!=0;}
    public boolean hasButtonControls(){return normalControlsAvailable()&&(capabilities&2)!=0;}
    public String getButtonAction(String gesture){return prefs.getString("button_"+gesture,"single".equals(gesture)?"speed":"double".equals(gesture)?"pause":"preset");}
    private void changed() {
        if(listener!=null)listener.onUpdate();
        if(desired)getSystemService(NotificationManager.class).notify(NOTICE,notification());
        try {
            JSONObject state=new JSONObject(); state.put("hidAvailable",isHidAvailable()).put("hidControl",canControlHid()).put("hidPaused",hidTrafficPaused).put("hidStatus",hid==null?"":hid.getStatus()).put("hidFlags",hid==null?0:hid.getFlags()).put("hidRole",hid==null?0:hid.getRole()).put("hidSecurity",hid==null?0:hid.getSecurityLevel()).put("hidHandoff",isHidHandoff()).put("processId",android.os.Process.myPid()).put("deviceName",deviceName).put("ready",ready).put("status",status).put("firmware",firmware).put("battery",battery).put("capabilities",capabilities).put("gestures",gestures).put("frames",frameCount).put("scrolling",scrolling).put("pauseMs",getPauseMs()).put("lastButton",lastButton).put("notifications",notificationsEnabled()).put("notificationAppOnly",notificationAppOnly()).put("ledOnly",ledOnly()).put("autoConnect",autoConnectEnabled()).put("autoConnectPaused",autoConnectPaused()).put("lowBattery",Protocol.lowBattery(battery)).put("notificationLeds",notificationLedsEnabled()).put("unreadMessages",unreadMessages).put("redAlerts",redAlerts).put("pendingAlertLabel",Protocol.notificationShortcut(redAlertLabel,greenAlertLabel,"")).put("notificationBlinking",notificationBlinking).put("notificationAccessConnected",notificationAccessConnected).put("buttonLocked",buttonLocked()).put("buttonMode",buttonMode).put("buttonModePending",pendingButtonMode).put("tapReady",isTapReady()).put("tapBusy",isTapBusy()).put("tapMode",getTapMode()).put("tapThreshold",getTapThreshold()).put("tapStatus",getTapStatus()).put("tapSensor",taps==null?-1:taps.getWho()).put("tapRate",taps==null?-1:taps.getRate()).put("tapIdleRate",taps==null?-1:taps.getIdleRate());
            try(FileOutputStream out=new FileOutputStream(new File(getFilesDir(),"state.json"))){out.write(state.toString().getBytes(StandardCharsets.UTF_8));}
        } catch(Exception ignored){}
    }
    private Notification notification() {
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,RingService.class).setAction("DISCONNECT"),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this,CHANNEL).setSmallIcon(com.bako.ringlab.R.drawable.ic_ring).setContentTitle("PWNRing").setContentText(status+(battery>=0?" · "+battery+"%":"")).setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null,"Disconnect",stop).build()).build();
    }
    private static String ascii(byte[] value){return new String(value,StandardCharsets.US_ASCII).replace("\u0000","");}
    @Override public void onDestroy(){desired=false;unregisterReceiver(bluetoothState);handler.removeCallbacksAndMessages(null);closeLink();if(running==this)running=null;listener=null;super.onDestroy();}
}
