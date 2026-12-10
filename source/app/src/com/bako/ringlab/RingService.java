package com.bako.ringlab;

import android.Manifest;
import android.app.*;
import android.bluetooth.*;
import android.bluetooth.le.*;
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
    private HidTransfer hid;
    private boolean hidTrafficPaused, hidHandoffRequested, ownerRecoveryPending, ownerClaimPending;
    private boolean hardwareVerified;
    private BluetoothGatt gatt;
    private BluetoothLeScanner hidReturnScanner;
    private ScanCallback hidReturnScan;
    private BluetoothGattCharacteristic write, notify;
    private Op active;
    private Runnable opTimeout, connectTimeout, batteryPoll, singleTap, buttonControlTimeout, disconnectTimeout, reconnect, notificationTick, ownerClaimTimeout, hidReturnTimeout, hidReturnFallback;
    private boolean desired, ready, scrolling, paused, notificationStream, ledBlankActive;
    private boolean accessoryOwner;
    private int accessoryNonce, accessoryRequest = -1;
    private int basBattery = -1, batteryMillivolts = -1;
    private boolean basReadSuppressed, voltageReadSuppressed, voltageReconnectRetried, identityRefreshAttempted;
    // These exact diagnostics expose battery telemetry without normal control authority.
    private static final String BAS_PERCENT_FIRMWARE = "RT11C_1.04.12_261130";
    private static final String BAS_VOLTAGE_FIRMWARE = "RT11C_1.04.13_261130";
    private static final String BENCH_CHARGER_DIAGNOSTIC = "RT11C_1.04.15_261130";
    private static final String BAS_BUS_DIAGNOSTIC = "RT11C_1.04.16_261130";
    private static final String BAS_ABORT_DIAGNOSTIC = "RT11C_1.04.17_261130";
    private static final String BAS_INDEX_DIAGNOSTIC = "RT11C_1.04.18_261130";
    private static final String BAS_PAD_DIAGNOSTIC = "RT11C_1.04.19_261130";
    private static final String BAS_WAKE_DIAGNOSTIC = "RT11C_1.04.20_261130";
    private static final String BAS_PRESTACK_DIAGNOSTIC = "RT11C_1.04.21_261130";
    private static final String BAS_HOLD_DIAGNOSTIC = "RT11C_1.04.22_261130";
    private static final String BAS_POLICY_DIAGNOSTIC = "RT11C_1.04.23_261130";
    private static final String BAS_POLICY24_DIAGNOSTIC = "RT11C_1.04.24_261130";
    private static final UUID BAS_VOLTAGE = UUID.fromString("95b97af5-5ace-4497-ae4e-edd3121b5410");
    private static final UUID BAS_VOLTAGE_SERVICE = UUID.fromString("6e400001-b5a3-f393-e0a9-e50e24dcca9e");
    private static final UUID BAS_SERVICE = UUID.fromString("0000180f-0000-1000-8000-00805f9b34fb");
    private static final UUID BAS_LEVEL = UUID.fromString("00002a19-0000-1000-8000-00805f9b34fb");
    private int battery = -1, batteryCharging = -1, capabilities, buttonEvents, retries, streamToken, frameCount;
    private String deviceName = "", status = "Disconnected", firmware = "", preview = "     ", lastButton = "No button event yet", lastEvent = "Ready when you are";
    private String currentText = "", lastNotificationApp = "", manualText = "", manualPreview = "     ", requestedDisplay = "     ";
    private Runnable bootTextOff;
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
            if(BluetoothDevice.ACTION_BOND_STATE_CHANGED.equals(intent.getAction()) && intent.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE,-1)==BluetoothDevice.BOND_BONDED){
                BluetoothDevice device=intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
                if(device!=null&&device.getAddress().equals(selectedRingAddress())&&ownerRecoveryPending){
                    lastEvent="Phone paired. Continuing owner recovery…";
                    if(ready)recoverOwnerAccess(); else if(desired&&gatt==null)beginConnect();
                    changed();
                }
            }
        }
    };
    private static final class Op {
        int kind; BluetoothGattCharacteristic characteristic; BluetoothGattDescriptor descriptor;
        byte[] value, hidRequest; Consumer<byte[]> success; boolean batteryRead, accessoryOwnerRequired, accessoryHandshake;
    }
    @Override public void onCreate() {
        super.onCreate(); running = this; prefs = getSharedPreferences("ringlab", MODE_PRIVATE);
        notificationWindow=new NotificationWindow(prefs.getStringSet("notification_led_keys",Collections.emptySet()),prefs.getLong("notification_led_until",0),System.currentTimeMillis(),SystemClock.elapsedRealtime());
        hid=new HidTransfer(new HidTransfer.Port(){
            @Override public void send(byte[] frame,Runnable accepted){
                int token=(frame[3]&255)|((frame[4]&255)<<8);
                if(!prefs.edit().putInt("hid_token_high_water",token).commit())throw new IllegalStateException("Could not persist HID token");
                sendHid(frame,accepted);
            }
            @Override public void schedule(Runnable action,long delay){handler.postDelayed(action,delay);}
            @Override public void cancel(Runnable action){handler.removeCallbacks(action);}
            @Override public boolean canQuery(){return isHidAvailable();}
            @Override public boolean canControl(){return canControlHid();}
            @Override public boolean canArm(){return isHidArmAvailable();}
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
        IntentFilter filter=new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED);filter.addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED);
        if(Build.VERSION.SDK_INT>=33)registerReceiver(bluetoothState,filter,Context.RECEIVER_EXPORTED); else registerReceiver(bluetoothState,filter);
    }
    @Override public IBinder onBind(Intent intent) { return binder; }
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && "DISCONNECT".equals(intent.getAction())) { disconnect(); return START_NOT_STICKY; }
        boolean manual=intent!=null && "CONNECT".equals(intent.getAction());
        if(!manual && (!autoConnectEnabled() || autoConnectPaused())){stopSelf();return START_NOT_STICKY;}
        if (selectedRingAddress().isEmpty()) { status = "Choose your ring in Setup first"; changed(); stopSelf(); return START_NOT_STICKY; }
        if (!canConnect()) { status = "Allow Nearby devices to connect"; changed(); stopSelf(); return START_NOT_STICKY; }
        if(manual)prefs.edit().putBoolean("manual_disconnect",false).putBoolean("hid_handoff",false).apply();
        try { startForeground(NOTICE, notification()); }
        catch(RuntimeException error){status="Open PWNRing to resume connection";changed();stopSelf();return START_NOT_STICKY;}
        if(!desired || (!ready && gatt==null)){
            if(manual)voltageReadSuppressed=voltageReconnectRetried=false;
            desired=true;retries=0;beginConnect();
        }
        return autoConnectEnabled()?START_STICKY:START_NOT_STICKY;
    }
    public void connect() {
        if(selectedRingAddress().isEmpty()){status="Choose your ring in Setup first";changed();return;}
        if (!canConnect()) { status = "Allow Nearby devices to connect"; changed(); return; }
        try { startForegroundService(new Intent(this, RingService.class).setAction("CONNECT")); }
        catch (RuntimeException error) { status = "Open the app to connect"; changed(); }
    }
    private boolean canConnect() { return Build.VERSION.SDK_INT < 31 || checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED; }
    private String selectedRingAddress(){return prefs.getString(Protocol.RING_ADDRESS_PREF,"");}
    private boolean systemHold;
    private void beginConnect() {
        if (!desired || !canConnect()) return;
        stopHidReturnScan();
        disconnecting=false; closeLink(); identityRefreshAttempted=false;
        BluetoothManager manager = getSystemService(BluetoothManager.class);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null || !adapter.isEnabled()) { status = "Waiting for Bluetooth"; changed(); return; }
        systemHold=!selectedRingAddress().isEmpty()&&manager.getConnectionState(adapter.getRemoteDevice(selectedRingAddress()),BluetoothProfile.GATT)==BluetoothProfile.STATE_CONNECTED;
        status = "Connecting to your ring…"; changed();
        try {
            gatt = adapter.getRemoteDevice(selectedRingAddress())
                    .connectGatt(this, false, callback, BluetoothDevice.TRANSPORT_LE);
            connectTimeout = () -> fail("Ring unavailable. Close QRing and try again.", true);
            handler.postDelayed(connectTimeout, 25000);
        } catch (SecurityException error) { fail("Allow Nearby devices to connect",false); }
        catch (RuntimeException error) { fail("Could not open the ring connection", true); }
    }
    public void disconnect() {
        disconnectNow();
    }
    public boolean hasActiveConnection() { return desired || gatt!=null || disconnecting; }
    public boolean prepareForFirmwareSetup() {
        if(hid!=null&&hid.isBusy()){
            lastEvent="Finish or cancel the current ring transfer before opening setup";changed();return false;
        }
        disconnectNow(false);return true;
    }
    private void disconnectNow() {
        disconnectNow(true);
    }
    private void disconnectNow(boolean manual) {
        stopHidReturnScan();
        if(manual)prefs.edit().putBoolean("manual_disconnect",true).apply();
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
            send(Protocol.buttonMode(0),null);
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
        if(ownerClaimTimeout!=null)handler.removeCallbacks(ownerClaimTimeout);
        ownerClaimTimeout=null;ownerRecoveryPending=ownerClaimPending=false;
        buttonMode=pendingButtonMode=-1;
        ready = false; battery = batteryCharging = basBattery = batteryMillivolts = -1; hardwareVerified=false; accessoryOwner=false; accessoryRequest=-1; capabilities = buttonEvents = 0; queue.clear(); active = null;
        if(hid!=null)hid.setConnected(false);hidHandoffRequested=false;
        if (opTimeout != null) handler.removeCallbacks(opTimeout);
        if (connectTimeout != null) handler.removeCallbacks(connectTimeout);
        if (batteryPoll != null) handler.removeCallbacks(batteryPoll);
        BluetoothGatt old = gatt; gatt = null; write = notify = null;
        if (old != null) { try { old.disconnect(); } catch (RuntimeException ignored) {} old.close(); }
    }
    private void fail(String message, boolean retry) {

        // Give voltage one retry on a fresh link; repeated failures leave percent available.
        if(active!=null && active.batteryRead){
            if(BAS_LEVEL.equals(active.characteristic.getUuid()))basReadSuppressed=true;
            else if(BAS_VOLTAGE.equals(active.characteristic.getUuid())){
                voltageReadSuppressed=voltageReconnectRetried;
                voltageReconnectRetried=true;
            }
        }
        if(disconnecting){finishDisconnect();return;}
        streamToken++; scrolling = paused = false; closeLink(); status = message + (retry && systemHold ? " · Android Bluetooth is holding the ring as a keyboard — Unpair it in Bluetooth settings" : ""); changed();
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
        send(value,success,false);
    }
    private void send(byte[] value, Runnable success, boolean accessoryHandshake) {

        if (!ready || write == null || !Protocol.valid(value) || (hidTrafficPaused && !hidFrame(value) && !rebootFrame(value) && !Arrays.equals(value,Protocol.frame(3)))) { return; }
        Op op = new Op(); op.kind = 1; op.characteristic = write; op.value = value.clone();
        op.accessoryHandshake=accessoryHandshake;
        op.accessoryOwnerRequired=isAccessoryFirmware() && value[0]!=3 && !(value[0]==0x72 && value[1]==(byte)0xf3);
        op.success = ignored -> { if (success != null) success.run(); }; enqueue(op);
    }
    /** Cosmetic stock display write, serialized before this exact validated upload request. */
    private void sendHid(byte[] frame, Runnable accepted) {
        if(!isHidAvailable() || gatt==null || write==null || !Protocol.valid(frame) ||
                !hidFrame(frame) || hid==null || !hid.isCurrentRequest(frame))
            throw new IllegalStateException("HID connection unavailable");
        boolean begin=(frame[2]&255)==HidTransfer.BEGIN;
        if(begin && !canControlHid())throw new IllegalStateException("Authenticated owner required");
        // Reserve both slots atomically; never leave an indicator without its BEGIN.
        if(queue.size()+(begin?2:1)>17)throw new IllegalStateException("Ring queue is full");
        Op request=new Op();request.kind=1;request.characteristic=write;request.value=frame.clone();
        request.success=ignored->{if(accepted!=null)accepted.run();};
        if(begin){
            Op indicator=new Op();indicator.kind=1;indicator.characteristic=write;
            indicator.value=Protocol.text("1337",0);indicator.hidRequest=frame.clone();
            queue.add(indicator);
        }
        queue.add(request);pump();
    }
    private boolean currentControlOp(Op op) {
        byte[] request=op.hidRequest==null?op.value:op.hidRequest;
        if(op.accessoryHandshake){
            if(!isReady()||!isAccessoryFirmware()||hidTrafficPaused||disconnecting||!hidFrame(request))return false;
            int operation=request[2]&255, nonce=(request[3]&255)|((request[4]&255)<<8);
            return (operation==0||operation==8)&&operation==accessoryRequest&&nonce==accessoryNonce;
        }
        return hid!=null && hid.isCurrentRequest(request) &&
                ((request[2]&255)!=HidTransfer.BEGIN || canControlHid());
    }
    private void enqueue(Op op) {
        if (gatt == null) return;
        if (queue.size() > 16) { lastEvent = "Ring is busy. Try again shortly."; changed(); return; }
        queue.add(op); pump();
    }
    private void pump() {
        if (active != null || queue.isEmpty() || gatt == null) return;
        while(!queue.isEmpty()){
            Op next=queue.peek();
            if(next.batteryRead && !canReadBatteryValue(next.characteristic.getUuid())){queue.remove();continue;}
            if(next.accessoryOwnerRequired&&!accessoryOwner){queue.remove();continue;}
            if(next.kind!=1 || (next.hidRequest==null&&!hidFrame(next.value)) || currentControlOp(next))break;
            queue.remove();
        }
        if(queue.isEmpty())return;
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
        if (!accepted) {
            if(active.batteryRead){
                Op refused=active;active=null;
                refused.success.accept(null);pump();return;
            }
            fail("Bluetooth could not send the request", true); return;
        }
        opTimeout = () -> fail("Ring stopped responding", true); handler.postDelayed(opTimeout, 8000);
    }
    private void complete(int kind, UUID id, int result, byte[] value) {
        if (active == null || active.kind != kind) return;

        UUID expected = kind == 2 ? active.descriptor.getUuid() : active.characteristic.getUuid();
        if (!expected.equals(id)) return;
        handler.removeCallbacks(opTimeout);
        Op done = active; active = null;
        if (result != BluetoothGatt.GATT_SUCCESS) {
            if(done.batteryRead){done.success.accept(null);pump();return;}
            /* Flip is best-effort (RAM-only, re-sent on owner reconnect): a reject here must not tear the link. */
            if(done.value!=null&&done.value.length==16&&done.value[0]==0x72&&(done.value[1]&255)==0xf0&&(done.value[2]&255)==5){done.success.accept(null);pump();return;}
            fail("Ring rejected a Bluetooth request", true); return;
        }
        if(done.accessoryOwnerRequired&&!accessoryOwner){pump();return;}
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
                read(find(Protocol.HARDWARE_ID), hw -> {
                    if (!Protocol.HARDWARE.equals(ascii(hw))) {
                        if(!retryDeviceIdentity(link)) fail("This ring hardware is not supported", false);
                        return;
                    }
                    hardwareVerified=true;
                    read(find(Protocol.FIRMWARE_ID), fw -> {
                        firmware = ascii(fw);
                        if (Protocol.stockFirmware(firmware)) { connected(); return; }
                        if (!Protocol.supportedDevice(ascii(hw),firmware) && !Protocol.customFirmwareCandidate(firmware) && !batteryOnlyFirmware() && !isAccessoryFirmware()) { fail("Unsupported firmware; custom controls are disabled", false); return; }
                        if (write == null || notify == null || (write.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE) == 0 || (notify.getProperties() & BluetoothGattCharacteristic.PROPERTY_NOTIFY) == 0) { fail("This ring does not expose the expected controls", false); return; }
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
            byte[] copy = value == null ? new byte[0] : value.clone(); handler.post(() -> { if (link == gatt && (active==null || !active.batteryRead || active.characteristic==c)) complete(0, c.getUuid(), status, copy); });
        }
        @Override public void onCharacteristicWrite(BluetoothGatt link, BluetoothGattCharacteristic c, int status) { handler.post(() -> { if (link == gatt) complete(1, c.getUuid(), status, null); }); }
        @Override public void onDescriptorWrite(BluetoothGatt link, BluetoothGattDescriptor d, int status) { handler.post(() -> { if (link == gatt) complete(2, d.getUuid(), status, null); }); }
        @Override public void onCharacteristicChanged(BluetoothGatt link, BluetoothGattCharacteristic c) { received(link, c, c.getValue()); }
        @Override public void onCharacteristicChanged(BluetoothGatt link, BluetoothGattCharacteristic c, byte[] value) { received(link, c, value); }
        private void received(BluetoothGatt link, BluetoothGattCharacteristic c, byte[] value) {
            if (!Protocol.NOTIFY.equals(c.getUuid()) || value == null) return;
            byte[] copy = value.clone();

            handler.post(() -> { if (link == gatt) onFrame(copy); });
        }
    };
    private boolean retryDeviceIdentity(BluetoothGatt link){
        if(link!=gatt || identityRefreshAttempted)return false;
        identityRefreshAttempted=true;
        // This one existing connection can retain old handles after a service table change.
        try {
            return Boolean.TRUE.equals(BluetoothGatt.class.getMethod("refresh").invoke(link))
                    && link.discoverServices();
        } catch (ReflectiveOperationException | RuntimeException unavailable) {
            return false;
        }
    }
    private void connected() {
        ready = true; retries = 0; status = "Connected"; handler.removeCallbacks(connectTimeout);
        boolean batteryOnly=batteryOnlyFirmware();
        boolean accessory=isAccessoryFirmware();
        boolean keyboard=!batteryOnly && isHidAvailable();
        hidTrafficPaused=batteryOnly || (keyboard && !accessory);
        hid.setConnected(keyboard);
        BluetoothGattCharacteristic name=find(Protocol.DEVICE_NAME);
        if(name!=null && (name.getProperties()&BluetoothGattCharacteristic.PROPERTY_READ)!=0)read(name,value->{deviceName=ascii(value);changed();});
        startBatteryPoll();
        if(hidTrafficPaused){if(keyboard)hid.refresh();changed();return;}
        if(accessory){requestAccessoryOwner(false);changed();return;}
        startNormalControls();
    }
    private void startBatteryPoll(){
        if(batteryPoll!=null)handler.removeCallbacks(batteryPoll);
        batteryPoll=new Runnable(){public void run(){
            if(batteryPoll!=this || !ready || disconnecting)return;
            if(!hidHandoffRequested && !isHidHandoff() && (hid==null || !hid.isBusy())){
                if(batteryOnlyFirmware() || isAccessoryFirmware()){
                    readBasBattery();
                    if((BAS_POLICY_DIAGNOSTIC.equals(firmware) || BAS_POLICY24_DIAGNOSTIC.equals(firmware) || isAccessoryFirmware()) && hardwareVerified)send(Protocol.frame(3),null);
                }else send(Protocol.frame(3),null);
            }
            handler.postDelayed(this,voltageBatteryFirmware() && batteryCharging!=0 ? 5000 : 60000);
        }};
        batteryPoll.run();
    }
    private boolean batteryOnlyFirmware(){
        return !isAccessoryFirmware() && (Protocol.stockFirmware(firmware) || BAS_PERCENT_FIRMWARE.equals(firmware) || voltageBatteryFirmware());
    }
    private boolean voltageBatteryFirmware(){
        return isAccessoryFirmware() || BAS_VOLTAGE_FIRMWARE.equals(firmware) || BENCH_CHARGER_DIAGNOSTIC.equals(firmware)
                || BAS_BUS_DIAGNOSTIC.equals(firmware) || BAS_ABORT_DIAGNOSTIC.equals(firmware)
                || BAS_INDEX_DIAGNOSTIC.equals(firmware) || BAS_PAD_DIAGNOSTIC.equals(firmware)
                || BAS_WAKE_DIAGNOSTIC.equals(firmware) || BAS_PRESTACK_DIAGNOSTIC.equals(firmware)
                || BAS_HOLD_DIAGNOSTIC.equals(firmware) || BAS_POLICY_DIAGNOSTIC.equals(firmware) || BAS_POLICY24_DIAGNOSTIC.equals(firmware);
    }
    private boolean canReadBatteryValue(UUID id){
        if((!batteryOnlyFirmware() && !isAccessoryFirmware()) || !hardwareVerified || !ready || disconnecting || gatt==null ||
                hidHandoffRequested || isHidHandoff() || (hid!=null && hid.isBusy()))return false;
        if(BAS_LEVEL.equals(id))return !basReadSuppressed && (battery<0 || BAS_POLICY_DIAGNOSTIC.equals(firmware) || BAS_POLICY24_DIAGNOSTIC.equals(firmware));
        return BAS_VOLTAGE.equals(id) && voltageBatteryFirmware() && !voltageReadSuppressed;
    }
    private void readBasBattery(){
        readBatteryValue(BAS_SERVICE,BAS_LEVEL,value ->
                basBattery=value!=null && value.length==1 && (value[0]&255)<=100 ? value[0]&255 : -1);
        readBatteryValue(BAS_VOLTAGE_SERVICE,BAS_VOLTAGE,value -> {
            batteryMillivolts=decodeBatteryMillivolts(value);
            if(batteryMillivolts>=0)voltageReconnectRetried=false;
        });
    }
    private static int decodeBatteryMillivolts(byte[] value){
        if(value==null || value.length!=2)return -1;
        int millivolts=(value[0]&255)|((value[1]&255)<<8);
        return millivolts>=2400 && millivolts<=4500 ? millivolts : -1;
    }
    private void readBatteryValue(UUID serviceId,UUID characteristicId,Consumer<byte[]> update){
        if(!canReadBatteryValue(characteristicId) || queue.size()>16)return;
        if(active!=null && active.characteristic!=null && characteristicId.equals(active.characteristic.getUuid()))return;
        for(Op pending:queue){
            if(pending.batteryRead && characteristicId.equals(pending.characteristic.getUuid()))return;
        }
        BluetoothGatt link=gatt;
        Consumer<byte[]> accept=value->{
            if(link!=gatt || !canReadBatteryValue(characteristicId))return;
            update.accept(value);changed();
        };
        BluetoothGattCharacteristic characteristic;
        try {
            BluetoothGattService service=link.getService(serviceId);
            characteristic=service==null?null:service.getCharacteristic(characteristicId);
        } catch(RuntimeException ignored) {
            accept.accept(null);return;
        }
        if(characteristic==null || (characteristic.getProperties()&BluetoothGattCharacteristic.PROPERTY_READ)==0){
            accept.accept(null);return;
        }
        Op op=new Op();op.characteristic=characteristic;op.batteryRead=true;
        op.success=accept;enqueue(op);
    }
    private void startNormalControls(){
        if(!ready || hidTrafficPaused)return;
        if((isHidAvailable() && canControlHid()) || (isAccessoryFirmware() && accessoryOwner)) {
            Calendar local=Calendar.getInstance();
            send(Protocol.clockSync(local.get(Calendar.HOUR_OF_DAY)*3600+local.get(Calendar.MINUTE)*60+local.get(Calendar.SECOND)),null);
        }
        if (Protocol.controlsFirmware(firmware)) send(Protocol.frame(0x72, 0xf0, 1), null);
        if ((Protocol.ACCESSORY_FIRMWARE_50.equals(firmware) || Protocol.ACCESSORY_FIRMWARE_51.equals(firmware)) && displayFlipEnabled()) send(Protocol.displayFlip(true), null);
        changed();
    }
    private void onFrame(byte[] b) {
        if (!Protocol.valid(b)) return;
        if(hid!=null && hid.onFrame(b))return;
        int cmd = b[0] & 255;
        if(cmd==3){
            if(ready && !disconnecting && (b[1]&255)<=100 && (b[2]&255)<=1){
                battery=b[1]&255;batteryCharging=b[2]&255;checkBatteryWarning();changed();
            }
            return;
        }
        if(isAccessoryFirmware() && cmd==0x72 && (b[1]&255)==0xf4){
            int operation=b[2]&255, nonce=(b[3]&255)|((b[4]&255)<<8);
            if(operation!=accessoryRequest||nonce!=accessoryNonce)return;
            accessoryRequest=-1;
            accessoryOwner=b[5]==0 && Protocol.encryptedHidOwner(b[11]&255,b[10]&255);
            if(!accessoryOwner)queue.removeIf(op->op.accessoryOwnerRequired);
            if(accessoryOwner){lastEvent="Owner access confirmed";startNormalControls();}
            else if(operation==8&&b[5]==0)lastEvent="Hold the ring button, then refresh owner access";
            else lastEvent="Owner access is required for ring controls";
            changed();return;
        }
        if(hidTrafficPaused)return;
        if (cmd == 0x72 && (b[1] & 255) == 0xf2) {
            int action = b[2] & 255, result = b[3] & 255;
            if (action == 1 && result == 0 && b[4] == 1 && (isAccessoryFirmware() || Protocol.controlsFirmware(firmware))) { capabilities = b[5] & 63; buttonEvents = b[6] & 7; syncButtonMode(); NotificationBridge.syncIndicators(); changed(); }
            else if(action==4 && hasExclusiveButtonControls()) {
                int mode=b[7]&255;
                if(disconnecting){
                    if(result==0&&mode==0)finishDisconnect();
                    return;
                }
                if(result!=0 || mode!=pendingButtonMode){fail("Ring rejected the button mode",false);return;}
                if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
                buttonMode=mode; pendingButtonMode=-1; syncButtonMode(); changed();
            }
            else if (action == 2 || action == 3) { lastEvent = result == 0 ? "LED action sent" : result == 1 ? "Ring is busy. Try again shortly." : "LED action is unavailable"; changed(); }
        } else if (cmd == 0x72 && (b[1] & 255) == 0xf1 && b[2] == 1 && hasButtonControls() && !buttonLocked() && !disconnecting) {
            int event = b[3] & 255;
            if (event == 1 && (buttonEvents & 1) != 0) press();
            else if (event == 3 && (buttonEvents & 4) != 0) { if (singleTap != null) handler.removeCallbacks(singleTap); firstTap = 0; button("hold"); }
        }
    }
    private void press() {
        long now = SystemClock.elapsedRealtime();
        if (firstTap != 0 && now - firstTap <= 420) { handler.removeCallbacks(singleTap); firstTap = 0; button("double"); }
        else { firstTap = now; singleTap = () -> { firstTap = 0; button("single"); }; handler.postDelayed(singleTap, 420); }
    }
    private void button(String pressKind) {
        if(hidTrafficPaused || buttonLocked() || disconnecting)return;
        lastButton = "hold".equals(pressKind) ? "Hold" : "double".equals(pressKind) ? "Double press" : "Press";
        String action = getButtonAction(pressKind);
        switch (action) {
            case "speed": { int[] speeds = {650,250,100,0}; int next = 0; for (int i=0;i<speeds.length;i++) if (speeds[i]==getPauseMs()) next=(i+1)%speeds.length; setPauseMs(speeds[next]); break; }
            case "pause": sendMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE,"Media play/pause sent"); break;
            case "next": sendMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT,"Next track sent"); break;
            case "preset": String legacy=prefs.getString("preset", "1337"); sendText("hello".equalsIgnoreCase(legacy)||"HELLO FROM YOUR RING".equalsIgnoreCase(legacy)?"1337":legacy, true); break;
            case "battery": temporary("BAT" + (battery < 0 ? "--" : battery), false); break;
            case "clock": temporary(new SimpleDateFormat("HH mm", Locale.ROOT).format(new Date()), false); break;
            case "notification": temporary(Protocol.notificationShortcut(redAlertLabel,greenAlertLabel,lastNotificationApp), true); break;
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
    // Placement boot flourish on the physical ring: static "1337" for 5 s, then blank.
    // The streamToken/currentText guard skips the blank when the user sent other text meanwhile.
    public void placementBootText(){
        sendText("1337",false);
        final int token=streamToken;
        handler.removeCallbacks(bootTextOff);
        bootTextOff=()->{ if(streamToken==token&&"1337".equals(currentText)){writeDisplay("     ",null);bootTextOff=null;} };
        handler.postDelayed(bootTextOff,5000);
    }
    public void sendText(String value, boolean scroll) {
        String normalized = Protocol.normalize(value);
        if (normalized.isEmpty()) { lastEvent = "Enter a message first"; changed(); return; }
        if (!normalControlsAvailable()) { lastEvent = !isReady()?"Connect your ring first":isAccessoryFirmware()?"Confirm owner access to use text":hidTrafficPaused?"Exit keyboard mode and refresh status to use text":"Confirm owner access in HID Scripts to use text"; changed(); return; }
        manualText = normalized; manualScroll = scroll; manualPaused=false; manualPosition=0; notificationStream = false;
        lastEvent = scroll ? "Scrolling text requested" : "Text requested"; startText(normalized, scroll, false, 0); changed();
    }
    private void startText(String value, boolean scroll, boolean pauseState, int startPosition) {
        streamToken++; paused = pauseState; currentText = Protocol.normalize(value);
        scrolling = scroll; windows = scroll ? Protocol.windows(currentText) : Collections.singletonList(pad(currentText));
        position=startPosition % windows.size();
        if(!paused)nextFrame(streamToken);
    }
    private void nextFrame(int token) {
        if (token != streamToken || !normalControlsAvailable() || paused || windows.isEmpty()) return;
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
    public void stopText() { streamToken++; scrolling = paused = notificationStream = false; manualText = ""; lastEvent = "Scrolling stopped"; changed(); }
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
    void forwardNotification(String appName) { if (normalControlsAvailable() && notificationsEnabled()) { lastNotificationApp = Protocol.notificationText(appName); lastEvent = "Notification app name requested"; temporary(lastNotificationApp,true); changed(); } }
    public void setPauseMs(int ms) { prefs.edit().putInt("pause",Math.max(0,Math.min(1000,ms))).apply(); lastEvent = getPauseMs()==0 ? "Speed: fastest" : String.format(Locale.ROOT,"Speed: %.2f s",getPauseMs()/1000f); changed(); }
    public void setNotificationsEnabled(boolean value) { prefs.edit().putBoolean("notifications",value).apply(); changed(); }
    /** FW50: ring display 180° for opposite-hand wear. Ring state is RAM-only — re-sent by startNormalControls. */
    public boolean displayFlipEnabled(){ return prefs.getBoolean("display_flip",false); }
    public void setDisplayFlip(boolean on){ prefs.edit().putBoolean("display_flip",on).apply(); if(Protocol.ACCESSORY_FIRMWARE_50.equals(firmware)||Protocol.ACCESSORY_FIRMWARE_51.equals(firmware)) send(Protocol.displayFlip(on),null); changed(); }
    public boolean autoConnectEnabled(){return prefs.getBoolean("auto_connect",true);}
    public boolean autoConnectPaused(){return prefs.getBoolean("manual_disconnect",false)||prefs.getBoolean("hid_handoff",false);}
    public boolean shouldStartAutomatically(){return !selectedRingAddress().isEmpty() && autoConnectEnabled() && !autoConnectPaused() && !desired && !disconnecting;}
    public void setAutoConnectEnabled(boolean value){
        prefs.edit().putBoolean("auto_connect",value).putBoolean("manual_disconnect",false).apply();
        if(!value && !ready)disconnect();
        else if(value && !ready)connect();
        changed();
    }
    private void stopHidReturnScan(){
        if(hidReturnTimeout!=null)handler.removeCallbacks(hidReturnTimeout);
        hidReturnTimeout=null;
        if(hidReturnFallback!=null)handler.removeCallbacks(hidReturnFallback);
        hidReturnFallback=null;
        if(hidReturnScanner!=null&&hidReturnScan!=null)try{hidReturnScanner.stopScan(hidReturnScan);}catch(RuntimeException ignored){}
        hidReturnScanner=null;hidReturnScan=null;
    }
    private void waitForHidAutoReturn(){
        closeLink();
        try{
            BluetoothAdapter adapter=getSystemService(BluetoothManager.class).getAdapter();
            BluetoothLeScanner scanner=adapter==null?null:adapter.getBluetoothLeScanner();
            if(scanner==null)throw new IllegalStateException("Bluetooth scan unavailable");
            String address=selectedRingAddress();
            ScanCallback scan=new ScanCallback(){
                @Override public void onScanResult(int type,ScanResult result){
                    ScanRecord record=result==null?null:result.getScanRecord();
                    BluetoothDevice device=result==null?null:result.getDevice();
                    if(record!=null&&device!=null&&address.equals(device.getAddress())&&Protocol.normalRingName(record.getDeviceName()))
                        handler.post(()->resumeAfterHidReturn(this));
                }
                @Override public void onScanFailed(int code){handler.post(()->stopWaitingForHidReturn(this,"Automatic return scan failed ("+code+"). Tap Connect after the ring returns."));}
            };
            hidReturnScanner=scanner;hidReturnScan=scan;
            status="Keyboard active · waiting for automatic return";
            lastEvent="Pair the intended host. PWNRing will reconnect after the ring restores its normal advertised name.";changed();
            scanner.startScan(null,new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),scan);
            /* B5: ColorOS can deliver null/cached names, so a name-gated scan alone can stall the full 300 s. */
            hidReturnFallback=()->resumeAfterHidReturn(scan);
            handler.postDelayed(hidReturnFallback,20000);
            hidReturnTimeout=()->stopWaitingForHidReturn(scan,"Automatic return timed out. Tap Connect after the ring returns.");
            handler.postDelayed(hidReturnTimeout,300000);
        }catch(RuntimeException error){stopWaitingForHidReturn(hidReturnScan,"Automatic return scan could not start. Tap Connect after the ring returns.");}
    }
    private void resumeAfterHidReturn(ScanCallback scan){
        if(scan==null||scan!=hidReturnScan||!isHidHandoff())return;
        stopHidReturnScan();
        prefs.edit().putBoolean("manual_disconnect",false).putBoolean("hid_handoff",false).apply();
        desired=true;retries=0;lastEvent="Ring returned from keyboard mode; reconnecting normal controls";beginConnect();
    }
    private void stopWaitingForHidReturn(ScanCallback scan,String message){
        if(scan==null||scan!=hidReturnScan)return;
        stopHidReturnScan();status="Disconnected";lastEvent=message;changed();stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();
    }
    private void checkBatteryWarning(){
        NotificationManager manager=getSystemService(NotificationManager.class);
        boolean alerted=prefs.getBoolean("low_battery_alerted",false);
        int percent=getBattery();
        if(percent>15){
            if(alerted){prefs.edit().putBoolean("low_battery_alerted",false).apply();manager.cancel(LOW_BATTERY_NOTICE);}
        } else if(Protocol.lowBattery(percent) && !alerted && manager.areNotificationsEnabled() && manager.getNotificationChannel(BATTERY_CHANNEL).getImportance()!=NotificationManager.IMPORTANCE_NONE){
            PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
            Notification warning=new Notification.Builder(this,BATTERY_CHANNEL).setSmallIcon(com.bako.ringlab.R.drawable.ic_ring).setContentTitle("Ring battery low").setContentText(percent+"% battery left. Charge your ring.").setContentIntent(open).setAutoCancel(true).build();
            try { manager.notify(LOW_BATTERY_NOTICE,warning);prefs.edit().putBoolean("low_battery_alerted",true).apply(); }
            catch(SecurityException ignored) { /* The battery warning remains visible in ORBIT. */ }
        }
    }
    public boolean buttonLocked(){return prefs.getBoolean("button_locked",false);}
    public boolean hasExclusiveButtonControls(){return ready&&!hidTrafficPaused&&(capabilities&8)!=0;}
    public boolean isButtonModeApplied(){
        if(!hasExclusiveButtonControls()||pendingButtonMode>=0)return false;
        return buttonMode==desiredButtonMode();
    }
    private int desiredButtonMode(){return buttonLocked()?2:1;}
    public void setButtonLocked(boolean value){
        prefs.edit().putBoolean("button_locked",value).apply();
        if(singleTap!=null)handler.removeCallbacks(singleTap); firstTap=0;
        syncButtonMode(); changed();
    }
    // shortcut: a crashed app sharing an OS HID link retains its mode until the real link disconnects.
    private void syncButtonMode(){
        if(hidTrafficPaused || !desired || disconnecting || !hasExclusiveButtonControls() || pendingButtonMode>=0)return;
        final int mode=desiredButtonMode();
        if(buttonMode==mode)return;
        pendingButtonMode=mode;
        send(Protocol.buttonMode(mode),()->{
            if(pendingButtonMode!=mode)return;
            buttonControlTimeout=()->fail("Ring did not confirm the button mode",false);
            handler.postDelayed(buttonControlTimeout,4000);
        });
    }
    public void setButtonAction(String pressKind,String action) {
        if (!Arrays.asList("single","double","hold").contains(pressKind) || !Arrays.asList("speed","pause","next","preset","battery","clock","notification","red","green","none").contains(action)) return;
        prefs.edit().putString("button_"+pressKind,action).apply(); changed();
    }
    public void setPreset(String value) { String text=Protocol.normalize(value); if(!text.isEmpty()) prefs.edit().putString("preset",text).apply(); lastEvent="Preset saved"; changed(); }
    private static boolean hidFrame(byte[] frame){return frame!=null && frame.length==16 && frame[0]==0x72 && frame[1]==(byte)0xf3;}
    private static boolean rebootFrame(byte[] frame){
        if(frame==null||frame.length!=16||frame[0]!=0x72||frame[1]!=(byte)0xf6||frame[15]!=0x68)return false;
        for(int i=2;i<15;i++)if(frame[i]!=0)return false;
        return true;
    }
    public boolean isAccessoryFirmware(){return hardwareVerified && (Protocol.accessoryFirmware(firmware) || (hid!=null && hid.hasAccessoryControls()));}
    public void requestAccessoryOwner(boolean claim){
        if(!isReady()||!isAccessoryFirmware()||disconnecting)return;
        if(isHidAvailable()){
            if(claim)requestHidOwnerClaim(); else refreshHid();
            return;
        }
        accessoryNonce=accessoryNonce%65535+1;
        accessoryRequest=claim?8:0;
        send(Protocol.frame(0x72,0xf3,accessoryRequest,accessoryNonce&255,accessoryNonce>>8),null,true);
    }
    public boolean normalControlsAvailable(){
        return isReady() && !hidTrafficPaused && (isAccessoryFirmware()?accessoryOwner:!Protocol.hidFirmware(firmware) || canControlHid());
    }
    public boolean supportsInternalLedMode(int mode){
        return mode>=0&&mode<=7&&(mode<=5||(capabilities&0x20)!=0);
    }
    public void setInternalLed(int mode,int speed){
        if(!isAccessoryFirmware()||!normalControlsAvailable()||!supportsInternalLedMode(mode))return;
        send(Protocol.internalLed(mode,speed),()->{lastEvent=mode==0?"Internal light stop requested":"Internal light pattern requested";changed();});
    }
    public boolean isHidAvailable(){return isReady() && hardwareVerified && Protocol.hidFirmware(firmware);}
    public boolean isHidArmAvailable(){return isHidAvailable() && (Protocol.supportsHidArm(firmware) || (hid!=null && hid.hasArmCapability()));}
    public boolean canControlHid(){return isHidAvailable() && hid!=null && hid.isStatusKnown() && Protocol.encryptedHidOwner(hid.getRole(),hid.getSecurityLevel());}
    public boolean canRebootRing(){return isReady()&&!disconnecting&&canControlHid()&&!hid.isBusy()&&(hid.hasRebootCapability()||Protocol.supportsReboot(firmware));}
    public void rebootRing(){
        if(!canRebootRing()){lastEvent="An authenticated owner connection with reboot support is required";changed();return;}
        send(Protocol.reboot(),()->{lastEvent="Ring restart accepted; reconnecting when it is ready";changed();});
    }
    public boolean isHidPhoneBonded(){
        if(!canConnect())return false;
        try{
            BluetoothAdapter adapter=getSystemService(BluetoothManager.class).getAdapter();
            return adapter!=null && adapter.isEnabled() && !selectedRingAddress().isEmpty() && adapter.getRemoteDevice(selectedRingAddress()).getBondState()==BluetoothDevice.BOND_BONDED;
        }catch(SecurityException error){return false;}
    }
    public int getHidCoreStatus(){return isHidAvailable() && hid!=null && hid.isStatusKnown()?hid.getCoreStatus():-1;}
    public String hidStatusText(){return hid==null?"":hid.getStatus();}
    public boolean isOwnerClaimPending(){return ownerClaimPending&&!canControlHid();}
    public HidTransfer getHidTransfer(){return hid;}
    public boolean isHidHandoff(){return prefs.getBoolean("hid_handoff",false);}
    private boolean prepareHidOperation(){
        if(!isHidAvailable())return false;
        if(hid.isBusy())return false;
        if(!hidTrafficPaused && pendingButtonMode>=0){
            lastEvent="Wait for the current ring settings to finish, then try again";changed();return false;
        }
        pauseHidTraffic();return true;
    }
    private void pauseHidTraffic(){
        hidTrafficPaused=true;streamToken++;ledToken++;scrolling=paused=notificationStream=false;
        manualLedActive=false;indicatorStyle=0;cancelNotificationBlink();
        if(singleTap!=null)handler.removeCallbacks(singleTap);firstTap=0;
        if(buttonControlTimeout!=null)handler.removeCallbacks(buttonControlTimeout);
        pendingButtonMode=buttonMode=-1;
        queue.removeIf(op->op.kind==1 && !hidFrame(op.value));
    }
    public String pairHidPhone(){
        if(!isHidAvailable())return "Connect to verified PWNRing firmware before pairing";
        if(!canConnect() || hid.isBusy())return "Allow Nearby devices permission and wait for any current transfer";
        try{
            BluetoothAdapter adapter=getSystemService(BluetoothManager.class).getAdapter();
            if(adapter==null || !adapter.isEnabled())return "Turn Bluetooth on first";
            if(selectedRingAddress().isEmpty())return "Choose your ring in Setup first";
            BluetoothDevice device=adapter.getRemoteDevice(selectedRingAddress());
            if(device.getBondState()==BluetoothDevice.BOND_BONDING)return "Android pairing is already in progress";
            if(device.getBondState()==BluetoothDevice.BOND_BONDED)return "Already paired. Refresh keyboard status; if authentication fails, forget this ring in Bluetooth settings and pair again";
            return device.createBond()?"Approve Android pairing prompts until they stop; some phones ask twice. Owner recovery will continue automatically":"Android could not start pairing. Hold the ring button for 2 seconds and try again";
        }catch(SecurityException error){return "Allow Nearby devices permission to pair this phone";}
    }
    public void refreshHid(){if(prepareHidOperation())hid.refresh();}
    public void recoverOwnerAccess(){
        if(!isHidAvailable()){ownerRecoveryPending=false;lastEvent="Connect to verified PWNRing firmware first";changed();return;}
        if(canControlHid()){ownerRecoveryPending=false;clearOwnerClaim();lastEvent="Owner access is ready";changed();return;}
        if(ownerClaimPending){lastEvent="Hold the ring button for 2 seconds; owner status is refreshing automatically";changed();return;}
        ownerRecoveryPending=true;
        if(hid.isBusy()){lastEvent="Checking owner access…";changed();return;}
        if(!hid.isStatusKnown()){
            if(prepareHidOperation()&&hid.refresh()){lastEvent="Checking owner access…";changed();}
            else ownerRecoveryPending=false;
            return;
        }
        if(!isHidPhoneBonded()){
            String message=pairHidPhone();
            boolean waiting=message.startsWith("Approve Android pairing")||message.contains("already in progress");
            if(!waiting)ownerRecoveryPending=false;
            lastEvent=message;changed();return;
        }
        ownerRecoveryPending=false;requestHidOwnerClaim();
    }
    public void requestHidOwnerClaim(){
        if(ownerClaimPending){lastEvent="Hold the ring button for 2 seconds; owner status is refreshing automatically";changed();return;}
        if(!isHidPhoneBonded()){
            lastEvent="Pair this phone in Android first. Complete Bluetooth pairing before requesting owner approval";changed();return;
        }
        if(!hid.isStatusKnown()){
            lastEvent="Refresh keyboard status before requesting owner approval";changed();return;
        }
        if(prepareHidOperation()&&hid.requestOwnerClaim()){
            ownerRecoveryPending=false;ownerClaimPending=true;
            if(ownerClaimTimeout!=null)handler.removeCallbacks(ownerClaimTimeout);
            ownerClaimTimeout=()->{ownerClaimTimeout=null;if(ownerClaimPending&&!canControlHid()){ownerClaimPending=false;lastEvent="Owner confirmation expired. Tap Restore owner access to try again";changed();}};
            handler.postDelayed(ownerClaimTimeout,60000);
            lastEvent="Hold the ring button for 2 seconds; owner status will refresh automatically";changed();
        }
    }
    private void clearOwnerClaim(){
        ownerClaimPending=false;
        if(ownerClaimTimeout!=null)handler.removeCallbacks(ownerClaimTimeout);
        ownerClaimTimeout=null;
    }
    public void uploadHid(HidScript.Compiled profile){if(prepareHidOperation())hid.upload(profile);}
    public void uploadAndArmHid(HidScript.Compiled profile){
        if(!isHidArmAvailable()||!canControlHid())return;
        if(!prepareHidOperation())return;
        hidHandoffRequested=true;
        if(hid.uploadAndArm(profile)){
            // An uncertain ARM must not make the app initiate the next HID link.
            desired=false;prefs.edit().putBoolean("manual_disconnect",true).apply();
        }else hidHandoffRequested=false;
    }
    public void disarmHid(){
        if(!isHidArmAvailable()||!canControlHid()||!prepareHidOperation())return;
        desired=false;prefs.edit().putBoolean("manual_disconnect",true).apply();
        hidHandoffRequested=false;hid.disarm();
    }
    public void enterHid(int target){
        if(target==HidTransfer.THIS_PHONE && !isHidPhoneBonded()){
            lastEvent="Pair this phone in Android first. Complete Bluetooth pairing, then Refresh keyboard status before entering this-phone keyboard mode";changed();return;
        }
        if(!prepareHidOperation())return;
        hidHandoffRequested=false;
        if(hid.enter(target))hidHandoffRequested=target==HidTransfer.SEPARATE_HOST;
    }
    public void cancelHid(){
        if(!canControlHid())return;
        if(isHidArmAvailable()&&(hid.isArming()||(hid.getFlags()&HidTransfer.ARMED)!=0)){
            desired=false;prefs.edit().putBoolean("manual_disconnect",true).apply();
        }
        pauseHidTraffic();queue.removeIf(op->op.kind==1 && (op.hidRequest!=null||hidFrame(op.value)));hidHandoffRequested=false;hid.cancelExecution();
    }
    public void exitHid(){if(prepareHidOperation()){hidHandoffRequested=false;hid.exitMode();}}
    private void hidUpdated(){
        if(hid==null)return;
        if(!hid.isBusy()){
            // A timed-out request must never be transmitted later from the queue.
            queue.removeIf(op->op.kind==1 && (op.hidRequest!=null||hidFrame(op.value)));
            if(hid.isStatusKnown()){
                if(isAccessoryFirmware())accessoryOwner=canControlHid();
                if(canControlHid()&&ownerClaimPending){ownerRecoveryPending=false;clearOwnerClaim();lastEvent="Owner access confirmed";}
                if(hid.getCompletedOperation()==HidTransfer.EXIT){
                    prefs.edit().putBoolean("manual_disconnect",false).putBoolean("hid_handoff",false).apply();
                    if(!canControlHid())lastEvent="Keyboard mode exited. Hold the ring button, tap Restore owner access, then hold once more";
                }
                if((hid.getFlags()&HidTransfer.HID_MODE)!=0){
                    hidTrafficPaused=true;
                    if(hidHandoffRequested && (hid.getCompletedOperation()==HidTransfer.ENTER||hid.getCompletedOperation()==HidTransfer.ARM)){
                        hidHandoffRequested=false;
                        prefs.edit().putBoolean("hid_handoff",true).putBoolean("manual_disconnect",true).apply();
                        boolean autoReturn=hid.getCompletedOperation()==HidTransfer.ARM&&(hid.hasAutoReturnCapability()||Protocol.supportsHidAutoReturn(firmware));
                        lastEvent=autoReturn
                            ?"Arm confirmed. Pair the intended host; the ring runs once, restores normal mode, and PWNRing reconnects automatically. Hold exits before execution."
                            :hid.getCompletedOperation()==HidTransfer.ARM
                            ?"Arm confirmed for one future HID connection. This acknowledgement does not run the script. Disconnect the ring’s native keyboard link in Android Bluetooth settings, then connect the intended host. The ring runs once when that new host is encrypted and its keyboard channel is ready. Auto-connect is paused. To cancel before another connection, hold the ring button to exit; Disarm is available on an already connected owner link."
                            :(Protocol.R11C_HID_FIRMWARE_02.equals(firmware)||Protocol.R11C_HID_FIRMWARE_03.equals(firmware)||Protocol.supportsHidArm(firmware))
                            ?"Keyboard mode confirmed. Disconnect the ring’s native link in Android Bluetooth settings. Any target host can pair while keyboard mode stays on. A fresh tap runs the profile; hold exits keyboard mode. PWNRing auto-connect is paused."
                            :"Keyboard mode confirmed. Disconnect this ring in Android Bluetooth settings, tap the ring button to open pairing, then pair the target host. Hold the ring button to return to normal mode. PWNRing auto-connect is paused.";
                        // Close only after the matching ENTER ACK; no legacy button release.
                        handler.post(()->{if(autoReturn)waitForHidAutoReturn();else disconnectNow();});
                    }
                }else if(canControlHid() && hidTrafficPaused){
                    hidTrafficPaused=false;startNormalControls();NotificationBridge.syncIndicators();
                }
            }else {
                hidHandoffRequested=false;ownerRecoveryPending=false;
                if(ownerClaimPending){
                    boolean reconnect=ready&&desired&&(hid.getFlags()&HidTransfer.OWNER_CLAIMED)!=0&&(hid.getFlags()&HidTransfer.HID_MODE)==0;
                    clearOwnerClaim();
                    lastEvent=reconnect?"Owner session reset. Hold the ring button, tap Restore owner access, then hold once more":"Owner recovery was not open. Hold the ring button, tap Restore owner access, then hold once more";
                    if(reconnect)handler.post(this::beginConnect);
                }
            }
            if(ownerRecoveryPending&&!ownerClaimPending&&!canControlHid())handler.post(this::recoverOwnerAccess);
        }
        changed();
    }
    private void sendDisplay(String text,Runnable done) {
        requestedDisplay=ledBlankActive?"     ":text;
        writeDisplay(requestedDisplay,done);
    }
    private void writeDisplay(String output,Runnable done) {
        if(!normalControlsAvailable())return;
        int style=indicatorStyle;
        if(!manualLedActive && notificationBlinking) {
            int color=Protocol.notificationSelector(unreadMessages>0,redAlerts>0,(int)(SystemClock.elapsedRealtime()/500));
            int red=prefs.getInt("red_style",2);style=color==2?red:color==1?(red==1?2:1):0;
        }
        byte[] frame = (capabilities & 4) != 0 ? Protocol.text(output,style) : Protocol.text(output);
        send(frame, () -> { preview=output;frameCount++;if(listener!=null)listener.onUpdate();if(done!=null)done.run(); });
    }
    public void blinkLed(String color,int pattern,int repeats) {
        if (!hasLedControls()) { lastEvent="External LED controls are not available on this firmware"; changed(); return; }
        if ((!"red".equals(color) && !"green".equals(color)) || pattern<1 || pattern>3 || repeats<1 || repeats>5) return;
        int red=prefs.getInt("red_style",2), style="red".equals(color)?red:(red==1?2:1);
        int delay=Math.max(pattern==2?600:pattern==3?150:300,getPauseMs()+120);
        manualLedActive=true;ledBlankActive=ledOnly();
        lastEvent="Requesting "+color+" indicator blinks"; changed();
        blinkStep(++ledToken,style,0,repeats*2,delay);
    }
    private void blinkStep(int token,int style,int step,int total,int delay) {
        if(token!=ledToken || !hasLedControls())return;
        if(step>=total){indicatorStyle=0;ledBlankActive=false;manualLedActive=false;updateNotificationBlink();lastEvent="Indicator blink requests complete";changed();return;}
        indicatorStyle=(step&1)==0?style:0;
        Runnable next=()->handler.postDelayed(()->blinkStep(token,style,step+1,total,delay),delay);
        if(scrolling&&!paused)next.run(); else sendDisplay(preview,next);
    }
    // Timed LED effect: type 0 = all 4 LEDs, 1 = outer red/green, >=2 = inner pattern (mode = type-1).
    // Inner FW self-stops patterns 5 s after each request (board.c elapsed<5000), so the mode frame is
    // re-sent every 3.5 s while the window runs; this needs no FW change.
    public void startLedEffect(int seconds,int type,int intervalMs){
        if(!hasLedControls()){lastEvent="External LED controls are not available on this firmware";changed();return;}
        ledToken++;
        final int token=ledToken;
        int red=prefs.getInt("red_style",2),green=red==1?2:1;
        long interval=Math.max(300,intervalMs);
        final int speed=intervalMs>=1000?1:0;
        final boolean outer=type<2;
        final int mode=type>=2?type-1:(supportsInternalLedMode(5)?5:0);
        final long endAt=SystemClock.elapsedRealtime()+Math.max(1,Math.min(seconds,3600))*1000L;
        manualLedActive=true;ledBlankActive=ledOnly();
        if(mode>0&&normalControlsAvailable())setInternalLed(mode,speed);
        if(mode>0&&normalControlsAvailable()){Runnable rearm=new Runnable(){public void run(){if(token!=ledToken)return;setInternalLed(mode,speed);handler.postDelayed(this,3500);}};handler.postDelayed(rearm,3500);}
        lastEvent="LED effect: "+seconds+" s"+(type==0?", all 4 LEDs alternating":type==1?", outer red/green alternating":", inner pattern "+mode);
        changed();
        final Runnable[] stepBox=new Runnable[1];
        stepBox[0]=()->{
            if(token!=ledToken)return;
            if(outer){indicatorStyle=(indicatorStyle==red)?green:(indicatorStyle==green?red:red);sendDisplay(preview,null);}
            if(SystemClock.elapsedRealtime()>=endAt){indicatorStyle=0;ledBlankActive=false;manualLedActive=false;if(normalControlsAvailable())setInternalLed(0,0);updateNotificationBlink();lastEvent="LED effect finished";changed();return;}
            handler.postDelayed(stepBox[0],interval);
        };
        handler.postDelayed(stepBox[0],interval);
    }
    public void stopLedEffect(){
        ledToken++;indicatorStyle=0;ledBlankActive=false;manualLedActive=false;
        if(normalControlsAvailable())setInternalLed(0,0);
        updateNotificationBlink();lastEvent="LED effect stopped";changed();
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
    public void ledsOff() { prefs.edit().putBoolean("notification_leds",false).apply();cancelNotificationBlink();ledToken++;indicatorStyle=0;manualLedActive=false;if(hasLedControls())sendDisplay(preview,null);ledBlankActive=false;lastEvent=hasLedControls()?"Indicators-off requested; notification lights paused":"Notification lights paused; ring indicators unavailable";changed(); }
    public void setListener(Listener value) { listener=value; if(value!=null)value.onUpdate(); }
    public String getDeviceName(){return deviceName;} public String getStatus(){return status;} public String getFirmware(){return firmware;} public String getPreview(){return preview;} public int getFrameCount(){return frameCount;}
    private static int estimatedBatteryPercent(int millivolts,boolean charging){
        // This ring showed about 120 mV of charge lift; taper it away toward its 4.08 V full point.
        if(charging)millivolts-=millivolts<=3900?120:millivolts<4080?(4080-millivolts)*2/3:0;
        if(millivolts>=4080)return 100;
        if(millivolts>=4000)return 85+(millivolts-4000)*15/80;
        if(millivolts>=3940)return 75+(millivolts-3940)*10/60;
        if(millivolts>=3880)return 65+(millivolts-3880)*10/60;
        if(millivolts>=3820)return 55+(millivolts-3820)*10/60;
        if(millivolts>=3760)return 40+(millivolts-3760)*15/60;
        if(millivolts>=3700)return 20+(millivolts-3700)*20/60;
        if(millivolts>=3580)return 10+(millivolts-3580)*10/120;
        return millivolts<=3150?0:(millivolts-3150)*10/430;
    }
    public String getLastButton(){return lastButton;} public String getLastEvent(){return lastEvent;} public int getBattery(){return isAccessoryFirmware()&&batteryMillivolts>=2400&&batteryCharging>=0?estimatedBatteryPercent(batteryMillivolts,batteryCharging==1):(BAS_POLICY_DIAGNOSTIC.equals(firmware) || BAS_POLICY24_DIAGNOSTIC.equals(firmware))?basBattery:battery>=0?battery:basBattery;} public int getBatteryCharging(){return battery>=0?batteryCharging:-1;}
    public int getBatteryMillivolts(){return batteryMillivolts;}
    public int getPauseMs(){return prefs.getInt("pause",100);}
    public boolean isReady(){return ready && !disconnecting;} public boolean isScrolling(){return scrolling;} public boolean isPaused(){return paused;}
    public boolean notificationsEnabled(){return prefs.getBoolean("notifications",false);} public boolean hasLedControls(){return normalControlsAvailable()&&(capabilities&4)!=0;}
    public boolean hasButtonControls(){return normalControlsAvailable()&&(capabilities&2)!=0;}
    public String getButtonAction(String pressKind){
        String action=prefs.getString("button_"+pressKind,"single".equals(pressKind)?"speed":"double".equals(pressKind)?"pause":"preset");
        return "gesture".equals(action)?"none":action;
    }
    private void changed() {
        if(listener!=null)listener.onUpdate();
        if(desired||hidReturnScan!=null)getSystemService(NotificationManager.class).notify(NOTICE,notification());
        try {
            JSONObject state=new JSONObject(); state.put("hidAvailable",isHidAvailable()).put("hidControl",canControlHid()).put("hidPaused",hidTrafficPaused).put("hidStatus",hid==null?"":hid.getStatus()).put("hidCoreStatus",getHidCoreStatus()).put("hidFlags",hid==null?0:hid.getFlags()).put("hidRole",hid==null?0:hid.getRole()).put("hidSecurity",hid==null?0:hid.getSecurityLevel()).put("hidHandoff",isHidHandoff()).put("processId",android.os.Process.myPid()).put("deviceName",deviceName).put("ready",ready).put("status",status).put("firmware",firmware).put("battery",battery).put("basBattery",basBattery).put("batteryPercent",getBattery()).put("batteryPercentSource",isAccessoryFirmware()&&batteryMillivolts>=2400&&batteryCharging>=0?"voltage-estimate":battery>=0?"joint":basBattery>=0?"BAS":"unavailable").put("batteryCharging",batteryCharging).put("batteryMillivolts",batteryMillivolts).put("capabilities",capabilities).put("buttonEvents",buttonEvents).put("frames",frameCount).put("scrolling",scrolling).put("pauseMs",getPauseMs()).put("lastButton",lastButton).put("notifications",notificationsEnabled()).put("notificationAppOnly",true).put("ledOnly",ledOnly()).put("autoConnect",autoConnectEnabled()).put("autoConnectPaused",autoConnectPaused()).put("lowBattery",Protocol.lowBattery(getBattery())).put("notificationLeds",notificationLedsEnabled()).put("unreadMessages",unreadMessages).put("redAlerts",redAlerts).put("pendingAlertLabel",Protocol.notificationShortcut(redAlertLabel,greenAlertLabel,"")).put("notificationBlinking",notificationBlinking).put("notificationAccessConnected",notificationAccessConnected).put("buttonLocked",buttonLocked()).put("buttonMode",buttonMode).put("buttonModePending",pendingButtonMode);
            try(FileOutputStream out=new FileOutputStream(new File(getFilesDir(),"state.json"))){out.write(state.toString().getBytes(StandardCharsets.UTF_8));}
        } catch(Exception ignored){}
    }
    private Notification notification() {
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,RingService.class).setAction("DISCONNECT"),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        int percent=getBattery();
        return new Notification.Builder(this,CHANNEL).setSmallIcon(com.bako.ringlab.R.drawable.ic_ring).setContentTitle("PWNRing").setContentText(status+(percent>=0?" · "+percent+"%":"")).setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null,"Disconnect",stop).build()).build();
    }
    private static String ascii(byte[] value){return new String(value,StandardCharsets.US_ASCII).replace("\u0000","");}
    @Override public void onDestroy(){desired=false;unregisterReceiver(bluetoothState);stopHidReturnScan();handler.removeCallbacksAndMessages(null);closeLink();if(running==this)running=null;listener=null;super.onDestroy();}
}
