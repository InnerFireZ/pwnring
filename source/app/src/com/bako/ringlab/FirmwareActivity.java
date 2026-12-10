package com.bako.ringlab;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.*;
import android.text.SpannableString;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.*;
import android.util.AtomicFile;
import java.nio.charset.StandardCharsets;
import java.io.File;
import java.io.FileOutputStream;
import org.json.JSONObject;
import java.util.*;

/** Identity discovery is read-only. UART/OTA requires a reviewed release or separately authorized exact first-boot experiment. */
public final class FirmwareActivity extends Activity {
    private static final int BLACK=0xff000000, RED=0xffff1744, TEXT=0xffdedbd9, MUTED=0xffa59da0, SURFACE=0xff120c0f, HAIRLINE=0xff38222c;
    private static final int PERMISSIONS=71;
    private static final UUID DIS=UUID.fromString("0000180a-0000-1000-8000-00805f9b34fb");
    private static final UUID OTA_TX=UUID.fromString(FirmwareTransfer.WRITE_UUID), OTA_RX=UUID.fromString(FirmwareTransfer.NOTIFY_UUID);
    private enum Step { NONE, HARDWARE, FIRMWARE, MTU, UART_ENABLE, BATTERY_WRITE, BATTERY_REPLY, UART_DISABLE, OTA_ENABLE, CONFIRM, OTA_FRAGMENT, OWNER_ENABLE, OWNER_STATUS, OWNER_DISABLE }
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final Set<String> found=new HashSet<>();
    private LinearLayout devices;
    private TextView status, deviceName, identity, review, progress;
    private ProgressBar activityProgress;
    private Button find, read, useRing, install, verify, firmwareFlip, firmwareStock, batteryCheckButton;
    private BluetoothLeScanner scanner;
    private ScanCallback scanCallback;
    private Runnable scanTimeout, operationTimeout, acceptedWrite;
    private BluetoothDevice selected;
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic hardwareChar, firmwareChar, uartTx, uartRx, otaTx, otaRx;
    private FirmwareCatalog.Entry target;
    private FirmwareImage reference;
    // Bundled reference bases are never assigned as install candidates.
    private FirmwareImage image;
    private FirmwareTransfer transfer;
    private String address="", hardware="", firmware="", betaTargetVersion=Protocol.ACCESSORY_FIRMWARE_51, message="Choose or check a ring to read its hardware and firmware.";
    private Step step=Step.NONE;
    private long sessionId, scanId, batteryAt=-1;
    private int battery=-1, attPayload=20;
    // Observation only: accepted current-GATT callbacks; retained across close/new attempts.
    private int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;
    private long connectionSessionId=-1,lastDisconnectSessionId=-1;
    // Observation only; raw callback metadata and at most one owned OTA fragment.
    private int writeCallbackResult=-1,writeCallbackInstanceId=-1;
    private long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1;
    private String writeCallbackUuid="",writeCallbackStep="";
    private boolean writeCallbackOtaTxMatch,writeCallbackPendingOta;
    private long otaAttemptId,otaAttemptSessionId=-1;
    private int otaAttemptFragmentBytes=-1;
    private String otaAttemptFragmentHex="";
    // Exact06->07 original-charger bench experiment only: one read-only status on this installation GATT.
    private HidTransfer ownerProbe;
    private BluetoothGatt ownerProbeGatt;
    private FirmwareImage ownerProbeImage;
    private long ownerProbeSession=-1;
    private Runnable ownerProbeAccepted;
    private boolean lastOwnerProbeKnown;
    private int lastOwnerProbeRole=-1,lastOwnerProbeSecurity=-1,lastOwnerProbeFlags=-1,lastOwnerProbeCore=-1,lastOwnerProbeToken=-1;
    private long lastOwnerProbeSession=-1;
    private boolean scanning, servicesVerified, otaSubscribed, preparing, batteryAccepted, batteryReceived, readback, destroyed, exclusiveConnection;
    private boolean batteryCheck=true;
    private boolean permissionScan;
    private AlertDialog confirmation;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        address=getSharedPreferences("ringlab",MODE_PRIVATE).getString(Protocol.RING_ADDRESS_PREF,"");
        if(Build.VERSION.SDK_INT>=30)getWindow().setDecorFitsSystemWindows(false);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setBackgroundColor(BLACK);
        root.setPadding(dp(20),dp(12),dp(20),dp(12));
        root.setOnApplyWindowInsetsListener((view,insets)->{
            if(Build.VERSION.SDK_INT>=30){
                Insets bars=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                root.setPadding(dp(20)+bars.left,dp(12)+bars.top,dp(20)+bars.right,dp(8)+bars.bottom);
            }else root.setPadding(dp(20)+insets.getSystemWindowInsetLeft(),dp(12)+insets.getSystemWindowInsetTop(),dp(20)+insets.getSystemWindowInsetRight(),dp(8)+insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout header=row();
        TextView logo=text(header,"PWNRing",23,TEXT);
        logo.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        SpannableString brand=new SpannableString("PWNRing");brand.setSpan(new ForegroundColorSpan(RED),0,3,0);
        logo.setText(brand);logo.setTypeface(Typeface.DEFAULT,Typeface.BOLD);logo.setLetterSpacing(.03f);
        Button done=button(header,"Done",false,()->onBackPressed());
        done.setLayoutParams(new LinearLayout.LayoutParams(dp(88),dp(48)));
        root.addView(header);
        text(root,"Ring setup",22,TEXT).setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        LinearLayout feedback=card(root);
        status=text(feedback,message,14,TEXT);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        activityProgress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        activityProgress.setProgressTintList(ColorStateList.valueOf(RED));activityProgress.setIndeterminateTintList(ColorStateList.valueOf(RED));
        feedback.addView(activityProgress,new LinearLayout.LayoutParams(-1,dp(4)));
        progress=text(feedback,"",12,MUTED);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setVerticalScrollBarEnabled(false);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout page=new LinearLayout(this);page.setOrientation(LinearLayout.VERTICAL);scroll.addView(page);
        LinearLayout device=card(page);
        text(device,"YOUR RING",10,MUTED).setLetterSpacing(.13f);
        deviceName=text(device,"No ring selected",19,TEXT);deviceName.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        identity=text(device,"",13,MUTED);
        LinearLayout actions=row();actions.setGravity(Gravity.TOP);device.addView(actions);
        read=button(actions,"Check ring",true,()->connectSelected(false));
        find=button(actions,"Find another ring",false,()->{
            if(scanning){stopScan();message="Search stopped. Choose a result or check your saved ring.";refresh();}else startScan();
        });
        LinearLayout.LayoutParams left=new LinearLayout.LayoutParams(0,dp(48),1);left.topMargin=dp(12);read.setLayoutParams(left);
        LinearLayout.LayoutParams right=new LinearLayout.LayoutParams(0,dp(48),1);right.topMargin=dp(12);right.leftMargin=dp(8);find.setLayoutParams(right);
        useRing=button(device,"Use this ring",true,this::saveSelectedRing);
        devices=new LinearLayout(this);devices.setOrientation(LinearLayout.VERTICAL);page.addView(devices);
        LinearLayout release=card(page);
        text(release,"PWNRING FIRMWARE",10,MUTED).setLetterSpacing(.13f);
        review=text(release,"",14,TEXT);
        LinearLayout firmwareChoices=row();release.addView(firmwareChoices);
        firmwareFlip=button(firmwareChoices,"FW51 · beta",false,()->selectBeta(Protocol.ACCESSORY_FIRMWARE_51));
        firmwareStock=button(firmwareChoices,"FW17 · original",false,()->selectBeta(Protocol.STOCK_FIRMWARE));
        LinearLayout.LayoutParams flip=new LinearLayout.LayoutParams(0,dp(48),1);flip.topMargin=dp(12);flip.leftMargin=dp(8);firmwareFlip.setLayoutParams(flip);
        LinearLayout.LayoutParams stock=new LinearLayout.LayoutParams(0,dp(48),1);stock.topMargin=dp(12);stock.leftMargin=dp(8);firmwareStock.setLayoutParams(stock);
        batteryCheckButton=button(release,"50% battery check: ON",false,()->{batteryCheck=!batteryCheck;refresh();});
        install=button(release,"Install firmware",true,()->prepareInstallation());
        verify=button(page,"Verify rebooted ring",false,()->connectSelected(true));
        setContentView(root);root.requestApplyInsets();refresh();
    }
    private LinearLayout row(){LinearLayout row=new LinearLayout(this);row.setOrientation(LinearLayout.HORIZONTAL);row.setBaselineAligned(false);row.setGravity(Gravity.CENTER_VERTICAL);return row;}
    private LinearLayout card(LinearLayout parent){
        LinearLayout card=new LinearLayout(this);card.setOrientation(LinearLayout.VERTICAL);card.setPadding(dp(16),dp(10),dp(16),dp(14));
        GradientDrawable bg=new GradientDrawable();bg.setColor(SURFACE);bg.setCornerRadius(dp(16));bg.setStroke(dp(1),HAIRLINE);card.setBackground(bg);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(12);lp.bottomMargin=dp(4);parent.addView(card,lp);return card;
    }
    private void selectCatalogTarget() {
        target=FirmwareCatalog.forHardware(hardware);reference=null;image=null;
        if(target==null){message="This hardware has no bundled firmware target.";return;}
        boolean latest=target.candidateAvailable(firmware),stock=target.experimentalAvailable(address,firmware,Protocol.STOCK_FIRMWARE);
        if(Protocol.ACCESSORY_FIRMWARE_51.equals(betaTargetVersion)&&!latest&&stock)betaTargetVersion=Protocol.STOCK_FIRMWARE;
        else if(Protocol.STOCK_FIRMWARE.equals(betaTargetVersion)&&!stock&&latest)betaTargetVersion=Protocol.ACCESSORY_FIRMWARE_51;
        try {
            reference=target.loadReference(name->getAssets().open(name));
            image=Protocol.ACCESSORY_FIRMWARE_51.equals(betaTargetVersion)||Protocol.ACCESSORY_FIRMWARE_50.equals(betaTargetVersion)||Protocol.ACCESSORY_FIRMWARE_49.equals(betaTargetVersion)||Protocol.ACCESSORY_FIRMWARE_48.equals(betaTargetVersion)||Protocol.ACCESSORY_FIRMWARE_47.equals(betaTargetVersion)||Protocol.ACCESSORY_FIRMWARE_46.equals(betaTargetVersion)?
                    target.loadCandidate(name->getAssets().open(name),firmware):
                    target.loadExperimental(name->getAssets().open(name),address,firmware,betaTargetVersion);
            if(image!=null&&!betaTargetVersion.equals(image.version))image=null;
            message=target.offlineOnly?"This model is available for offline testing.":"Ring checked.";
        }catch(Exception error){image=null;message="The bundled firmware could not be verified. Installation is disabled.";}
    }
    private void selectBeta(String version) {
        if(!Protocol.STOCK_FIRMWARE.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_46.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_47.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_48.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_49.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_50.equals(version)&&!Protocol.ACCESSORY_FIRMWARE_51.equals(version))return;
        betaTargetVersion=version;if(!hardware.isEmpty())selectCatalogTarget();refresh();
    }
    private boolean candidateReady() {
        return target!=null&&!target.offlineOnly&&image!=null&&
                (target.candidateAvailable(firmware)&&image.isApprovedFor(address,hardware,firmware)||
                 target.experimentalAvailable(address,firmware,image.version)&&image.isExperimentalFor(address,hardware,firmware));
    }
    private FirmwareImage.Release installRelease() {
        if(!candidateReady())return null;
        FirmwareImage.Release trial=image.experimentalReleaseFor(address,hardware,firmware);
        return trial!=null?trial:image.releaseFor(hardware,firmware);
    }
    private boolean flashBusy() {
        return transfer!=null&&(transfer.state()==FirmwareTransfer.State.TRANSFERRING||transfer.state()==FirmwareTransfer.State.WAITING_DISCONNECT);
    }
    private boolean awaitingReadback() {
        return transfer!=null&&transfer.state()==FirmwareTransfer.State.WAITING_READBACK;
    }
    private void scheduleReadback(FirmwareTransfer completed, long disconnectedSession) {
        handler.postDelayed(()->{
            if(!destroyed&&!isFinishing()&&completed==transfer&&sessionId==disconnectedSession&&
                    awaitingReadback()&&gatt==null&&step==Step.NONE)connectSelected(true);
        },3000);
    }
    private boolean normalStopped() { return RingService.running==null||!RingService.running.hasActiveConnection(); }
    private boolean permissions() {
        if(Build.VERSION.SDK_INT>=31)return checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN)==PackageManager.PERMISSION_GRANTED&&checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)==PackageManager.PERMISSION_GRANTED;
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)==PackageManager.PERMISSION_GRANTED;
    }
    private BluetoothAdapter adapter() {
        BluetoothManager manager=getSystemService(BluetoothManager.class); return manager==null?null:manager.getAdapter();
    }
    private void startScan() {
        if(destroyed||preparing||flashBusy())return;
        if(!permissions()){requestAccess(true);return;}
        if(waitForNormalConnection(()->startScan()))return;
        stopScan(); closeGatt(); devices.removeAllViews(); found.clear();
        try {
            BluetoothAdapter bluetooth=adapter();
            if(bluetooth==null||!bluetooth.isEnabled()){problem("Turn Bluetooth on in Android settings, then tap Find ring.");return;}
            scanner=bluetooth.getBluetoothLeScanner(); if(scanner==null){problem("Bluetooth scanning is unavailable");return;}
            final long scanSession=++scanId;
            scanCallback=new ScanCallback(){
                @Override public void onScanResult(int type,ScanResult result){handler.post(()->{
                    if(destroyed||!scanning||scanSession!=scanId||found.size()>=24)return;
                    try {
                        BluetoothDevice device=result.getDevice(); String address=device.getAddress();
                        String name=result.getScanRecord()==null?null:result.getScanRecord().getDeviceName();
                        if(name==null)name=device.getName(); if(name==null)name="Unnamed ring";
                        if(!plausible(name,address)||!found.add(address))return;
                        final String label=name;
                        button(devices,label+"\n"+address,false,()->{
                            if(preparing||flashBusy())return; stopScan(); selected=device; FirmwareActivity.this.address=address; hardware=firmware=""; connectSelected(false);
                        });
                    } catch(SecurityException error){problem("Nearby devices permission was removed");stopScan();}
                });}
                @Override public void onScanFailed(int code){handler.post(()->{if(scanSession==scanId){stopScan();problem("Ring scan failed ("+code+"). Try again after closing other Bluetooth apps.");}});}
            };
            scanning=true; message="Searching nearby for 10 seconds…"; refresh();
            scanner.startScan(null,new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),scanCallback);
            scanTimeout=()->{if(scanSession==scanId){stopScan();message=found.isEmpty()?"No rings found. Wake the ring and search again.":"Choose your ring.";refresh();}};
            handler.postDelayed(scanTimeout,10000);
        } catch(RuntimeException error){stopScan();problem("Could not start Bluetooth discovery. Check Nearby devices permission.");}
    }
    private static boolean plausible(String name,String address) {
        String n=name.toUpperCase(Locale.ROOT);
        return n.contains("R11C")||n.contains("R12")||n.contains("COLMI")||n.contains("ORBIT")||n.contains("PWN");
    }
    private void stopScan() {
        scanning=false;scanId++; if(scanTimeout!=null)handler.removeCallbacks(scanTimeout);scanTimeout=null;
        if(scanner!=null&&scanCallback!=null)try{scanner.stopScan(scanCallback);}catch(RuntimeException ignored){}
        scanner=null;scanCallback=null;
        if(find!=null)refresh();
    }
    private void requestAccess(boolean scan){
        permissionScan=scan;message="Allow Nearby devices to "+(scan?"find your ring.":"check your ring.");refresh();
        requestPermissions(Build.VERSION.SDK_INT>=31?new String[]{Manifest.permission.BLUETOOTH_SCAN,Manifest.permission.BLUETOOTH_CONNECT}:new String[]{Manifest.permission.ACCESS_FINE_LOCATION},PERMISSIONS);
    }
    private boolean waitForNormalConnection(Runnable action){
        if(normalStopped())return false;
        stopScan();closeGatt();message="Finishing current connection…";waitFor(Step.HARDWARE);refresh();
        final long session=sessionId;
        handler.postDelayed(new Runnable(){@Override public void run(){
            if(destroyed||session!=sessionId||step!=Step.HARDWARE||operationTimeout==null)return;
            if(normalStopped()){clearWait();step=Step.NONE;action.run();}else handler.postDelayed(this,200);
        }},200);return true;
    }
    private void connectSelected(boolean forReadback) {
        if(destroyed||preparing||flashBusy()||step!=Step.NONE||(!forReadback&&awaitingReadback()))return;
        if(forReadback&&!awaitingReadback()){problem("No completed installation is waiting for verification.");return;}
        if(!permissions()){readback=forReadback;requestAccess(false);return;}
        if(waitForNormalConnection(()->connectSelected(forReadback)))return;
        try {
            BluetoothAdapter bluetooth=adapter();
            if(bluetooth==null||!bluetooth.isEnabled()){problem("Turn Bluetooth on in Android settings, then tap Check ring.");return;}
            if(selected==null)selected=bluetooth.getRemoteDevice(address);
            stopScan();closeGatt();readback=forReadback;hardware=firmware="";target=null;reference=null;image=null;
            // Android HID may share read-only DIS checks, but installation still needs an exclusive link.
            BluetoothManager manager=getSystemService(BluetoothManager.class);
            exclusiveConnection=manager!=null&&manager.getConnectionState(selected,BluetoothProfile.GATT)==BluetoothProfile.STATE_DISCONNECTED;
            sessionId++; if(!forReadback)newTransfer();
            message=forReadback?"Reading identity after reboot…":"Connecting to read ring identity…";
            step=Step.HARDWARE;
            gatt=selected.connectGatt(this,false,callback,BluetoothDevice.TRANSPORT_LE);
            if(gatt==null){closeGatt();problem("Could not open the ring connection. Wake the ring and try again.");return;}
            waitFor(Step.HARDWARE);refresh();
        }catch(RuntimeException error){closeGatt();problem("Could not connect. Check Bluetooth and Nearby devices permission.");}
    }
    private boolean canSaveSelectedRing() {
        return !destroyed&&!scanning&&!preparing&&!flashBusy()&&!awaitingReadback()&&!readback&&step==Step.NONE&&
                gatt!=null&&normalStopped()&&Protocol.HARDWARE.equals(hardware)&&
                !address.isEmpty()&&!firmware.isEmpty()&&(Protocol.stockFirmware(firmware)||Protocol.supportedDevice(hardware,firmware)||Protocol.customFirmwareCandidate(firmware));
    }
    private void saveSelectedRing() {
        if(!canSaveSelectedRing())return;
        getSharedPreferences("ringlab",MODE_PRIVATE).edit().putString(Protocol.RING_ADDRESS_PREF,address).apply();
        closeGatt();
        finish();
    }
    private BluetoothGattCharacteristic unique(UUID uuid,int properties) {
        BluetoothGattCharacteristic result=null;
        for(BluetoothGattService service:gatt.getServices())for(BluetoothGattCharacteristic c:service.getCharacteristics())if(uuid.equals(c.getUuid())){
            if(result!=null||(c.getProperties()&properties)!=properties)throw new IllegalArgumentException("Ambiguous or unsupported Bluetooth characteristic");result=c;
        }
        if(result==null)throw new IllegalArgumentException("Required ring service is missing");return result;
    }
    private BluetoothGattDescriptor cccd(BluetoothGattCharacteristic c) {
        BluetoothGattDescriptor found=null;
        for(BluetoothGattDescriptor d:c.getDescriptors())if(Protocol.CCCD.equals(d.getUuid())){if(found!=null)throw new IllegalArgumentException("Ambiguous notification descriptor");found=d;}
        if(found==null)throw new IllegalArgumentException("Missing notification descriptor");return found;
    }
    private void readIdentity() {
        hardwareChar=unique(Protocol.HARDWARE_ID,BluetoothGattCharacteristic.PROPERTY_READ);
        firmwareChar=unique(Protocol.FIRMWARE_ID,BluetoothGattCharacteristic.PROPERTY_READ);
        if(!DIS.equals(hardwareChar.getService().getUuid())||!DIS.equals(firmwareChar.getService().getUuid()))throw new IllegalArgumentException("Identity is outside Device Information Service");
        waitFor(Step.HARDWARE);if(!gatt.readCharacteristic(hardwareChar))throw new IllegalStateException("Hardware read rejected");
    }
    private boolean verifyUpdateServices() {
        try {
            uartTx=unique(Protocol.WRITE,BluetoothGattCharacteristic.PROPERTY_WRITE);uartRx=unique(Protocol.NOTIFY,BluetoothGattCharacteristic.PROPERTY_NOTIFY);
            otaTx=unique(OTA_TX,BluetoothGattCharacteristic.PROPERTY_WRITE);otaRx=unique(OTA_RX,BluetoothGattCharacteristic.PROPERTY_NOTIFY);
            cccd(uartRx);cccd(otaRx);
            return true;
        } catch (IllegalArgumentException missingOrAmbiguous) {
            return false;
        }
    }
    private final BluetoothGattCallback callback=new BluetoothGattCallback(){
        @Override public void onConnectionStateChange(BluetoothGatt link,int result,int state){handler.post(()->{
            if(destroyed||link!=gatt)return;
            connectionResult=result;connectionState=state;connectionSessionId=sessionId;
            if(state==BluetoothProfile.STATE_DISCONNECTED){lastDisconnectResult=result;lastDisconnectState=state;lastDisconnectSessionId=sessionId;}
            exportState();
            if(result==BluetoothGatt.GATT_SUCCESS&&state==BluetoothProfile.STATE_CONNECTED){
                if(!link.discoverServices())abort("Could not discover ring services");
            }else if(state==BluetoothProfile.STATE_DISCONNECTED||result!=BluetoothGatt.GATT_SUCCESS){
                boolean updating=flashBusy();
                if(transfer!=null){
                    if(state==BluetoothProfile.STATE_DISCONNECTED)transfer.onDisconnected(sessionId);
                    else transfer.onTransportError(sessionId);
                }
                closeGatt();
                if(updating&&awaitingReadback())scheduleReadback(transfer,sessionId);
                message=transfer!=null&&transfer.flashStarted()?transfer.status():"Ring disconnected. Read identity again to reconnect.";refresh();
            }
        });}
        @Override public void onServicesDiscovered(BluetoothGatt link,int result){handler.post(()->{
            if(destroyed||link!=gatt)return;
            try{if(result!=BluetoothGatt.GATT_SUCCESS)throw new IllegalStateException();readIdentity();}catch(RuntimeException error){abort("Ring services could not be verified; no firmware command was sent.");}
        });}
        @Override public void onMtuChanged(BluetoothGatt link,int mtu,int result){handler.post(()->{
            if(destroyed||link!=gatt||step!=Step.MTU||!preparing)return;
            try{
                FirmwareImage.Release release=installRelease();
                if(result!=BluetoothGatt.GATT_SUCCESS||mtu<23||release==null)throw new IllegalArgumentException();
                attPayload=Math.min(mtu-3,244);
                if(attPayload<release.fragmentBytes)throw new IllegalArgumentException();
                beginBattery();
            }catch(RuntimeException error){abort("Bluetooth payload does not match this reviewed release; no OTA command was sent.");}
        });}
        @Override public void onCharacteristicRead(BluetoothGatt link,BluetoothGattCharacteristic c,int result){readDone(link,c,result,c.getValue());}
        @Override public void onCharacteristicRead(BluetoothGatt link,BluetoothGattCharacteristic c,byte[] value,int result){readDone(link,c,result,value);}
        private void readDone(BluetoothGatt link,BluetoothGattCharacteristic c,int result,byte[] value){byte[] copy=value==null?null:value.clone();handler.post(()->{
            if(destroyed||link!=gatt)return;
            try{
                if(result!=BluetoothGatt.GATT_SUCCESS)throw new IllegalArgumentException();
                if(step==Step.HARDWARE&&c==hardwareChar){hardware=ascii(copy);waitFor(Step.FIRMWARE);if(!link.readCharacteristic(firmwareChar))throw new IllegalStateException();}
                else if(step==Step.FIRMWARE&&c==firmwareChar){
                    firmware=ascii(copy);clearWait();step=Step.NONE;
                    boolean knownHardware=FirmwareImage.recognizedHardware(hardware);
                    servicesVerified=knownHardware&&verifyUpdateServices();
                    selectCatalogTarget();
                    if(knownHardware&&!servicesVerified&&!canSaveSelectedRing()){
                        message="Ring identity read. Required update services are unavailable.";
                    }
                    if(readback&&transfer!=null){transfer.onReadback(preflight());message=transfer.status();}refresh();
                }
            }catch(RuntimeException error){abort("Could not read a valid ring identity"+linkHint());}
        });}
        @Override public void onDescriptorWrite(BluetoothGatt link,BluetoothGattDescriptor d,int result){
            notificationDiagnostic("descriptor_callback",link,null,d,result);handler.post(()->{
            notificationDiagnostic("descriptor_dispatch",link,null,d,result);
            if(destroyed||link!=gatt||!preparing){notificationDiagnostic("descriptor_ignored",link,null,d,result);return;}
            notificationDiagnostic("descriptor_current",link,null,d,result);
            if(result!=BluetoothGatt.GATT_SUCCESS){abort("Notification setup failed before OTA start");return;}
            try{
                if(ownerProbe!=null){
                    if(!ownerProbeCurrent()||d!=cccd(uartRx))throw new IllegalStateException();
                    if(step==Step.OWNER_ENABLE){
                        clearWait();ownerProbe.setConnected(true);step=Step.OWNER_STATUS;
                        if(!ownerProbe.refresh())throw new IllegalStateException();
                    }else if(step==Step.OWNER_DISABLE){
                        if(!link.setCharacteristicNotification(uartRx,false))throw new IllegalStateException();
                        finishOwnerProbe();
                    }else throw new IllegalStateException();
                    return;
                }
                UUID uuid=d.getCharacteristic().getUuid();
                if(step==Step.UART_ENABLE&&Protocol.NOTIFY.equals(uuid)){batteryAccepted=batteryReceived=false;waitFor(Step.BATTERY_WRITE);write(uartTx,Protocol.frame(3),true);}
                else if(step==Step.UART_DISABLE&&Protocol.NOTIFY.equals(uuid)){link.setCharacteristicNotification(uartRx,false);waitFor(Step.OTA_ENABLE);subscribe(otaRx,true);}
                else if(step==Step.OTA_ENABLE&&OTA_RX.equals(uuid)){clearWait();otaSubscribed=true;step=Step.CONFIRM;preparing=false;confirmInstallation();}
            }catch(RuntimeException error){abort("Firmware preparation failed; no OTA command was started");}
        });}
        @Override public void onCharacteristicWrite(BluetoothGatt link,BluetoothGattCharacteristic c,int result){
            final Runnable callbackWrite=acceptedWrite;
            final long callbackSession=sessionId,callbackAttempt=otaAttemptId;
            notificationDiagnostic("characteristic_write_callback",link,c,null,result);handler.post(()->{
            notificationDiagnostic("characteristic_write_dispatch",link,c,null,result);
            if(destroyed||link!=gatt){notificationDiagnostic("characteristic_write_ignored",link,c,null,result);return;}
            notificationDiagnostic("characteristic_write_current",link,c,null,result);
            try{
                writeCallbackResult=result;writeCallbackStep=step.name();writeCallbackSessionId=sessionId;writeCallbackOtaTxMatch=c==otaTx;
                writeCallbackPendingOta=step==Step.OTA_FRAGMENT&&acceptedWrite!=null;
                writeCallbackOtaAttemptId=writeCallbackPendingOta&&otaAttemptSessionId==sessionId?otaAttemptId:-1;
                writeCallbackUuid="";writeCallbackInstanceId=-1;
                try{if(c!=null){writeCallbackUuid=c.getUuid().toString();writeCallbackInstanceId=c.getInstanceId();}}catch(RuntimeException ignored){}
                if(result!=BluetoothGatt.GATT_SUCCESS)exportState();
            }catch(RuntimeException ignored){}
            if(result!=BluetoothGatt.GATT_SUCCESS){
                if(ownerProbe==null&&step==Step.OTA_FRAGMENT&&c==otaTx&&acceptedWrite!=null&&acceptedWrite==callbackWrite&&
                        callbackSession==sessionId&&otaAttemptSessionId==sessionId&&callbackAttempt==otaAttemptId&&
                        transfer!=null&&transfer.onRebootWriteError(sessionId)){
                    acceptedWrite=null;step=Step.NONE;message=transfer.status();refresh();return;
                }
                abort("Bluetooth write failed; firmware outcome may be unknown if transfer had started");return;
            }
            if(ownerProbe!=null){
                if(!ownerProbeCurrent()){abort("Owner status connection changed; no OTA command was sent");return;}
                if(step==Step.OWNER_STATUS&&c==uartTx&&ownerProbeAccepted!=null){Runnable accepted=ownerProbeAccepted;ownerProbeAccepted=null;accepted.run();}
                return;
            }
            if(step==Step.BATTERY_WRITE&&c==uartTx){batteryAccepted=true;waitFor(Step.BATTERY_REPLY);if(batteryReceived)finishBattery();}
            else if(step==Step.OTA_FRAGMENT&&c==otaTx&&acceptedWrite!=null){Runnable accepted=acceptedWrite;acceptedWrite=null;step=Step.NONE;accepted.run();}
        });}
        @Override public void onCharacteristicChanged(BluetoothGatt link,BluetoothGattCharacteristic c){notification(link,c,c.getValue());}
        @Override public void onCharacteristicChanged(BluetoothGatt link,BluetoothGattCharacteristic c,byte[] value){notification(link,c,value);}
        private void notification(BluetoothGatt link,BluetoothGattCharacteristic c,byte[] value){byte[] copy=value==null?null:value.clone();notificationValueDiagnostic("notification_callback",link,c,copy);handler.post(()->{
            notificationValueDiagnostic("notification_dispatch",link,c,copy);
            if(destroyed||link!=gatt||copy==null)return;
            if(ownerProbe!=null){
                if(!ownerProbeCurrent()){abort("Owner status connection changed; no OTA command was sent");return;}
                if(step==Step.OWNER_STATUS&&c==uartRx)ownerProbe.onFrame(copy);
                return;
            }
            if(c==otaRx&&otaSubscribed&&transfer!=null){transfer.onAck(copy,sessionId);return;}
            if(c==uartRx&&(step==Step.BATTERY_WRITE||step==Step.BATTERY_REPLY)&&Protocol.valid(copy)&&copy[0]==3&&(copy[1]&255)<=100){
                battery=copy[1]&255;batteryAt=SystemClock.elapsedRealtime();batteryReceived=true;if(batteryAccepted)finishBattery();
            }
        });}
    };
    private void prepareInstallation() {
        if(destroyed||preparing||flashBusy()||gatt==null||!servicesVerified||!candidateReady())return;
        if(!normalStopped()){problem("Disconnect PWNRing before firmware preparation");return;}
        if(!exclusiveConnection){problem("Disconnect the ring from other Bluetooth apps and Android HID, then check it again before installation.");return;}
        try{
            FirmwareImage.Release release=installRelease();
            if(release==null||release.dataWithoutResponse&&(otaTx.getProperties()&BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE)==0)throw new IllegalArgumentException();
            preparing=true;battery=-1;batteryAt=-1;message="Preparing the firmware connection…";
            if(release.fragmentBytes>attPayload){waitFor(Step.MTU);if(!gatt.requestMtu(247))throw new IllegalStateException();}
            else beginBattery();
            refresh();
        }catch(RuntimeException error){abort("Authorized firmware transport could not be prepared");}
    }
    private void beginBattery() {
        if(gatt==null||!servicesVerified||!candidateReady()||!normalStopped()||!exclusiveConnection)throw new IllegalStateException();
        if(image.isExternalPowerBenchFor(address,hardware,firmware)){
            message="Preparing the exact original-charger bench update; battery remains unavailable.";
            waitFor(Step.OTA_ENABLE);subscribe(otaRx,true);return;
        }
        message="Checking a fresh battery reading before installation…";
        waitFor(Step.UART_ENABLE);subscribe(uartRx,true);
    }
    private void finishBattery() {
        if(!preparing||!batteryAccepted||!batteryReceived)return;
        if(battery<50&&!allowLowBattery()){abort("Charge the ring to at least 50% or turn the 50% battery check OFF. No OTA command was sent.");return;}
        try{waitFor(Step.UART_DISABLE);subscribe(uartRx,false);}catch(RuntimeException error){abort("Could not finish the battery check");}
    }
    private boolean allowLowBattery() {
        // shortcut: the override is session-only, add signed policy before production use.
        return !batteryCheck&&battery>=0&&battery<50&&candidateReady();
    }
    private void subscribe(BluetoothGattCharacteristic c,boolean enable) {
        notificationDiagnostic("subscribe_begin:"+enable,gatt,c,null,-1);
        if(!gatt.setCharacteristicNotification(c,enable))throw new IllegalStateException();
        notificationDiagnostic("subscribe_local_enabled:"+enable,gatt,c,null,0);
        BluetoothGattDescriptor d=cccd(c);byte[] bytes=enable?BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE:BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE;
        boolean accepted;if(Build.VERSION.SDK_INT>=33){int result=gatt.writeDescriptor(d,bytes);notificationDiagnostic("subscribe_submit:"+enable,gatt,c,d,result);accepted=result==BluetoothStatusCodes.SUCCESS;}
        else{d.setValue(bytes);accepted=gatt.writeDescriptor(d);notificationDiagnostic("subscribe_submit_legacy:"+enable,gatt,c,d,accepted?0:-1);}if(!accepted)throw new IllegalStateException();
    }
    private void notificationDiagnostic(String event,BluetoothGatt link,BluetoothGattCharacteristic characteristic,BluetoothGattDescriptor descriptor,int result) {
        try{
            BluetoothGattCharacteristic c=characteristic!=null?characteristic:descriptor==null?null:descriptor.getCharacteristic();
            BluetoothGattService service=c==null?null:c.getService();
            android.util.Log.i("PWNRingFW","notification event="+event+" atMs="+SystemClock.elapsedRealtime()+" session="+sessionId+" currentLink="+(link==gatt)+" preparing="+preparing+" destroyed="+destroyed+" step="+step+" result="+result+" service="+(service==null?"none":service.getUuid())+" serviceInstance="+(service==null?-1:service.getInstanceId())+" characteristic="+(c==null?"none":c.getUuid())+" characteristicInstance="+(c==null?-1:c.getInstanceId())+" uartTxMatch="+(c==uartTx)+" uartRxMatch="+(c==uartRx)+" otaTxMatch="+(c==otaTx)+" otaRxMatch="+(c==otaRx)+" descriptor="+(descriptor==null?"none":descriptor.getUuid()));
        }catch(RuntimeException ignored){}
    }
    private void notificationValueDiagnostic(String event,BluetoothGatt link,BluetoothGattCharacteristic c,byte[] value) {
        try{
            boolean valid=Protocol.valid(value);
            String batteryValue=valid&&value[0]==3&&(value[1]&255)<=100?" batteryPercent="+(value[1]&255):"";
            notificationDiagnostic(event+" length="+(value==null?-1:value.length)+" protocolValid="+valid+batteryValue,link,c,null,-1);
        }catch(RuntimeException ignored){}
    }
    private void observeOtaFragment(byte[] bytes) {
        try{
            otaAttemptId++;otaAttemptSessionId=sessionId;otaAttemptFragmentBytes=bytes==null?-1:bytes.length;
            StringBuilder hex=new StringBuilder();if(bytes!=null)for(int i=0;i<Math.min(20,bytes.length);i++){int v=bytes[i]&255;hex.append("0123456789abcdef".charAt(v>>>4)).append("0123456789abcdef".charAt(v&15));}otaAttemptFragmentHex=hex.toString();
        }catch(RuntimeException ignored){}
    }
    private void write(BluetoothGattCharacteristic c,byte[] bytes,boolean response) {
        if(c==otaTx&&step==Step.OTA_FRAGMENT&&acceptedWrite!=null)observeOtaFragment(bytes);
        int type=response?BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT:BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE;
        boolean accepted;if(Build.VERSION.SDK_INT>=33)accepted=gatt.writeCharacteristic(c,bytes,type)==BluetoothStatusCodes.SUCCESS;
        else{c.setWriteType(type);c.setValue(bytes);accepted=gatt.writeCharacteristic(c);}if(!accepted)throw new IllegalStateException();
    }
    private void confirmInstallation() {
        if(destroyed||isFinishing()||image==null||gatt==null)return;
        message="Ready for your final confirmation";refresh();
        final FirmwareImage selectedImage=image;final boolean trial=image.isExperimentalFor(address,hardware,firmware);
        final boolean external=image.isExternalPowerBenchFor(address,hardware,firmware);
        if(external&&!transfer.hasExternalBenchPowerAttestation(selectedImage)){
            String power="OPENED BENCH ONLY. Battery reading is unavailable and will not be substituted.\n\n"+address+"\n"+hardware+"\nFrom: "+firmware+"\nTo: "+image.version+"\nSHA-256: "+image.sha256+
                    "\n\nConfirm that the ORIGINAL CHARGER is connected, and DPS is OFF and disconnected. This is your statement; the app does not measure power or battery. It expires after 30 seconds and is consumed by one start attempt. No OTA command is sent by this confirmation.";
            confirmation=new AlertDialog.Builder(this).setTitle("Confirm original charger").setMessage(power)
                .setNegativeButton("Cancel",(d,w)->abort("Cancelled before any OTA command was sent"))
                .setPositiveButton("Original charger connected; DPS disconnected",(d,w)->{
                    if(destroyed||step!=Step.CONFIRM||gatt==null||image!=selectedImage||!candidateReady())return;
                    if(!transfer.attestExternalBenchPower(selectedImage,true)){message="Original-charger attestation did not match the current exact bench session";refresh();return;}
                    confirmInstallation();
                }).create();
            confirmation.setCanceledOnTouchOutside(false);confirmation.setOnCancelListener(d->abort("Cancelled before any OTA command was sent"));confirmation.show();return;
        }
        String details=(external?"OPENED BENCH UPDATE ONLY. Experimental update for this opened bench ring. Production release approval remains pending.\n\n":trial?"USER-AUTHORIZED BETA. This exact saved ring and stock firmware only. Production release approval remains pending.\n\n":"")+address+"\n"+hardware+"\nFrom: "+firmware+"\nTo: "+image.version+(external?"\nBattery: unavailable (not substituted)\nPower: operator-confirmed ORIGINAL CHARGER connected; DPS OFF and disconnected":"\nBattery: "+battery+"%\n50% battery check: "+(batteryCheck?"ON":"OFF — low-battery flash risk accepted"))+"\nSHA-256: "+image.sha256+(trial?"\nTransport: 20-byte WRITE_REQUEST only":"")+"\n\nKeep this screen open. Do not disconnect, close the app, or power off the ring during transfer. Stopping after transfer begins does not restore the old firmware.";
        if(external)details+="\n\nBench checksum and fresh identity readback do not independently prove native bytes or boot. UART byte/boot proof is separate.";
        confirmation=new AlertDialog.Builder(this).setTitle(external?"Start bench firmware update?":trial?"Install beta firmware?":"Install reviewed firmware?").setMessage(details)
            .setNegativeButton("Cancel",(d,w)->abort("Cancelled before any OTA command was sent"))
            .setPositiveButton("Install",(d,w)->{
                if(destroyed||step!=Step.CONFIRM||gatt==null||image!=selectedImage||!candidateReady())return;
                if(external){
                    try{beginOwnerProbe(selectedImage);}catch(RuntimeException error){abort("Fresh owner status could not be checked; no OTA command was sent");}
                    return;
                }
                step=Step.NONE;
                if(trial?transfer.startExperimental(image,true):transfer.start(image,true))getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                message=transfer.status();refresh();
            }).create();
        confirmation.setCanceledOnTouchOutside(false);confirmation.setOnCancelListener(d->abort("Cancelled before any OTA command was sent"));confirmation.show();
    }
    private boolean ownerProbeCurrent() {
        return ownerProbe!=null&&!destroyed&&gatt!=null&&gatt==ownerProbeGatt&&sessionId==ownerProbeSession&&
                image==ownerProbeImage&&candidateReady()&&image.isExternalPowerBenchFor(address,hardware,firmware)&&
                servicesVerified&&otaSubscribed&&normalStopped()&&exclusiveConnection&&preparing&&transfer!=null&&
                transfer.hasExternalBenchPowerAttestation(ownerProbeImage);
    }
    private void beginOwnerProbe(FirmwareImage selectedImage) {
        if(step!=Step.CONFIRM||preparing||ownerProbe!=null||gatt==null||image!=selectedImage||!candidateReady()||
                !image.isExternalPowerBenchFor(address,hardware,firmware)||!servicesVerified||!otaSubscribed||
                !normalStopped()||!exclusiveConnection||transfer==null||!transfer.hasExternalBenchPowerAttestation(selectedImage))throw new IllegalStateException();
        lastOwnerProbeKnown=false;lastOwnerProbeRole=lastOwnerProbeSecurity=lastOwnerProbeFlags=lastOwnerProbeCore=lastOwnerProbeToken=-1;lastOwnerProbeSession=sessionId;
        preparing=true;ownerProbeGatt=gatt;ownerProbeImage=selectedImage;ownerProbeSession=sessionId;
        final android.content.SharedPreferences prefs=getSharedPreferences("ringlab",MODE_PRIVATE);
        ownerProbe=new HidTransfer(new HidTransfer.Port(){
            @Override public void send(byte[] frame,Runnable accepted){
                if(!ownerProbeCurrent()||step!=Step.OWNER_STATUS||ownerProbeAccepted!=null||
                        frame==null||frame.length!=16||(frame[2]&255)!=HidTransfer.STATUS||!ownerProbe.isCurrentRequest(frame))throw new IllegalStateException();
                int token=(frame[3]&255)|((frame[4]&255)<<8);
                if(!prefs.edit().putInt("hid_token_high_water",token).commit())throw new IllegalStateException("Could not persist HID token");
                lastOwnerProbeToken=token;ownerProbeAccepted=accepted;write(uartTx,frame,true);
            }
            @Override public void schedule(Runnable action,long delay){handler.postDelayed(action,delay);}
            @Override public void cancel(Runnable action){handler.removeCallbacks(action);}
            @Override public boolean canQuery(){return ownerProbeCurrent()&&step==Step.OWNER_STATUS;}
            @Override public boolean canControl(){return false;}
            @Override public boolean canArm(){return Protocol.supportsHidArm(firmware);}
            @Override public void changed(){ownerProbeChanged();}
        },Math.max(0,Math.min(65535,prefs.getInt("hid_token_high_water",0))));
        message="Checking a fresh encrypted owner status on this firmware connection…";
        waitFor(Step.OWNER_ENABLE);subscribe(uartRx,true);
    }
    private void ownerProbeChanged() {
        if(ownerProbe==null||step!=Step.OWNER_STATUS||ownerProbe.isBusy())return;
        lastOwnerProbeKnown=ownerProbe.isStatusKnown();
        if(lastOwnerProbeKnown){lastOwnerProbeRole=ownerProbe.getRole();lastOwnerProbeSecurity=ownerProbe.getSecurityLevel();lastOwnerProbeFlags=ownerProbe.getFlags();lastOwnerProbeCore=ownerProbe.getCoreStatus();}
        if(!ownerProbeCurrent()||!ownerProbe.isStatusKnown()||ownerProbe.getCompletedOperation()!=HidTransfer.STATUS){
            abort("Fresh owner status failed; no OTA command was sent");return;
        }
        int flags=ownerProbe.getFlags(),security=ownerProbe.getSecurityLevel();
        if(ownerProbe.getRole()!=1||!(security==4||security==5||security==7||security==8)||
                (flags&(HidTransfer.RAM|HidTransfer.OWNER_CLAIMED))!=(HidTransfer.RAM|HidTransfer.OWNER_CLAIMED)||
                (flags&(HidTransfer.HID_MODE|HidTransfer.ARMED|HidTransfer.PAIR_WINDOW))!=0||ownerProbe.getCoreStatus()==2){
            abort("This firmware connection is not an idle encrypted owner; no OTA command was sent");return;
        }
        try{waitFor(Step.OWNER_DISABLE);subscribe(uartRx,false);}
        catch(RuntimeException error){abort("Owner status notification cleanup failed; no OTA command was sent");}
    }
    private void finishOwnerProbe() {
        if(!ownerProbeCurrent()||step!=Step.OWNER_DISABLE||!ownerProbe.isStatusKnown()||
                ownerProbe.getCompletedOperation()!=HidTransfer.STATUS)throw new IllegalStateException();
        FirmwareImage selectedImage=ownerProbeImage;
        clearWait();clearOwnerProbe();preparing=false;step=Step.NONE;
        if(transfer.startExperimental(selectedImage,true))getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        message=transfer.status();refresh();
    }
    private void clearOwnerProbe() {
        HidTransfer old=ownerProbe;ownerProbe=null;ownerProbeGatt=null;ownerProbeImage=null;ownerProbeSession=-1;ownerProbeAccepted=null;
        if(old!=null)old.setConnected(false);
    }
    private void newTransfer() {
        transfer=new FirmwareTransfer(new FirmwareTransfer.Port(){
            @Override public void send(byte[] fragment,boolean response,Runnable accepted){
                if(destroyed||gatt==null||acceptedWrite!=null||!candidateReady()||!normalStopped()||!exclusiveConnection)throw new IllegalStateException();
                acceptedWrite=accepted;step=Step.OTA_FRAGMENT;
                try{write(otaTx,fragment,response);}catch(RuntimeException error){acceptedWrite=null;step=Step.NONE;throw error;}
            }
            @Override public void schedule(Runnable action,long delay){handler.postDelayed(action,delay);}
            @Override public void cancel(Runnable action){handler.removeCallbacks(action);}
            @Override public FirmwareTransfer.Preflight currentPreflight(){return preflight();}
            @Override public long nowMs(){return SystemClock.elapsedRealtime();}
            @Override public boolean allowLowBattery(){return FirmwareActivity.this.allowLowBattery();}
            @Override public void changed(){if(!destroyed){if(transfer.state()==FirmwareTransfer.State.FAILED){acceptedWrite=null;step=Step.NONE;}message=transfer.status();refresh();}}
        });
    }
    private FirmwareTransfer.Preflight preflight() {
        return new FirmwareTransfer.Preflight(address,hardware,firmware,battery,batteryAt,sessionId,attPayload,servicesVerified&&gatt!=null,otaSubscribed,normalStopped()&&exclusiveConnection);
    }
    private void waitFor(Step next) {
        clearWait();step=next;final long session=sessionId;
        operationTimeout=()->{if(!destroyed&&session==sessionId&&step==next)abort("Ring operation timed out; no automatic retry will be made"+linkHint());};handler.postDelayed(operationTimeout,10000);refresh();
    }
    private void clearWait(){if(operationTimeout!=null)handler.removeCallbacks(operationTimeout);operationTimeout=null;}
    private void closeGatt() {
        clearOwnerProbe();
        if(transfer!=null)transfer.clearBenchPowerAttestation();
        clearWait();acceptedWrite=null;preparing=false;servicesVerified=otaSubscribed=exclusiveConnection=false;step=Step.NONE;battery=-1;batteryAt=-1;attPayload=20;
        BluetoothGatt old=gatt;gatt=null;if(old!=null){try{old.disconnect();}catch(RuntimeException ignored){}try{old.close();}catch(RuntimeException ignored){}}
    }
    private void abort(String reason) {
        if(transfer!=null&&transfer.flashStarted()){transfer.onTransportError(sessionId);}
        closeGatt();message=reason;refresh();
    }
    private void problem(String reason){message=reason;refresh();}
    private String linkHint(){return exclusiveConnection?"":" · Android Bluetooth is holding the ring as an input device — open its settings and Unpair it, then tap Check ring again";}
    private void writeFirmwareFile(File path,byte[] data,boolean immutable)throws java.io.IOException {
        // All exports run on the Activity thread; completed receipts are never replaced.
        if(immutable&&path.exists())return;
        AtomicFile file=new AtomicFile(path);FileOutputStream out=null;
        try{out=file.startWrite();out.write(data);file.finishWrite(out);}
        catch(java.io.IOException|RuntimeException error){if(out!=null)file.failWrite(out);throw error;}
    }
    private void exportState() {
        try {
            JSONObject state=new JSONObject();state.put("state",transfer==null?"NONE":transfer.state().name()).put("status",message)
                .put("acknowledgedBytes",transfer==null?0:transfer.acknowledgedBytes()).put("totalBytes",transfer==null?0:transfer.totalBytes())
                .put("sessionId",sessionId).put("address",address).put("hardware",hardware).put("firmware",firmware)
                .put("connectionResult",connectionResult).put("connectionState",connectionState).put("connectionSessionId",connectionSessionId)
                .put("lastDisconnectResult",lastDisconnectResult).put("lastDisconnectState",lastDisconnectState).put("lastDisconnectSessionId",lastDisconnectSessionId)
                .put("writeCallbackResult",writeCallbackResult).put("writeCallbackUuid",writeCallbackUuid).put("writeCallbackInstanceId",writeCallbackInstanceId)
                .put("writeCallbackStep",writeCallbackStep).put("writeCallbackSessionId",writeCallbackSessionId).put("writeCallbackOtaTxMatch",writeCallbackOtaTxMatch)
                .put("writeCallbackPendingOta",writeCallbackPendingOta).put("writeCallbackOtaAttemptId",writeCallbackOtaAttemptId)
                .put("otaAttemptId",otaAttemptId).put("otaAttemptSessionId",otaAttemptSessionId)
                .put("otaAttemptFragmentBytes",otaAttemptFragmentBytes).put("otaAttemptFragmentHex",otaAttemptFragmentHex)
                .put("lastOwnerProbeKnown",lastOwnerProbeKnown).put("lastOwnerProbeRole",lastOwnerProbeRole).put("lastOwnerProbeSecurity",lastOwnerProbeSecurity)
                .put("lastOwnerProbeFlags",lastOwnerProbeFlags).put("lastOwnerProbeCore",lastOwnerProbeCore).put("lastOwnerProbeSession",lastOwnerProbeSession).put("lastOwnerProbeToken",lastOwnerProbeToken)
                .put("battery",battery).put("batteryReadAtMs",batteryAt).put("batteryCheck50Percent",batteryCheck).put("flashStarted",transfer!=null&&transfer.flashStarted())
                .put("finalized",transfer!=null&&transfer.transferFinalized()).put("readback",readback).put("step",step.name())
                .put("updatedAtMs",SystemClock.elapsedRealtime());
            Map<String,Object> evidence=transfer==null?Collections.emptyMap():transfer.evidence();
            state.put("transaction",evidence.isEmpty()?JSONObject.NULL:new JSONObject(evidence));
            if(!evidence.isEmpty()){
                String id=(String)evidence.get("transaction_id");byte[] encoded=new JSONObject(evidence).toString().getBytes(StandardCharsets.UTF_8);
                writeFirmwareFile(new File(getFilesDir(),"firmware-progress-"+id+".json"),encoded,false);
                if(transfer.state()==FirmwareTransfer.State.VERIFIED)writeFirmwareFile(new File(getFilesDir(),"firmware-install-"+id+".json"),encoded,true);
            }
            writeFirmwareFile(new File(getFilesDir(),"firmware-state.json"),state.toString().getBytes(StandardCharsets.UTF_8),false);
        }catch(Exception ignored){}
    }
    private void refresh() {
        if(destroyed||status==null)return;
        exportState();
        boolean locked=preparing||flashBusy()||step!=Step.NONE;
        boolean awaitingReadback=awaitingReadback();
        enabled(find,!locked&&!awaitingReadback);enabled(read,!address.isEmpty()&&!locked&&!scanning&&!awaitingReadback);
        useRing.setVisibility(canSaveSelectedRing()?View.VISIBLE:View.GONE);
        find.setText(scanning?"Stop search":"Find another ring");
        read.setText(locked&&!preparing&&!flashBusy()?"Checking…":hardware.isEmpty()?"Check ring":"Check again");
        for(int i=0;i<devices.getChildCount();i++)enabled(devices.getChildAt(i),!locked&&!awaitingReadback);
        deviceName.setText(address.isEmpty()?"No ring selected":"Selected ring");
        identity.setText((address.isEmpty()?"Find a nearby ring, check it, then tap Use this ring.":address)+"\n"+(hardware.isEmpty()?"Hardware and firmware not checked yet.":hardware+"\n"+firmware+(gatt==null?" · last read":"")));
        String reason=target!=null&&target.offlineOnly?"Offline testing only.":
                !hardware.isEmpty()&&target==null?"Unsupported ring hardware.":
                !candidateReady()?"No firmware update available for this ring.":image.blockReason(hardware,firmware);
        if(candidateReady()){reason=image.isExperimentalFor(address,hardware,firmware)?
                (image.isExternalPowerBenchFor(address,hardware,firmware)?"Opened bench update: ":"User-authorized test firmware: ")+image.version+"\nBound to this selected R11C address and exact source version.\nProduction release approval pending.\nSHA-256: "+image.sha256:
                "Approved package: "+image.version+"\n"+reason;if(!exclusiveConnection)reason+="\nDisconnect other Bluetooth links, then check again before installing.";}
        review.setText(reason);
        boolean fw51Choice=target!=null&&FirmwareImage.hasCandidateTo(hardware,firmware,Protocol.ACCESSORY_FIRMWARE_51);
        boolean stockChoice=target!=null&&target.experimentalAvailable(address,firmware,Protocol.STOCK_FIRMWARE);
        firmwareFlip.setVisibility(View.VISIBLE);firmwareStock.setVisibility(View.VISIBLE);
        firmwareFlip.setText((Protocol.ACCESSORY_FIRMWARE_51.equals(betaTargetVersion)?"✓ ":"")+"FW51 · beta");
        firmwareFlip.setTextColor(Protocol.ACCESSORY_FIRMWARE_51.equals(betaTargetVersion)?RED:TEXT);
        firmwareStock.setText((Protocol.STOCK_FIRMWARE.equals(betaTargetVersion)?"✓ ":"")+"FW17 · original");
        firmwareStock.setTextColor(Protocol.STOCK_FIRMWARE.equals(betaTargetVersion)?RED:TEXT);
        enabled(firmwareFlip,fw51Choice&&!locked);enabled(firmwareStock,stockChoice&&!locked);
        batteryCheckButton.setText("50% battery check: "+(batteryCheck?"ON":"OFF"));enabled(batteryCheckButton,!locked&&!awaitingReadback);
        enabled(install,!locked&&gatt!=null&&servicesVerified&&candidateReady()&&normalStopped()&&exclusiveConnection);
        install.setText(candidateReady()?(image.isExternalPowerBenchFor(address,hardware,firmware)?"Install bench update":image.isExperimentalFor(address,hardware,firmware)?"Install beta firmware":"Install firmware"):"Installation unavailable");
        verify.setText(image!=null&&image.isExternalPowerBenchFor(address,hardware,firmware)?"Read bench reconnect identity":"Verify rebooted ring");
        verify.setVisibility(awaitingReadback?View.VISIBLE:View.GONE);enabled(verify,!locked&&awaitingReadback);
        int total=transfer==null?0:transfer.totalBytes();
        activityProgress.setVisibility(locked||scanning?View.VISIBLE:View.GONE);
        activityProgress.setIndeterminate(!flashBusy()||total==0);
        if(total>0){activityProgress.setMax(total);activityProgress.setProgress(transfer.acknowledgedBytes());}
        String detail=total>0?transfer.acknowledgedBytes()+" / "+total+" bytes acknowledged":scanning?"Select a result below, or stop searching.":locked?"Keep the ring nearby. This can take up to 10 seconds.":"";
        progress.setText(detail);progress.setVisibility(detail.isEmpty()?View.GONE:View.VISIBLE);
        status.setText(message);
        if(!flashBusy()&&!awaitingReadback)getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }
    @Override protected void onResume(){super.onResume();refresh();}
    @Override public void onRequestPermissionsResult(int code,String[] permissions,int[] results) {
        super.onRequestPermissionsResult(code,permissions,results);
        if(code==PERMISSIONS){if(permissions()){if(permissionScan)startScan();else connectSelected(readback);}else problem("Nearby devices permission is required. Tap Check ring or Find another ring to try again.");}
    }
    @Override public void onBackPressed(){
        if(flashBusy()){new AlertDialog.Builder(this).setTitle("Firmware transfer is active").setMessage("Keep this screen open and the ring powered. Closing now can leave an unverified firmware state.").setPositiveButton("Stay here",null).show();return;}super.onBackPressed();
    }
    @Override protected void onStop(){stopScan();if(!flashBusy()&&!awaitingReadback()){if(confirmation!=null)confirmation.dismiss();closeGatt();}super.onStop();}
    @Override protected void onDestroy(){destroyed=true;if(transfer!=null&&transfer.flashStarted())transfer.onTransportError(sessionId);stopScan();closeGatt();exportState();handler.removeCallbacksAndMessages(null);if(confirmation!=null)confirmation.dismiss();super.onDestroy();}
    private static String ascii(byte[] bytes) {
        if(bytes==null||bytes.length==0||bytes.length>64)throw new IllegalArgumentException();int length=bytes.length;while(length>0&&bytes[length-1]==0)length--;
        if(length==0)throw new IllegalArgumentException();for(int i=0;i<length;i++)if(bytes[i]<0x20||bytes[i]>0x7e)throw new IllegalArgumentException();return new String(bytes,0,length,StandardCharsets.US_ASCII);
    }
    private TextView text(LinearLayout parent,String value,int size,int color){TextView view=new TextView(this);view.setText(value);view.setTextColor(color);view.setTextSize(size);view.setLineSpacing(dp(3),1);view.setPadding(0,dp(5),0,dp(5));parent.addView(view);return view;}
    private Button button(LinearLayout parent,String label,boolean primary,Runnable action){
        Button b=new Button(this);b.setText(label);b.setAllCaps(false);b.setTextColor(primary?BLACK:TEXT);b.setTextSize(13);
        b.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));b.setMinHeight(dp(48));b.setMinimumHeight(dp(48));b.setMinWidth(0);b.setMinimumWidth(0);b.setPadding(dp(10),dp(6),dp(10),dp(6));b.setStateListAnimator(null);b.setElevation(0);
        GradientDrawable bg=new GradientDrawable();bg.setColor(primary?RED:BLACK);bg.setCornerRadius(dp(12));bg.setStroke(dp(1),primary?RED:HAIRLINE);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x44ff1744),bg,null));b.setOnClickListener(v->action.run());
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(10);parent.addView(b,lp);return b;
    }
    private void enabled(View view,boolean enabled){view.setEnabled(enabled);view.setAlpha(enabled?1:.42f);}
    private int dp(float value){return Math.round(value*getResources().getDisplayMetrics().density);}
}
