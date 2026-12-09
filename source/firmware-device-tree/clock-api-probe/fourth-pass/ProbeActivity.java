package com.bako.pwnringstockprobe;

import android.Manifest;
import android.app.Activity;
import android.bluetooth.*;
import android.content.pm.PackageManager;
import android.os.*;
import android.view.WindowManager;
import android.widget.*;
import com.bako.ringlab.Protocol;
import org.json.JSONObject;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class ProbeActivity extends Activity {
    private static final UUID HID=uuid("1812"),REPORT=uuid("2a4d"),MAP=uuid("2a4b"),REFERENCE=uuid("2908");
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final ArrayDeque<Op> queue=new ArrayDeque<>();
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic tx,rx;
    private Op active;
    private TextView status,detail;
    private Button refresh;
    private String hardware="",firmware="",expectedFirmware=ProbePlan.FIRMWARE;
    private boolean validated,closed=true;
    private int nextId,completed;
    private byte[] originalCccd;
    private boolean started;
    private final java.io.ByteArrayOutputStream rom = new java.io.ByteArrayOutputStream();
    private final Runnable timeout=()->{if(active==null)return;record("timeout",active,-1,null);boolean fatal=active.required||(active.kind==3&&!active.acked);active=null;if(fatal)finishProbe("Required operation timed out");else pump();};
    private final Runnable overallTimeout=()->finishProbe("Overall probe timeout");

    private static final class Op {
        int id,kind; // 0 characteristic read,1 descriptor read,2 UART CCCD subscribe,3 stock read request
        BluetoothGattCharacteristic characteristic;BluetoothGattDescriptor descriptor;
        byte[] value;boolean required,acked,responded;
        String label;
    }
    private static UUID uuid(String value){return UUID.fromString("0000"+value+"-0000-1000-8000-00805f9b34fb");}
    private static String hex(byte[] value){if(value==null)return "";StringBuilder s=new StringBuilder();for(byte b:value)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();}
    private static String ascii(byte[] value){return new String(value,StandardCharsets.US_ASCII).replace("\u0000","");}
    private void record(String event,Op op,int result,byte[] value){
        try{
            JSONObject item=new JSONObject().put("timeMs",System.currentTimeMillis()).put("event",event).put("status",result);
            if(op!=null){item.put("opId",op.id).put("kind",op.kind).put("label",op.label);BluetoothGattCharacteristic c=op.characteristic;
                if(c!=null)item.put("service",c.getService().getUuid()).put("serviceInstance",c.getService().getInstanceId()).put("characteristic",c.getUuid()).put("characteristicInstance",c.getInstanceId()).put("properties",c.getProperties());
                if(op.descriptor!=null)item.put("descriptor",op.descriptor.getUuid());
                if(op.kind==3)item.put("request",hex(op.value));
                if(op.descriptor!=null&&REFERENCE.equals(op.descriptor.getUuid())&&result==0&&value!=null&&value.length>=2)item.put("reportId",value[0]&255).put("reportType",value[1]&255);
            }
            if("session_start".equals(event))item.put("address",Protocol.ADDRESS).put("expectedHardware",Protocol.HARDWARE).put("expectedFirmware",expectedFirmware);
            if("bond_state".equals(event))item.put("bondState",result);
            if(value!=null)item.put("value",hex(value));
            try(FileOutputStream out=openFileOutput("trace.jsonl",MODE_APPEND)){out.write((item+"\n").getBytes(StandardCharsets.UTF_8));}
            if(detail!=null)detail.setText(item.toString());
        }catch(Exception error){android.util.Log.e("OrbitGestureProbe","trace",error);}
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        
        LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(24,64,24,24);
        status=new TextView(this);status.setTextSize(22);root.addView(status);
        TextView info=new TextView(this);info.setText("Read-only clock API identification. Reads fixed identity guards and verified clock-only code, literals, patch pointers, read-only OS selection/tick-rate metadata and clock arithmetic, twice.\nExpected "+Protocol.HARDWARE+" / "+expectedFirmware+"\nTrace: app-private files/trace.jsonl");root.addView(info);
        refresh=new Button(this);refresh.setText("Close");refresh.setOnClickListener(v->finish());root.addView(refresh);
        detail=new TextView(this);detail.setTextIsSelectable(true);ScrollView scroll=new ScrollView(this);scroll.addView(detail);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(root);
        if(Build.VERSION.SDK_INT>=31&&checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)!=PackageManager.PERMISSION_GRANTED){status.setText("Allow Nearby devices");requestPermissions(new String[]{Manifest.permission.BLUETOOTH_CONNECT},1);}
        else startProbe();
    }
    @Override public void onRequestPermissionsResult(int request,String[] permissions,int[] results){super.onRequestPermissionsResult(request,permissions,results);if(request==1&&results.length>0&&results[0]==PackageManager.PERMISSION_GRANTED)startProbe();else{status.setText("Nearby devices permission denied");record("permission_denied",null,-1,null);}}
    private void startProbe(){
        if(started)return;started=true;ProbePlan.reset();originalCccd=null;
        closeOwnClient();hardware=firmware="";validated=false;completed=0;nextId=0;closed=false;refresh.setEnabled(false);status.setText("Connecting exact ring");
        record("session_start",null,0,null);
        try{BluetoothManager manager=getSystemService(BluetoothManager.class);BluetoothAdapter adapter=manager==null?null:manager.getAdapter();
            if(adapter==null||!adapter.isEnabled()){finishProbe("Bluetooth is unavailable");return;}
            BluetoothDevice ring=adapter.getRemoteDevice(Protocol.ADDRESS);record("bond_state",null,ring.getBondState(),null);
            gatt=ring.connectGatt(this,false,callback,BluetoothDevice.TRANSPORT_LE);
            handler.postDelayed(overallTimeout,120000);
        }catch(RuntimeException error){record("connect_error",null,-1,null);finishProbe("Connection could not start");}
    }
    private BluetoothGattCharacteristic find(UUID id){for(BluetoothGattService s:gatt.getServices())for(BluetoothGattCharacteristic c:s.getCharacteristics())if(id.equals(c.getUuid()))return c;return null;}
    private Op add(int kind,BluetoothGattCharacteristic c,BluetoothGattDescriptor d,String label,boolean required){Op op=new Op();op.id=++nextId;op.kind=kind;op.characteristic=c;op.descriptor=d;op.label=label;op.required=required;queue.add(op);return op;}
    private void inspectServices(){
        BluetoothGattCharacteristic hw=find(Protocol.HARDWARE_ID),fw=find(Protocol.FIRMWARE_ID);tx=find(Protocol.WRITE);rx=find(Protocol.NOTIFY);
        if(hw==null||fw==null||tx==null||rx==null||rx.getDescriptor(Protocol.CCCD)==null){finishProbe("Required ring services missing");return;}
        add(0,hw,null,"hardware",true);add(0,fw,null,"firmware",true);pump();
    }
    private void planReads(){
        validated=Protocol.HARDWARE.equals(hardware)&&expectedFirmware.equals(firmware);
        record(validated?"identity_verified":"identity_rejected",null,validated?0:-1,null);
        if(!validated){finishProbe("Hardware/firmware did not match");return;}
        BluetoothGattDescriptor uart=rx.getDescriptor(Protocol.CCCD);
        add(1,rx,uart,"uart_cccd_existing",true);
        add(2,rx,uart,"uart_subscribe",true).value=BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE.clone();
        for(byte[] value:ProbePlan.reads())add(3,tx,null,"fixed_code_read",true).value=value;
        add(2,rx,uart,"uart_restore",true);
    }

    private void pump(){
        if(closed||gatt==null||active!=null)return;
        if(queue.isEmpty()){
            if(!validated){planReads();if(closed)return;if(!queue.isEmpty()){pump();return;}}
            else{finishProbe("Complete · "+completed+" operations");return;}
        }
        active=queue.remove();rom.reset();boolean started=false;record("operation_start",active,0,active.kind==3?active.value:null);
        try{
            if(active.kind==0)started=gatt.readCharacteristic(active.characteristic);
            else if(active.kind==1)started=gatt.readDescriptor(active.descriptor);
            else if(active.kind==2){
                if(active.characteristic!=rx||!Protocol.CCCD.equals(active.descriptor.getUuid()))throw new IllegalArgumentException("Only UART CCCD may be subscribed");
                if("uart_restore".equals(active.label))active.value=originalCccd.clone();
                if(gatt.setCharacteristicNotification(rx,active.value[0]!=0)){active.descriptor.setValue(active.value);started=gatt.writeDescriptor(active.descriptor);}
            }else{
                if(!validated||!ProbePlan.maySend(active.value))throw new IllegalArgumentException("Only fixed stock read commands permitted");
                active.characteristic.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT);active.characteristic.setValue(active.value);started=gatt.writeCharacteristic(active.characteristic);
            }
        }catch(RuntimeException error){record("operation_start_exception",active,-1,null);}
        if(started)handler.postDelayed(timeout,5000);else complete(-1,null);
    }
    private void complete(int result,byte[] value){
        if(active==null)return;
        if(result==0&&active.kind==1&&"uart_cccd_existing".equals(active.label)){if(value==null||value.length!=2||value[1]!=0||(value[0]!=0&&value[0]!=1)){finishProbe("Unexpected stock notification configuration");return;}originalCccd=value.clone();}
        if(result==0&&active.kind==3&&!ProbePlan.accept(active.value,value)){finishProbe("Stock anchor or repeated code read did not match");return;}
        handler.removeCallbacks(timeout);Op done=active;active=null;completed++;record("operation_result",done,result,value);
        if(done.required&&result!=BluetoothGatt.GATT_SUCCESS){finishProbe("Required operation failed: "+done.label);return;}
        if(result==0&&done.kind==0){if("hardware".equals(done.label))hardware=ascii(value);if("firmware".equals(done.label))firmware=ascii(value);}
        handler.postDelayed(this::pump,100);
    }
    private void received(byte[] value){
        if (value == null || value.length == 0 || (value[0] & 255) != 0xc0) return;
        if (!Protocol.valid(value)) { finishProbe("Invalid ROM response checksum"); return; }
        if (active == null || active.kind != 3 || active.responded) { finishProbe("Unexpected ROM response"); return; }
        int remaining = ProbePlan.length(active.value) - rom.size();
        int count = Math.min(14, remaining);
        for (int i = 1 + count; i < 15; i++) if (value[i] != 0) { finishProbe("Invalid ROM padding"); return; }
        rom.write(value, 1, count);
        if (rom.size() == ProbePlan.length(active.value)) { active.responded=true; if(active.acked)complete(0,rom.toByteArray()); }
    }
    private final BluetoothGattCallback callback=new BluetoothGattCallback(){
        @Override public void onConnectionStateChange(BluetoothGatt link,int result,int state){handler.post(()->{if(link!=gatt||closed)return;record("connection",null,result,new byte[]{(byte)state});if(result!=0||state==BluetoothProfile.STATE_DISCONNECTED)finishProbe("Probe link ended");else if(state==BluetoothProfile.STATE_CONNECTED&&!link.discoverServices())finishProbe("Discovery could not start");});}
        @Override public void onServicesDiscovered(BluetoothGatt link,int result){handler.post(()->{if(link!=gatt||closed)return;record("services",null,result,null);if(result!=0)finishProbe("Discovery failed");else inspectServices();});}
        @Override public void onCharacteristicRead(BluetoothGatt link,BluetoothGattCharacteristic c,int result){byte[] value=c.getValue()==null?new byte[0]:c.getValue().clone();handler.post(()->{if(link==gatt&&active!=null&&active.kind==0&&active.characteristic==c)complete(result,value);});}
        @Override public void onDescriptorRead(BluetoothGatt link,BluetoothGattDescriptor d,int result){byte[] value=d.getValue()==null?new byte[0]:d.getValue().clone();handler.post(()->{if(link==gatt&&active!=null&&active.kind==1&&active.descriptor==d)complete(result,value);});}
        @Override public void onDescriptorWrite(BluetoothGatt link,BluetoothGattDescriptor d,int result){handler.post(()->{if(link==gatt&&active!=null&&active.kind==2&&active.descriptor==d)complete(result,null);});}
        @Override public void onCharacteristicWrite(BluetoothGatt link,BluetoothGattCharacteristic c,int result){handler.post(()->{if(link!=gatt||active==null||active.kind!=3||active.characteristic!=c)return;record("uart_att_ack",active,result,null);if(result!=0)complete(result,null);else{active.acked=true;if(active.responded)complete(0,rom.toByteArray());}});}
        @Override public void onCharacteristicChanged(BluetoothGatt link,BluetoothGattCharacteristic c,byte[] value){byte[] copy=value.clone();handler.post(()->{if(link==gatt&&c==rx&&!closed)received(copy);});}
        @Override public void onCharacteristicChanged(BluetoothGatt link,BluetoothGattCharacteristic c){byte[] value=c.getValue();if(value!=null)onCharacteristicChanged(link,c,value);}
    };
    private void finishProbe(String message){if(closed)return;record("session_end",null,0,null);closeOwnClient();status.setText(message);refresh.setEnabled(true);}
    private void closeOwnClient(){closed=true;handler.removeCallbacks(timeout);handler.removeCallbacks(overallTimeout);queue.clear();active=null;if(gatt!=null){gatt.close();gatt=null;}tx=rx=null;}
    @Override protected void onStop(){if(!closed)finishProbe("Probe closed with activity");super.onStop();}
}
