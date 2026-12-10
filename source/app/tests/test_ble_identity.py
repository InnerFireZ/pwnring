"""Exercise the real GATT discovery and identity callbacks with local doubles."""
from pathlib import Path
import subprocess
import tempfile

android = Path(__file__).resolve().parents[1]
source = (android / "src/com/bako/ringlab/FirmwareActivity.java").read_text()


def method(signature):
    start = source.index(signature)
    end = source.index("{", start) + 1
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


methods = "\n".join(method(signature) for signature in (
    "private BluetoothGattCharacteristic unique(",
    "private BluetoothGattDescriptor cccd(",
    "private void readIdentity()",
    "private boolean verifyUpdateServices()",
    "private void readDone(",
    "private static String ascii(",
))
java = r'''
import java.nio.charset.StandardCharsets;
import java.util.*;

public class IdentityCheck {
    static final UUID DIS = id(1), OTA_TX = id(2), OTA_RX = id(3);
    static UUID id(long n) { return new UUID(0, n); }
    static class Protocol {
        static final UUID HARDWARE_ID=id(4), FIRMWARE_ID=id(5), WRITE=id(6), NOTIFY=id(7), CCCD=id(8);
    }
    static class BluetoothGatt {
        static final int GATT_SUCCESS=0;
        List<BluetoothGattService> services=new ArrayList<>();
        BluetoothGattCharacteristic pending;
        List<BluetoothGattService> getServices(){return services;}
        boolean readCharacteristic(BluetoothGattCharacteristic c){pending=c;return true;}
    }
    static class BluetoothGattService {
        final UUID uuid;
        final List<BluetoothGattCharacteristic> chars=new ArrayList<>();
        BluetoothGattService(UUID uuid){this.uuid=uuid;}
        UUID getUuid(){return uuid;}
        List<BluetoothGattCharacteristic> getCharacteristics(){return chars;}
        void add(UUID uuid,int props,boolean subscribed){chars.add(new BluetoothGattCharacteristic(this,uuid,props,subscribed));}
    }
    static class BluetoothGattCharacteristic {
        static final int PROPERTY_READ=1, PROPERTY_WRITE=2, PROPERTY_NOTIFY=4;
        final UUID uuid;
        final BluetoothGattService service;
        final int props;
        final List<BluetoothGattDescriptor> descriptors=new ArrayList<>();
        BluetoothGattCharacteristic(BluetoothGattService s, UUID uuid, int props,boolean subscribed){
            this.uuid=uuid;this.props=props;service=s;
            if(subscribed)descriptors.add(new BluetoothGattDescriptor());
        }
        UUID getUuid(){return uuid;}
        int getProperties(){return props;}
        BluetoothGattService getService(){return service;}
        List<BluetoothGattDescriptor> getDescriptors(){return descriptors;}
    }
    static class BluetoothGattDescriptor {UUID getUuid(){return Protocol.CCCD;}}
    static class FirmwareImage {
        static boolean recognizedHardware(String hw){return "RT11C_V1.0".equals(hw);}
    }
    static class Transfer {
        Boolean result;
        void onReadback(boolean verified){result=verified;}
        String status(){return "reboot readback";}
    }
    static class Handler {void post(Runnable work){work.run();}}
    enum Step {NONE,HARDWARE,FIRMWARE}
    BluetoothGatt gatt=new BluetoothGatt();
    BluetoothGattCharacteristic hardwareChar,firmwareChar,uartTx,uartRx,otaTx,otaRx;
    Step step=Step.NONE;
    boolean servicesVerified,destroyed,readback;
    Handler handler=new Handler();
    Transfer transfer=new Transfer();
    String hardware="", firmware="", message="";
    void waitFor(Step value){step=value;}
    void clearWait(){}
    void refresh(){}
    String linkHint(){return "";}
    void abort(String reason){throw new AssertionError(reason);}
    void selectCatalogTarget(){message="identity captured";}
    boolean canSaveSelectedRing(){return "RT11C_1.00.12_250610".equals(firmware)&&!readback;}
    boolean preflight(){return servicesVerified;}
    // METHODS
    static void check(boolean result){if(!result)throw new AssertionError();}
    static IdentityCheck identity(UUID identityService,boolean transport,boolean otaDescriptor){
        IdentityCheck s=new IdentityCheck();
        BluetoothGattService dis=new BluetoothGattService(identityService);
        dis.add(Protocol.HARDWARE_ID,1,false);
        dis.add(Protocol.FIRMWARE_ID,1,false);
        s.gatt.services.add(dis);
        if(transport){
            BluetoothGattService service=new BluetoothGattService(id(9));
            service.add(Protocol.WRITE,2,false); service.add(Protocol.NOTIFY,4,true);
            service.add(OTA_TX,2,false); service.add(OTA_RX,4,otaDescriptor);
            s.gatt.services.add(service);
        }
        return s;
    }
    void begin(String hw){
        readIdentity();
        check(gatt.pending==hardwareChar);
        readDone(gatt,gatt.pending,0,hw.getBytes(StandardCharsets.US_ASCII));
        check(gatt.pending==firmwareChar);
    }
    void finish(String fw){readDone(gatt,gatt.pending,0,fw.getBytes(StandardCharsets.US_ASCII));}
    public static void main(String[] args){
        IdentityCheck s=identity(DIS,false,false);
        s.begin("RT11C_V1.0");s.finish("stock");
        check("RT11C_V1.0".equals(s.hardware)&&"stock".equals(s.firmware)&&!s.servicesVerified);
        check(s.message.contains("Required update services are unavailable"));
        s=identity(DIS,false,false);
        s.begin("RT11C_V1.0");s.finish("RT11C_1.00.12_250610");
        check(s.canSaveSelectedRing()&&!s.servicesVerified&&s.message.equals("identity captured"));
        s=identity(DIS,true,false);s.readback=true;
        s.begin("RT11C_V1.0");s.finish("next");
        check(Boolean.FALSE.equals(s.transfer.result));
        s=identity(DIS,true,true);s.readback=true;
        s.begin("RT11C_V1.0");s.finish("next");
        check(Boolean.TRUE.equals(s.transfer.result));
        s=identity(DIS,true,true);s.begin("another model");s.finish("stock");
        check("another model".equals(s.hardware)&&"stock".equals(s.firmware)&&!s.servicesVerified);
        s=identity(id(99),false,false);
        try {s.readIdentity();throw new AssertionError("outside DIS accepted");}
        catch(IllegalArgumentException expected){}
        System.out.println("BLE identity PASS: stock without OTA services, valid readback, missing descriptor refusal, unknown models, wrong service");
    }
}
'''.replace("// METHODS", methods)
with tempfile.TemporaryDirectory(prefix="pwn-ble-id-") as temp:
    test = Path(temp) / "IdentityCheck.java"
    test.write_text(java)
    subprocess.run(["javac", "--release", "8", "-d", temp, str(test)], check=True)
    subprocess.run(["java", "-cp", temp, "IdentityCheck"], check=True)
