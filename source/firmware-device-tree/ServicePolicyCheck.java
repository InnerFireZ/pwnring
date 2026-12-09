// Host-only check: Unsafe bypasses Android constructors; no Bluetooth/framework calls are allowed.
import com.bako.ringlab.RingService;
import com.bako.ringlab.Protocol;
import com.bako.ringlab.HidTransfer;
import android.content.SharedPreferences;
import java.lang.reflect.*;
import java.util.*;
public final class ServicePolicyCheck {
 static int checks;
 static void check(boolean v){checks++;if(!v)throw new AssertionError("check "+checks);}
 static void field(Object o,String n,Object v)throws Exception{Field f=o.getClass().getDeclaredField(n);f.setAccessible(true);f.set(o,v);}
 static int desired(RingService s)throws Exception{Method m=RingService.class.getDeclaredMethod("desiredButtonMode");m.setAccessible(true);return (Integer)m.invoke(s);}
 public static void main(String[] args)throws Exception{
  Field u=sun.misc.Unsafe.class.getDeclaredField("theUnsafe");u.setAccessible(true);
  RingService s=(RingService)((sun.misc.Unsafe)u.get(null)).allocateInstance(RingService.class);
  Map<String,Object> saved=new HashMap<>();
  SharedPreferences prefs=(SharedPreferences)Proxy.newProxyInstance(ServicePolicyCheck.class.getClassLoader(),new Class[]{SharedPreferences.class},(o,m,a)->{
   if(m.getName().equals("getString")||m.getName().equals("getBoolean"))return saved.getOrDefault(a[0],a[1]);
   throw new AssertionError("Unexpected preference operation: "+m.getName());
  });
  field(s,"prefs",prefs);field(s,"pendingButtonMode",-1);
  check(s.getButtonAction("single").equals("speed"));check(s.getButtonAction("double").equals("pause"));check(s.getButtonAction("hold").equals("preset"));
  saved.put("button_single","gesture");check(s.getButtonAction("single").equals("none"));check(saved.get("button_single").equals("gesture"));
  saved.put("button_hold","red");check(s.getButtonAction("hold").equals("red"));s.setButtonAction("single","gesture");s.setButtonAction("unknown","red");
  field(s,"ready",true);field(s,"capabilities",8);field(s,"buttonMode",1);
  check(desired(s)==1&&s.isButtonModeApplied()&&s.normalControlsAvailable());
  saved.put("button_locked",true);check(desired(s)==2&&!s.isButtonModeApplied());field(s,"buttonMode",2);check(s.isButtonModeApplied());
  for(int mode:new int[]{-1,0,1,3}){field(s,"buttonMode",mode);check(!s.isButtonModeApplied());}
  field(s,"buttonMode",2);field(s,"pendingButtonMode",1);check(!s.isButtonModeApplied());field(s,"pendingButtonMode",-1);
  field(s,"hidTrafficPaused",true);check(!s.isButtonModeApplied()&&!s.normalControlsAvailable());
  field(s,"hidTrafficPaused",false);field(s,"ready",false);check(!s.isButtonModeApplied()&&!s.normalControlsAvailable());
  check(!s.isHidAvailable()&&!s.canControlHid());
  String denied="Connect to verified PWNRing firmware before pairing";
  field(s,"ready",true);field(s,"disconnecting",false);field(s,"hardwareVerified",true);
  for(String fw:new String[]{"RT11C_1.00.12_250610","RT11C_1.00.17_251215","RT11CR_1.02.01_260424","RT11CR_1.03.07_260424","RT11CR_1.01.13_260424","RT11C_1.04.02_251215","unknown"}){
   field(s,"firmware",fw);check(!s.isHidAvailable());check(s.pairHidPhone().equals(denied));
  }
  field(s,"firmware",Protocol.R11C_HID_FIRMWARE);field(s,"hardwareVerified",false);check(s.pairHidPhone().equals(denied));field(s,"hardwareVerified",true);
  field(s,"ready",false);check(s.pairHidPhone().equals(denied));field(s,"ready",true);field(s,"disconnecting",true);check(s.pairHidPhone().equals(denied));field(s,"disconnecting",false);
  HidTransfer hid=(HidTransfer)((sun.misc.Unsafe)u.get(null)).allocateInstance(HidTransfer.class);field(s,"hid",hid);field(hid,"connected",true);field(hid,"statusKnown",true);
  for(int role=-1;role<=3;role++)for(int level=-1;level<=10;level++){
   boolean allowed=role==1&&(level==4||level==5||level==7||level==8);field(hid,"role",role);field(hid,"securityLevel",level);
   check(Protocol.encryptedHidOwner(role,level)==allowed);check(s.canControlHid()==allowed);
  }
  field(hid,"role",1);field(hid,"securityLevel",4);field(hid,"statusKnown",false);check(!s.canControlHid());field(hid,"statusKnown",true);
  field(hid,"connected",false);check(!s.canControlHid());field(hid,"connected",true);field(s,"hardwareVerified",false);check(!s.canControlHid());field(s,"hardwareVerified",true);
  field(s,"ready",false);check(!s.canControlHid());field(s,"ready",true);field(s,"hidTrafficPaused",true);check(s.canControlHid()&&!s.normalControlsAvailable());
  for(String hardware:new String[]{null,"RT11C_V1.0","RT11CR_V1.0","unknown"})
   for(String fw:new String[]{null,"RT11C_1.00.12_250610","RT11C_1.00.17_251215","RT11CR_1.02.01_260424","RT11CR_1.03.07_260424",Protocol.R11C_HID_FIRMWARE})
    check(Protocol.supportedDevice(hardware,fw)==("RT11C_V1.0".equals(hardware)&&Protocol.R11C_HID_FIRMWARE.equals(fw)));
  System.out.println("Service policy PASS: "+checks+" checks; legacy preference preservation, button modes, rejected-firmware pairing without Android calls, encrypted-owner matrix and exact identity/connection/status guards.");
 }
}
