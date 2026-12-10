#!/usr/bin/env python3
"""Exercise the actual FW25 visibility, enablement and legacy-label refresh branch."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'src/com/bako/ringlab/MainActivity.java').read_text()
start = source.index('        boolean accessory=service!=null&&service.isAccessoryFirmware();')
end = source.index('        boolean normal=service!=null && service.normalControlsAvailable();', start)
branch = source[start:end]
mode_start = source.index('    private int internalLedMode()')
mode = source[mode_start:source.index('\n    }', mode_start) + len('\n    }')]
java = r'''
class View { static final int VISIBLE=0,GONE=8; }
class Widget { int visibility=-1;boolean enabled,selected;String text="";void setVisibility(int value){visibility=value;}void setText(String value){text=value;}boolean isSelected(){return selected;} }
class Preview { boolean accessory;String frame;boolean ready,local;boolean hasLocalTextPreview(){return local;}void setAccessoryPreview(boolean value){accessory=value;}void setFrame(String value,boolean connected,int stamp){frame=value;ready=connected;} }
class Service {
 boolean accessory,owner,paused,scrolling,pulse;String preview="HELLO";int frameCount;
 boolean isAccessoryFirmware(){return accessory;}boolean normalControlsAvailable(){return owner;}
 boolean supportsInternalLedMode(int mode){return mode>=6&&mode<=7&&pulse;}
 String getPreview(){return preview;}int getFrameCount(){return frameCount;}boolean isPaused(){return paused;}boolean isScrolling(){return scrolling;}
}
public final class AccessoryUiCheck {
 Service service;boolean ready;Preview preview=new Preview();Widget internalLedAvailability=new Widget(),internalStart=new Widget(),internalStop=new Widget(),displayMode=new Widget();
 Widget[] tabs={new Widget(),new Widget()};
 static class Pattern { int selection; int getSelectedItemPosition(){return selection;} }
 Pattern ledTypeSpinner=new Pattern();
 static int checks;static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
 static void enabled(Widget widget,boolean value){widget.enabled=value;}
''' + mode + r'''
 void refresh(){
''' + branch + r'''
 }
 public static void main(String[] ignored){
  AccessoryUiCheck ui=new AccessoryUiCheck();ui.refresh();check(!ui.internalStart.enabled&&ui.internalLedAvailability.text.equals("Connect a ring.")&&ui.displayMode.text.equals("PLACE RING TO PREVIEW"),"disconnected");
  ui.service=new Service();ui.ready=true;ui.refresh();check(!ui.preview.accessory&&!ui.internalStart.enabled&&ui.internalLedAvailability.text.contains("no Bluetooth light control")&&ui.displayMode.text.equals("LIVE DISPLAY"),"legacy preserved");
  ui.service.scrolling=true;ui.refresh();check(ui.displayMode.text.equals("LIVE DISPLAY · SCROLLING"),"legacy scroll label");
  ui.tabs[1].selected=true;ui.preview.local=true;ui.refresh();check(ui.preview.accessory&&ui.displayMode.text.equals("PHONE PREVIEW"),"phone scroll has distinct status and priority");
  ui.tabs[1].selected=false;ui.preview.local=false;
  ui.service.accessory=true;ui.service.scrolling=false;ui.refresh();check(ui.preview.accessory&&ui.preview.frame.equals("HELLO")&&ui.internalLedAvailability.visibility==View.VISIBLE&&!ui.internalStart.enabled&&!ui.internalStop.enabled&&ui.displayMode.text.equals("DISPLAY PREVIEW"),"guest");
  ui.service.owner=true;ui.service.scrolling=true;ui.refresh();check(ui.internalStart.enabled&&ui.internalStop.enabled&&ui.internalLedAvailability.visibility==View.GONE&&ui.displayMode.text.equals("DISPLAY PREVIEW · SCROLLING"),"owner");
  for(int i=2;i<7;i++){
   ui.ledTypeSpinner.selection=i;ui.refresh();
   check(ui.internalLedMode()==i-1&&ui.internalStart.enabled,"existing LED command mapping unchanged");
  }
  for(int i=7;i<9;i++){
   ui.ledTypeSpinner.selection=i;ui.refresh();
   check(ui.internalLedMode()==-1&&!ui.internalStart.enabled&&ui.internalStop.enabled&&ui.internalLedAvailability.text.contains("does not support"),"unsupported selection cannot send; Stop remains available");
  }
  ui.service.pulse=true;
  for(int i=7;i<9;i++){
   ui.ledTypeSpinner.selection=i;ui.refresh();
   check(ui.internalLedMode()==i-1&&ui.internalStart.enabled&&ui.internalStop.enabled,"capability enables each new LED choice");
  }
  System.out.println("Accessory UI PASS: "+checks+" disconnected, unsupported firmware, guest and owner states");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwnring-accessory-ui-', dir='/tmp') as directory:
    path = Path(directory)
    test = path / 'AccessoryUiCheck.java'
    test.write_text(java)
    subprocess.run(['javac', '--release', '8', '-d', str(path), str(test)], check=True, timeout=30)
    subprocess.run(['java', '-cp', str(path), 'AccessoryUiCheck'], check=True, timeout=30)
