import com.bako.ringlab.PlacementPulse;
import java.nio.file.*;
public final class PlacementPulseTest {
 static int checks;static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
 static final float[] THREE={0,0,5,0,0,5},PAIR={-100,-100,100,100},ONE={0,0},NONE={};
 public static void main(String[] args)throws Exception {
  PlacementPulse p=new PlacementPulse();
  for(float[] points:new float[][]{ONE,PAIR,{0,0,5,0,111,0},{111,0,0,111,-111,0},{Float.NaN,0,0,0,5,5}}){
   p.reset();for(int t=0;t<=2000;t+=50)check(!p.update(t,points,0,0,100));
  }
  check(p.update(2100,THREE,0,0,100));check(!p.update(2200,THREE,0,0,100));
  p.reset();check(p.update(0,new float[]{0,0,5,0,0,5,200,0},0,0,100));
  for(float radius:new float[]{50,100,200})for(float cx:new float[]{0,1000})for(float cy:new float[]{-500,900}){
   float edge=radius*1.09f;p.reset();
   check(p.update(0,new float[]{cx-edge,cy-edge,cx+edge,cy-edge,cx+edge,cy+edge},cx,cy,radius));
   check(PlacementPulse.insideBox(cx+edge,cy+edge,cx,cy,radius));
   check(!PlacementPulse.insideBox(cx+radius*1.101f,cy,cx,cy,radius));
  }
  p.reset();check(!p.update(0,THREE,0,0,0));check(!p.update(0,THREE,0,0,Float.NaN));
  check(!PlacementPulse.insideBox(0,0,0,0,Float.POSITIVE_INFINITY));
  p.reset();check(PlacementPulse.LIFT_GRACE_MS==500);check(p.update(0,THREE,0,0,100));p.update(100,NONE,0,0,100);
  check(!p.update(599,THREE,0,0,100));p.update(600,NONE,0,0,100);check(p.update(1100,THREE,0,0,100));
  check(!p.update(1110,ONE,0,0,100));check(!p.update(1120,PAIR,0,0,100));check(!p.update(1130,THREE,0,0,100));
  p.reset();check(p.update(1140,THREE,0,0,100));
  System.out.println("Placement pulse PASS: "+checks+" checks; strict3 inside box, two-contact rejection, square corners, translation/scaling, one-shot and 500ms lift rearm.");
  for(String path:args)replay(path);
 }
 static void replay(String path)throws Exception {
  PlacementPulse pulse=new PlacementPulse();int triggers=0;
  for(String row:Files.readAllLines(Paths.get(path))){
   String[] cells=row.split(" ");long now=Long.parseLong(cells[0]);
   float[] points=new float[cells.length-4];for(int i=4;i<cells.length;i++)points[i-4]=Float.parseFloat(cells[i]);
   if(pulse.update(now,points,Float.parseFloat(cells[1]),Float.parseFloat(cells[2]),Float.parseFloat(cells[3])))triggers++;
  }
  System.out.println("Captured replay "+Paths.get(path).getFileName()+": "+triggers+" visual pulses; no extrapolation after final sample");
 }
}
