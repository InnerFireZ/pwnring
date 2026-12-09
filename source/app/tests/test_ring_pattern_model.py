#!/usr/bin/env python3
"""Compare the actual Java model with the calibrated Python reference on captures."""
from pathlib import Path
import importlib.util,json,re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
DATA=ROOT.parent/'analysis/touch-loading'
spec=importlib.util.spec_from_file_location('ring_pattern_training',DATA/'pattern-model/train.py')
reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
reference.self_test()
model=json.loads((DATA/'pattern-model/model.json').read_text())
assert 'getBooleanExtra("pwnring_pattern_model",true)' in (ROOT/'src/com/bako/ringlab/MainActivity.java').read_text()
def prediction(rows):
    if int(rows[-1]['eligible'])==0:return False
    v=reference.features(rows)
    if v[0]<3 and v[5]<=model['low_contact_major_cut']:return False
    values=v+[v[i]*v[j] for i in range(10) for j in range(i,10)]
    score=model['intercept']+sum(w*(x-m)/s for w,x,m,s in zip(model['coefficients'],values,model['mean'],model['scale']))
    return bool(score>=0)
with tempfile.TemporaryDirectory(prefix='pwnring-pattern-',dir='/tmp') as directory:
    d=Path(directory);fixture=d/'replay.txt';output=[];summary={}
    for session in model['input_sha256']:
        rows=[];matched=0
        for line in (DATA/session/'app-events.log').read_text().splitlines():
            if 'PWNRingTouch: stage=view' not in line:continue
            row=dict(re.findall(r'(\w+)=([^ ]+)',line));rows.append(row)
            expected=prediction(rows);matched+=expected
            points=[x.split(':') for x in row['local'].split(';')]
            axes={x.split(':')[0]:x.split(':')[1].split(',')[0] for x in row['axes'].split(';')}
            cells=[row['eventTime'],row['downTime'],row['action'],row['index'],str(len(points)),str(int(expected))]
            for identity,xy in points:cells.extend([identity,*xy.split(','),axes[identity]])
            output.append(' '.join(cells))
        output.append('RESET');summary[session]={'events':len(rows),'matching_frames':matched}
    fixture.write_text('\n'.join(output)+'\n')
    event=d/'android/view/MotionEvent.java';event.parent.mkdir(parents=True)
    event.write_text('''package android.view;public class MotionEvent {
 public static final int ACTION_DOWN=0,ACTION_UP=1,ACTION_MOVE=2,ACTION_CANCEL=3,ACTION_POINTER_DOWN=5,ACTION_POINTER_UP=6;
 public long time,down;public int action,index;public int[] ids;public float[] x,y,major;
 public long getEventTime(){return time;}public long getDownTime(){return down;}
 public int getActionMasked(){return action;}public int getActionIndex(){return index;}public int getPointerCount(){return ids.length;}
 public int getPointerId(int i){return ids[i];}public float getX(int i){return x[i];}public float getY(int i){return y[i];}public float getTouchMajor(int i){return major[i];}
}''')
    test=d/'PatternReplay.java'
    test.write_text('''package com.bako.ringlab;
import java.nio.file.*;import android.view.MotionEvent;
public class PatternReplay {public static void main(String[] args)throws Exception {
 RingPatternModel model=new RingPatternModel();int checks=0;
 for(String row:Files.readAllLines(Paths.get(args[0]))){
  if(row.equals("RESET")){model.reset();continue;}
  String[] c=row.split(" ");MotionEvent e=new MotionEvent();e.time=Long.parseLong(c[0]);e.down=Long.parseLong(c[1]);e.action=Integer.parseInt(c[2]);e.index=Integer.parseInt(c[3]);
  int n=Integer.parseInt(c[4]);boolean expected=c[5].equals("1");e.ids=new int[n];e.x=new float[n];e.y=new float[n];e.major=new float[n];
  for(int i=0;i<n;i++){int p=6+4*i;e.ids[i]=Integer.parseInt(c[p]);e.x[i]=Float.parseFloat(c[p+1]);e.y[i]=Float.parseFloat(c[p+2]);e.major[i]=Float.parseFloat(c[p+3]);}
  boolean got=model.observe(e,493,341.5f,271.15f);checks++;
  if(got!=expected)throw new AssertionError("Replay mismatch at event "+checks+" time "+e.time+" expected "+expected+" got "+got);
 }
 System.out.println("Ring pattern model PASS: "+checks+" captured event predictions match Python reference.");
}}''')
    subprocess.run(['javac','--release','8','-d',str(d),str(event),str(test),str(ROOT/'src/com/bako/ringlab/RingPatternModel.java')],check=True,timeout=30)
    subprocess.run(['java','-cp',str(d),'com.bako.ringlab.PatternReplay',str(fixture)],check=True,timeout=30)
    assert all(r['matching_frames']==0 for name,r in summary.items() if 'fingers-' in name),summary
    print(json.dumps(summary))
