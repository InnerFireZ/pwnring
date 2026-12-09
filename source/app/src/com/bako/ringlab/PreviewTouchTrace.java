package com.bako.ringlab;

import android.util.Log;
import android.view.MotionEvent;

/** Explicit local training trace. Observes preview gestures without changing dispatch. */
final class PreviewTouchTrace {
    private boolean recording;
    private boolean activityGesture,viewGesture;
    private final int[] location=new int[2];

    void setRecording(boolean enabled) {
        recording=enabled;
        activityGesture=viewGesture=false;
    }

    void activity(MotionEvent event,RingPreview preview) {
        try {preview.getLocationInWindow(location);observe("activity",event,preview,location[0],location[1],false);}
        catch(RuntimeException ignored) { /* Diagnostics must never interrupt dispatch. */ }
    }
    void view(MotionEvent event,RingPreview preview,boolean triggered) {
        try {observe("view",event,preview,0,0,triggered);}
        catch(RuntimeException ignored) { /* Diagnostics must never interrupt handling. */ }
    }
    private void observe(String stage,MotionEvent event,RingPreview preview,float dx,float dy,boolean triggered) {
        if(!recording||!preview.isShown())return;
        int action=event.getActionMasked(),count=event.getPointerCount(),inside=0;
        boolean activity=stage.equals("activity"),inRect=false;
        StringBuilder points=new StringBuilder();
        StringBuilder axes=new StringBuilder();
        for(int i=0;i<count;i++) {
            float x=event.getX(i)-dx,y=event.getY(i)-dy;
            inRect|=x>=0&&x<preview.getWidth()&&y>=0&&y<preview.getHeight();
            boolean active=action!=MotionEvent.ACTION_UP&&action!=MotionEvent.ACTION_CANCEL
                    &&(action!=MotionEvent.ACTION_POINTER_UP||i!=event.getActionIndex());
            if(active&&RingPreview.insidePlacementArea(x,y,preview.getWidth(),preview.getHeight()))inside++;
            if(i<10)points.append(i==0?"":";").append(event.getPointerId(i)).append(':').append(Math.round(x)).append(',').append(Math.round(y));
            if(i<10)axes.append(i==0?"":";").append(event.getPointerId(i)).append(':')
                    .append(event.getTouchMajor(i)).append(',').append(event.getTouchMinor(i)).append(',').append(event.getPressure(i));
        }
        boolean scope=activity?activityGesture:viewGesture;
        if(action==MotionEvent.ACTION_DOWN)scope=false;
        scope|=inRect;
        if(activity)activityGesture=scope;else viewGesture=scope;
        if(!scope)return;
        String state=preview.touchDiagnosticState();
        Log.d("PWNRingTouch","stage="+stage+" action="+action+" index="+event.getActionIndex()
                +" eventTime="+event.getEventTime()+" downTime="+event.getDownTime()+" flags="+event.getFlags()
                +" device="+event.getDeviceId()+" source="+event.getSource()
                +" pointers="+count+" eligible="+inside+" local="+points+" axes="+axes+" triggered="+triggered+" "+state);
        if(action==MotionEvent.ACTION_UP||action==MotionEvent.ACTION_CANCEL) {
            if(activity)activityGesture=false;else viewGesture=false;
        }
    }
}
