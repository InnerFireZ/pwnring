package com.bako.ringlab;

import android.content.Context;
import android.os.SystemClock;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.view.View;
import android.view.MotionEvent;

/** Phone preview of the ring frame and learned placement animation. */
public final class RingPreview extends View {
    private static final float RING_RADIUS = 99f;
    private static final float[][] SEGMENTS = {{4, 0, 22, 0}, {25, 3, 25, 12}, {25, 18, 25, 27},
            {4, 30, 22, 30}, {1, 18, 1, 27}, {1, 3, 1, 12}, {4, 15, 22, 15}};
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hud = new Paint(Paint.ANTI_ALIAS_FLAG);
    private static final Typeface HUD_FONT=Typeface.create("monospace",Typeface.BOLD);
    private final RectF oval = new RectF();
    private String frame = "";
    private boolean connected, touchCaptured, candidatePresent;
    private final PlacementPulse placement=new PlacementPulse();
    private final PreviewTouchTrace touchTrace=new PreviewTouchTrace();
    private final RingPatternModel pattern=new RingPatternModel();
    private boolean patternEnabled,patternMatched;
    private float loadingProgress;
    private long loadStart;
    private final Runnable loadTick=this::tickLoading;
    private boolean placementRecognized, exiting, liftPending;
    private boolean bootText;
    private Runnable bootOff;
    private Runnable placementAction;
    private boolean lcdBlanked;
    private Runnable blankOff;
    private int lastStamp;
    private final Runnable exitCheck=this::confirmLift;

    public RingPreview(Context context) {
        super(context);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
        setContentDescription("Ring display. Disconnected.");
    }

    void traceActivityTouch(MotionEvent event){touchTrace.activity(event,this);}
    void setTouchTraining(boolean enabled){touchTrace.setRecording(enabled);}
    void setPatternModel(boolean enabled){patternEnabled=enabled;pattern.reset();}
    // Placement fires this once per recognized placement; MainActivity turns it into the ring
    // boot-text write. Visual-only recognition stays traffic-free until this hook exists.
    void setPlacementAction(Runnable action){placementAction=action;}
    String touchDiagnosticState(){return "captured="+touchCaptured+" candidate="+candidatePresent+" latched="+placementRecognized+" liftPending="+liftPending+" exiting="+exiting;}

    @Override public boolean onTouchEvent(MotionEvent event) {
        boolean wasRecognized=placementRecognized;
        int action=event.getActionMasked();
        // Keep delivery for starts beside the placement area; outside-only movement stays scrollable.
        if(action==MotionEvent.ACTION_DOWN)touchCaptured=true;
        if(!touchCaptured){touchTrace.view(event,this,false);return false;}
        boolean finished=action==MotionEvent.ACTION_UP||action==MotionEvent.ACTION_CANCEL;
        boolean hadInside=candidatePresent;
        updatePlacement(event,finished);
        if(candidatePresent){removeCallbacks(exitCheck);liftPending=false;}
        else if(hadInside&&placementRecognized)postDelayed(exitCheck,PlacementPulse.LIFT_GRACE_MS);
        if(getParent()!=null)getParent().requestDisallowInterceptTouchEvent(!finished&&(candidatePresent||placementRecognized));
        if(finished)touchCaptured=false;
        if(action==MotionEvent.ACTION_UP&&(hadInside||placementRecognized))performClick();
        touchTrace.view(event,this,!wasRecognized&&placementRecognized);
        return true;
    }
    private static float ringScale(float width,float height){return Math.min(width/360f,height/222f);}
    static boolean insidePlacementArea(float x,float y,float width,float height){
        return PlacementPulse.insideBox(x,y,width/2f,height/2f,RING_RADIUS*ringScale(width,height));
    }
    @Override public boolean performClick(){return super.performClick();}
    private void updatePlacement(MotionEvent event,boolean finished){
        if(event.getActionMasked()==MotionEvent.ACTION_CANCEL){
            if(patternEnabled){
                patternMatched=pattern.observe(event,getWidth()/2f,getHeight()/2f,RING_RADIUS*ringScale(getWidth(),getHeight()));
                candidatePresent=false;placement.update(SystemClock.uptimeMillis(),false,false);
            }
            else cancelPlacement();
            return;
        }
        int count=finished?0:event.getPointerCount();
        int lifted=event.getActionMasked()==MotionEvent.ACTION_POINTER_UP?event.getActionIndex():-1;
        float[] points=new float[2*(count-(lifted>=0?1:0))];int at=0;
        candidatePresent=false;
        for(int i=0;i<count;i++)if(i!=lifted){
            float x=event.getX(i),y=event.getY(i);points[at++]=x;points[at++]=y;
            candidatePresent|=insidePlacementArea(x,y,getWidth(),getHeight());
        }
        float cx=getWidth()/2f,cy=getHeight()/2f,radius=RING_RADIUS*ringScale(getWidth(),getHeight());
        patternMatched=patternEnabled&&pattern.observe(event,cx,cy,radius);
        // Any touch on the ring preview places it: the init flourish runs on every phone, even
        // one the calibrated model never matched. shortcut: per-phone retrain only feeds the bonus.
        boolean matched=patternMatched||candidatePresent;
        boolean triggered=placement.update(SystemClock.uptimeMillis(),candidatePresent,matched);
        if(triggered)startLoadingPulse();
    }
    private void startLoadingPulse(){
        if(!placementRecognized){placementRecognized=true;startBootFlash();updateDisplayDescription();animateLoading(false);if(placementAction!=null)placementAction.run();}
    }
    // boot flourish: the ring preview lights "1337" for 5 s after placement, then goes back to normal
    private void startBootFlash(){
        if(bootOff!=null)removeCallbacks(bootOff);
        bootText=true;
        bootOff=()->{bootOff=null;bootText=false;updateDisplayDescription();invalidate();};
        postDelayed(bootOff,5000);
    }
    private void confirmLift(){
        if(candidatePresent||!placementRecognized)return;
        liftPending=true;
        if(!exiting&&loadingProgress<1)return;
        liftPending=false;placementRecognized=false;updateDisplayDescription();animateLoading(true);
        if(getParent()!=null)getParent().requestDisallowInterceptTouchEvent(false);
    }
    private void loadingFrame(float value){
        loadingProgress=value;invalidate();
        if(liftPending&&!exiting&&value>=1)post(exitCheck);
    }
    private void animateLoading(boolean exit){
        exiting=exit;loadingProgress=0;loadStart=SystemClock.uptimeMillis();
        removeCallbacks(loadTick);post(loadTick);
    }
    // ValueAnimator obeys the device-wide animator duration scale; phones with developer-options
    // scale 0 finish the init flourish in one frame. Drive progress off the wall clock instead.
    // shortcut: revert to ValueAnimator once scale-0 phones are out of scope.
    private void tickLoading(){
        float t=Math.min(1f,(SystemClock.uptimeMillis()-loadStart)/(float)(exiting?800:2000));
        loadingFrame(t);
        if(t<1)postDelayed(loadTick,16);
    }
    private void cancelPlacement(){
        removeCallbacks(exitCheck);removeCallbacks(loadTick);placement.reset();placementRecognized=exiting=liftPending=candidatePresent=false;
        if(bootOff!=null){removeCallbacks(bootOff);bootOff=null;}bootText=false;
        pattern.reset();patternMatched=false;
        updateDisplayDescription();
        loadingProgress=0;invalidate();
    }
    @Override public void onWindowFocusChanged(boolean focused){
        if(!focused){touchCaptured=false;cancelPlacement();}
        if(!focused&&getParent()!=null)getParent().requestDisallowInterceptTouchEvent(false);
        super.onWindowFocusChanged(focused);
    }
    @Override protected void onDetachedFromWindow(){
        touchCaptured=false;
        clearTextPreview();
        cancelPlacement();
        if(getParent()!=null)getParent().requestDisallowInterceptTouchEvent(false);
        super.onDetachedFromWindow();
    }

    private boolean accessoryPreview;
    private String localTextFrame = "";
    private Runnable localTextScroll;

    public boolean hasLocalTextPreview() { return !localTextFrame.isEmpty(); }

    public void playTextPreview(String value, boolean scroll, int pauseMs) {
        clearTextPreview();
        String text = Protocol.normalize(value);
        if (text.isEmpty()) return;
        if (!scroll) {
            showLocalTextFrame(text.substring(0, Math.min(5, text.length())));
            return;
        }
        final java.util.List<String> frames = Protocol.windows(text);
        localTextScroll = new Runnable() {
            private int position;
            @Override public void run() {
                if (localTextScroll != this) return;
                showLocalTextFrame(frames.get(position));
                position = (position + 1) % frames.size();
                postDelayed(this, Math.max(50, pauseMs));
            }
        };
        localTextScroll.run();
    }

    public void clearTextPreview() {
        if (localTextScroll != null) removeCallbacks(localTextScroll);
        localTextScroll = null;
        if (hasLocalTextPreview()) showLocalTextFrame("");
    }

    private void showLocalTextFrame(String value) {
        localTextFrame = value;
        updateDisplayDescription();
        invalidate();
    }

    public void setAccessoryPreview(boolean enabled) {
        if(accessoryPreview==enabled)return;
        accessoryPreview=enabled;updateDisplayDescription();invalidate();
    }

    public void setFrame(String value, boolean ready, int stamp) {
        String next = value == null ? "" : value;
        // The service bumps its write stamp on every send, so an identical re-send still counts
        // as a change; plain refreshes (same stamp) must not keep the view lit.
        boolean changed = !frame.equals(next) || connected != ready || lastStamp != stamp;
        if (changed) {
            frame = next;
            connected = ready;
            lastStamp = stamp;
            lcdBlanked = false;
            updateDisplayDescription();
            invalidate();
        }
        // Preview LCD auto-off: blank 5 s after the newest sent frame. Re-arm only on a real
        // change or after blanking, so service refreshes can't keep the view lit forever.
        if (connected && !next.isEmpty() && (changed || lcdBlanked)) {
            if (blankOff != null) removeCallbacks(blankOff);
            blankOff = () -> { blankOff = null; lcdBlanked = true; updateDisplayDescription(); invalidate(); };
            postDelayed(blankOff, 5000);
        }
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float scale = ringScale(getWidth(), getHeight());
        canvas.save();
        canvas.translate(getWidth() / 2f, getHeight() / 2f);
        canvas.scale(scale, scale);

        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(1);
        paint.setColor(0xff40131e);
        oval.set(-RING_RADIUS, -RING_RADIUS, RING_RADIUS, RING_RADIUS);
        canvas.drawOval(oval, paint);
        oval.set(-106, -106, 106, 106);
        paint.setColor(0xffff1744);
        canvas.drawArc(oval, 199, 58, false, paint);
        canvas.drawArc(oval, 19, 58, false, paint);
        paint.setColor(0xff7d2238);
        canvas.drawArc(oval, 124, 21, false, paint);
        canvas.drawArc(oval, 304, 21, false, paint);
        paint.setColor(0xff42121e);
        for (int i = 0; i < 48; i++) {
            canvas.save();
            canvas.rotate(i * 7.5f);
            canvas.drawLine(0, -100, 0, i % 4 == 0 ? -94 : -97, paint);
            canvas.restore();
        }

        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0xff140207);
        canvas.drawCircle(0, 0, 85, paint);
        paint.setColor(0xff000000);
        canvas.drawCircle(0, 0, 75, paint);
        paint.setColor(0xff000000);
        canvas.drawCircle(0, 0, 58, paint);
        paint.setStyle(Paint.Style.STROKE);
        paint.setColor(0xff702034);
        paint.setStrokeWidth(1.5f);
        canvas.drawCircle(0, 0, 85, paint);
        paint.setColor(0xff4a1422);
        canvas.drawCircle(0, 0, 58, paint);

        // The four housings stay unlit: the ring does not report LED state.
        paint.setStyle(Paint.Style.FILL);
        for (int i = 0; i < 4; i++) {
            double a = Math.toRadians(45 + i * 90);
            float x = (float) Math.cos(a) * 70, y = (float) Math.sin(a) * 70;
            paint.setColor(0xff000000);
            canvas.drawCircle(x, y, 4.5f, paint);
            paint.setColor(0xff35282c);
            canvas.drawCircle(x, y, 2, paint);
        }

        paint.setColor(0xff000000);
        oval.set(-119, -25, 119, 25);
        canvas.drawRoundRect(oval, 12, 12, paint);
        paint.setStyle(Paint.Style.STROKE);
        paint.setColor(connected ? 0xffff1744 : 0xff56202c);
        paint.setStrokeWidth(1);
        canvas.drawRoundRect(oval, 12, 12, paint);
        paint.setStrokeCap(Paint.Cap.ROUND);
        boolean placed=bootText && !hasLocalTextPreview();
        String shown=hasLocalTextPreview()?localTextFrame:lcdFrame(placed,lcdBlanked,connected,frame);
        for (int i = 0; i < (placed?4:5); i++) {
            int mask = i < shown.length() ? Protocol.glyph(shown.charAt(i)) : 0;
            digit(canvas, (placed?-77.5f:-96) + i * 43, -15, mask);
        }
        paint.setStrokeCap(Paint.Cap.BUTT);
        canvas.restore();
        if(loadingProgress>0&&loadingProgress<1)drawLoadingOverlay(canvas);
    }

    private static String lcdFrame(boolean placed,boolean blanked,boolean ready,String accepted){return placed?"1337":blanked?"":ready&&accepted!=null?accepted:"";}
    private void updateDisplayDescription(){
        if (hasLocalTextPreview()) {
            setContentDescription("Phone preview: " + localTextFrame);
            return;
        }
        boolean placed=bootText;
        String shown=lcdFrame(placed,lcdBlanked,connected,frame);
        setContentDescription(placed?"Placement preview: 1337.":connected?"Ring display: "+(shown.trim().isEmpty()?"blank":shown):"Ring display. Disconnected.");
    }
    private void drawLoadingOverlay(Canvas canvas) {
        float t=exiting?1-loadingProgress:loadingProgress,scale=ringScale(getWidth(),getHeight());
        if(scale<=0)return;
        float fade=exiting?1-loadingProgress:Math.min(1,Math.min(t/.12f,(1-t)/.18f));
        float halfWidth=getWidth()/(2*scale),halfHeight=getHeight()/(2*scale);
        canvas.save();canvas.clipRect(0,0,getWidth(),getHeight());
        canvas.translate(getWidth()/2f,getHeight()/2f);canvas.scale(scale,scale);
        // Leave the LCD band unobscured; its frame remains independent of this visual effect.
        canvas.clipOutRect(-119,-25,119,25);
        hud.setStyle(Paint.Style.FILL);hud.setColor(0xff000000);hud.setAlpha(Math.round(140*fade));
        canvas.drawRect(-halfWidth,-halfHeight,halfWidth,halfHeight,hud);
        hud.setColor(0xffff1744);hud.setAlpha(Math.round(35*fade));hud.setStrokeWidth(.7f);
        for(float y=-halfHeight;y<halfHeight;y+=8)canvas.drawLine(-halfWidth,y,halfWidth,y,hud);
        float beam=-halfHeight+2*halfHeight*t;
        hud.setAlpha(Math.round(35*fade));canvas.drawRect(-halfWidth,beam-10,halfWidth,beam+10,hud);
        hud.setAlpha(Math.round(100*fade));canvas.drawRect(-halfWidth,beam-2,halfWidth,beam+2,hud);
        hud.setColor(0xffdedbd9);hud.setAlpha(Math.round(180*fade));hud.setStrokeWidth(1);
        canvas.drawLine(-halfWidth,beam,halfWidth,beam,hud);
        float wave=30+210*t;
        hud.setStyle(Paint.Style.STROKE);hud.setColor(0xffff1744);
        hud.setStrokeWidth(10);hud.setAlpha(Math.round(65*fade*(1-t)));
        canvas.drawCircle(0,0,wave,hud);
        hud.setStrokeWidth(2);hud.setAlpha(Math.round(230*fade*(1-t)));
        canvas.drawCircle(0,0,wave,hud);canvas.drawCircle(0,0,Math.max(1,wave-18),hud);
        float contraction=exiting?1-.45f*loadingProgress:1;
        oval.set(-92*contraction,-92*contraction,92*contraction,92*contraction);hud.setStrokeWidth(3.5f);
        for(int i=0;i<6;i++){
            hud.setColor(i%3==0?0xffdedbd9:0xffff1744);hud.setAlpha(Math.round(235*fade));
            canvas.drawArc(oval,t*220+i*60,42,false,hud);
        }
        oval.set(-108*contraction,-108*contraction,108*contraction,108*contraction);hud.setColor(0xffff1744);hud.setStrokeWidth(2);
        for(int i=0;i<12;i++)canvas.drawArc(oval,-t*150+i*30,14,false,hud);
        hud.setAlpha(Math.round(230*fade));hud.setStrokeWidth(2.5f);
        for(int x:new int[]{-1,1})for(int y:new int[]{-1,1}){
            canvas.drawLine(x*128,y*77,x*110,y*77,hud);
            canvas.drawLine(x*128,y*77,x*128,y*59,hud);
        }
        if(exiting){
            hud.setColor(0xffff1744);hud.setStrokeWidth(3);hud.setAlpha(Math.round(255*fade));
            for(int i=0;i<12;i++){
                double angle=Math.toRadians(i*30+loadingProgress*20);float r=60+130*loadingProgress;
                float x=(float)Math.cos(angle),y=(float)Math.sin(angle),tail=r-24*(1-loadingProgress);
                canvas.drawLine(x*tail,y*tail,x*r,y*r,hud);
            }
        }
        float reveal=exiting?1:Math.max(0,Math.min(1,(t-.12f)/.22f));
        hud.setTypeface(HUD_FONT);hud.setTextAlign(Paint.Align.CENTER);hud.setTextSize(32);
        hud.setColor(0xffff1744);hud.setStrokeWidth(5);hud.setAlpha(Math.round(100*fade*reveal));
        canvas.drawText("PWN",0,-34,hud);
        hud.setColor(0xffdedbd9);hud.setStrokeWidth(.8f);hud.setAlpha(Math.round(220*fade*reveal));
        canvas.drawText("PWN",0,-34,hud);
        hud.setStyle(Paint.Style.FILL);hud.setColor(0xffff1744);hud.setAlpha(Math.round(255*fade*reveal));
        canvas.drawText("PWN",0,-34,hud);
        hud.setAlpha(255);canvas.restore();
    }

    private void digit(Canvas canvas, float x, float y, int mask) {
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(3.2f);
        for (int i = 0; i < SEGMENTS.length; i++) {
            paint.setColor((mask & (1 << i)) != 0 ? 0xffdedbd9 : 0xff301019);
            float[] s = SEGMENTS[i];
            canvas.drawLine(x + s[0], y + s[1], x + s[2], y + s[3], paint);
        }
    }
}
