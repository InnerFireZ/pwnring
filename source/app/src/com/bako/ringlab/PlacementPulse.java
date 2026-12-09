package com.bako.ringlab;

/** Three contacts in the view-local box; visual only, not ring identity or authorization. */
public final class PlacementPulse {
    public static final float HIT_MARGIN_SCALE=1.10f;
    public static final long LIFT_GRACE_MS=500;
    private long emptySince=-1;
    private boolean fired;

    public static boolean insideBox(float x,float y,float cx,float cy,float visualRadius) {
        if(!(visualRadius>0)||Float.isInfinite(visualRadius))return false;
        float extent=visualRadius*HIT_MARGIN_SCALE;
        return Math.abs(x-cx)<=extent&&Math.abs(y-cy)<=extent;
    }
    public boolean update(long now,float[] points,float cx,float cy,float visualRadius) {
        int inside=0;
        if(points!=null)for(int i=0;i+1<points.length;i+=2)
            if(insideBox(points[i],points[i+1],cx,cy,visualRadius))inside++;
        return update(now,inside>0,inside>=3);
    }
    public boolean update(long now,boolean contactPresent,boolean matched) {
        if(!contactPresent){if(emptySince<0)emptySince=now;return false;}
        if(emptySince>=0){if(now-emptySince>=LIFT_GRACE_MS)fired=false;emptySince=-1;}
        if(!fired&&matched){fired=true;return true;}
        return false;
    }
    public void reset(){emptySince=-1;fired=false;}
}
