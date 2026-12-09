package com.bako.ringlab;

import android.view.MotionEvent;
import java.util.ArrayDeque;

/** Phone-calibrated visual placement model; never authorizes a payload. */
final class RingPatternModel {
    // shortcut: this phone/ring calibration, retrain before enabling on another phone.
    private static final double REFERENCE_RADIUS=271.15;
    private static final double MAJOR_CUT=1.2999999999999998;
    private static final double INTERCEPT=-2.244133237976376;
    private static final double[] MEAN={1.4307359307359306,0.4269852711674581,0.732985129075854,0.30635320343056394,0.8575269185000185,1.0428571432900369,0.18161688311688273,0.791000996116517,0.03282978592115593,0.8311688311688312,2.95021645021645,0.9876404252211001,1.2605121843550755,0.903291650411855,1.1695295729553632,1.4491342004328973,0.2482164502164495,0.9486696524444037,0.10449012320291354,1.4025974025974026,0.4285325425105793,0.4573398844438093,0.3882172777613355,0.37043407112781934,0.4628634018438381,0.08439839771759369,0.26911681896849116,0.04004895507935315,0.42858978872255704,0.8223549505994708,0.34688796732416155,0.6554986898894669,0.8183845786201632,0.1530379264843584,0.6025695109825908,0.04139030460911622,0.6513383352771147,0.4116553759215004,0.2500966485572335,0.31475541986888556,0.05573958235638317,0.13751005651278583,0.041334201206680306,0.3580815007447007,0.8241309320144683,0.9890283981810565,0.17658522380763478,0.7182758718366559,0.024238768061611345,0.5854821060554279,1.247792209350653,0.21279047631948025,0.8756059928053522,0.03330430986575497,0.7649350653679616,0.0418878203463203,0.1594481840466882,0.005458533481220592,0.1257121212121212,0.7763060899847422,0.016046564454974942,0.5625773068697696,0.005737301559923962,0.04914711513568331,1.5541125541125542};
    private static final double[] SCALE={0.950374214042892,0.4962016935850091,0.5339360927612266,0.5637402688023365,0.2979572386473032,0.4003013715184825,0.09435638883101,0.3881024531324413,0.06826057951918545,0.9291237421387858,5.250820380832359,1.7419098445391847,1.6250375681242069,1.8973351701161731,0.7165023858982766,1.1433173598464121,0.20743544531206484,0.560932780617369,0.2666759606415399,3.0255466691887483,0.6960608911005006,0.6348652257009059,0.7397084126037188,0.4616551021150872,0.6052721093486481,0.11488895175655717,0.3388190203323074,0.09350381438348845,1.3995929712366653,0.881574184244632,0.6989701278284727,0.5183491429745126,0.6772611423000479,0.13800048469957002,0.5358580441142603,0.0945668285105272,1.4403733257143958,0.778253633135253,0.49417640855736755,0.6614901619559194,0.1217115211996089,0.34382868388488214,0.09862282447489117,1.4526467068712252,0.586804047811502,0.6729732920931382,0.12244912446402634,0.4325959699669699,0.04999730819972262,0.5486070470539829,0.9538270498124694,0.13993918667341562,0.5325338114440052,0.08116864456516351,0.8043334327039444,0.03151472083464968,0.1047365223030332,0.012922364380450756,0.20835265388570037,0.4360685366071536,0.03871193948447922,0.5362933933990114,0.014934452559677205,0.19710299300138512,9.749919212246901};
    private static final double[] WEIGHT={0.5697044667088045,-0.008473766028363031,-0.31118669971787916,-0.1100270270419305,-0.1754425339142447,-0.4946384471841691,-0.7440162209328325,-0.09917303737961979,0.4094381638332458,0.1903351890293408,0.5161463619310085,0.2588019378095963,0.16726753213862258,0.26277952349859696,0.3288656538052349,0.1763204109790384,-0.07350293661611892,0.42953933148094575,0.34412604310791167,0.3661957260145205,-0.06368249692714888,-0.1844770852996349,-0.11576312480618682,-0.01848150642195109,0.05407192099375602,-0.08959990436433372,0.11733369164726784,0.2093466859245727,0.1959512634155152,-0.26868364480903395,-0.18289959493191504,-0.08179782787231975,-0.04604679534777757,-0.1167262661500345,-0.25241401181136985,0.17711571626808892,0.06845266541620851,-0.16986686108374224,-0.19454917005959407,-0.09633186679036462,-0.07260716468384079,0.19569467559325268,0.24248586957422835,0.17275803019517474,0.5677472586228423,0.5229409704933844,-0.08534857890110563,0.15598533496514372,0.34841816708738754,-0.19439932652060288,0.43540102674593545,-0.1032839026807918,0.06442521013065959,0.35168796970001553,-0.3720065633577203,-0.33538736128946695,-0.2499750314075524,0.1551103725203887,-0.21614857341733693,-0.2456882678136698,-0.04767885843982297,0.03547025043993563,0.20414061078788034,0.30182978137372557,0.060122835460661855};
    private final ArrayDeque<Frame> history=new ArrayDeque<>();
    private static final class Frame {
        long time,down;int action,count;
        double[] x,y,major;int[] ids;
    }
    void reset(){history.clear();}
    boolean observe(MotionEvent event,float cx,float cy,float radius) {
        if(!(radius>0)||Float.isInfinite(radius)){reset();return false;}
        Frame f=new Frame();f.time=event.getEventTime();f.down=event.getDownTime();f.action=event.getActionMasked();
        int n=event.getPointerCount();f.x=new double[n];f.y=new double[n];f.major=new double[n];f.ids=new int[n];
        if(f.action!=MotionEvent.ACTION_UP&&f.action!=MotionEvent.ACTION_CANCEL)for(int i=0;i<n;i++) {
            if(f.action==MotionEvent.ACTION_POINTER_UP&&i==event.getActionIndex())continue;
            double x=(event.getX(i)-cx)/radius,y=(event.getY(i)-cy)/radius;
            if(Math.abs(x)>1.1||Math.abs(y)>1.1)continue;
            int at=f.count++;f.x[at]=x;f.y[at]=y;f.ids[at]=event.getPointerId(i);
            f.major[at]=event.getTouchMajor(i)*REFERENCE_RADIUS/radius;
        }
        if(!history.isEmpty()&&f.time<history.peekLast().time)reset();
        history.add(f);
        while(!history.isEmpty()&&history.peekFirst().time<f.time-300)history.removeFirst();
        // Bound pathological duplicate timestamps; ordinary120Hz input uses about36 frames.
        if(history.size()>256){reset();return false;}
        if(f.count==0)return false;
        double[] v=new double[10];double minX=Double.POSITIVE_INFINITY,minY=minX,maxX=-minX,maxY=-minX;
        double meanX=0,meanY=0,m2X=0,m2Y=0,m2XY=0,sumMajor=0,walk=0;int count=0;Frame previous=null;
        for(Frame row:history) {
            if(row.action==MotionEvent.ACTION_UP||row.action==MotionEvent.ACTION_CANCEL)continue;
            v[0]=Math.max(v[0],row.count);if(row.action==MotionEvent.ACTION_DOWN)v[9]++;
            for(int i=0;i<row.count;i++) {
                double x=row.x[i],y=row.y[i];count++;
                double dx=x-meanX,dy=y-meanY;meanX+=dx/count;meanY+=dy/count;
                m2X+=dx*(x-meanX);m2Y+=dy*(y-meanY);m2XY+=dx*(y-meanY);
                minX=Math.min(minX,x);maxX=Math.max(maxX,x);minY=Math.min(minY,y);maxY=Math.max(maxY,y);
                sumMajor+=row.major[i];v[5]=Math.max(v[5],row.major[i]);
                for(int j=0;j<i;j++)v[3]=Math.max(v[3],Math.hypot(x-row.x[j],y-row.y[j]));
                if(previous!=null&&previous.down==row.down)for(int j=0;j<previous.count;j++)if(previous.ids[j]==row.ids[i])
                    walk+=Math.hypot(x-previous.x[j],y-previous.y[j]);
            }
            previous=row;
        }
        if(count==0)return false;
        v[1]=maxX-minX;v[2]=maxY-minY;v[4]=sumMajor/count;
        v[6]=(f.time-history.peekFirst().time)/1000.;v[7]=Math.min(20,walk/Math.max(1/REFERENCE_RADIUS,Math.hypot(v[1],v[2])));
        double xx=m2X/count,yy=m2Y/count,xy=m2XY/count;
        // Training covariance used reference pixels; the epsilon scales with its fourth power.
        v[8]=Math.max(0,(xx*yy-xy*xy)/((xx+yy)*(xx+yy)+1e-9/Math.pow(REFERENCE_RADIUS,4)));
        if(v[0]<3&&v[5]<=MAJOR_CUT)return false;
        double score=INTERCEPT;int at=0;
        for(int i=0;i<10;i++){score+=WEIGHT[at]*(v[i]-MEAN[at])/SCALE[at];at++;}
        for(int i=0;i<10;i++)for(int j=i;j<10;j++){score+=WEIGHT[at]*(v[i]*v[j]-MEAN[at])/SCALE[at];at++;}
        return score>=0;
    }
}
