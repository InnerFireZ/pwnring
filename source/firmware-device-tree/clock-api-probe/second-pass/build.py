from pathlib import Path
import subprocess,zipfile,json,hashlib
ROOT=Path(__file__).resolve().parent;APP=Path('/home/bako/ring/android');T=APP/'.tools';B=ROOT/'build';B.mkdir(exist_ok=True)
def run(*cmd):subprocess.run([str(x) for x in cmd],check=True,cwd=ROOT,stdout=subprocess.DEVNULL)
for n in ('classes','dex','tests'):(B/n).mkdir(exist_ok=True)
protocol=APP/'src/com/bako/ringlab/Protocol.java'
run('javac','--release','8','-d',B/'tests',ROOT/'ProbePlan.java',protocol)
check=subprocess.run(['java','-cp',str(B/'tests'),'com.bako.pwnringstockprobe.ProbePlan'],check=True,capture_output=True,text=True).stdout.strip()
run(T/'aapt2','link','-o',B/'unsigned.apk','-I',T/'android.jar','--manifest',ROOT/'AndroidManifest.xml')
run('javac','--release','8','-classpath',T/'android.jar','-d',B/'classes',ROOT/'ProbeActivity.java',ROOT/'ProbePlan.java',protocol)
run('jar','cf',B/'classes.jar','-C',B/'classes','.')
run('java','-cp',T/'d8.jar','com.android.tools.r8.D8','--min-api','26','--lib',T/'android.jar','--output',B/'dex',B/'classes.jar')
with zipfile.ZipFile(B/'unsigned.apk','a',compression=zipfile.ZIP_DEFLATED) as z:z.write(B/'dex/classes.dex','classes.dex')
run(T/'zipalign','-f','4',B/'unsigned.apk',B/'aligned.apk')
apk=ROOT/'pwnring-clock-api-probe.apk'
run('java','-jar',T/'apksigner.jar','sign','--ks',APP/'.keys/orbit-debug.p12','--ks-key-alias','orbit','--ks-pass','pass:android','--key-pass','pass:android','--out',apk,B/'aligned.apk')
run('java','-jar',T/'apksigner.jar','verify',apk)
report={'apk':str(apk),'sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'bytes':apk.stat().st_size,'package':'com.bako.pwnringstockprobe','trace':'/data/user/0/com.bako.pwnringstockprobe/files/trace.jsonl','plan_check':check,'purpose':'Fixed allowlisted read twice with identity pin stock R11C1.00.12; exact address/length in ProbePlan.java','installed':False}
report['source_sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'ProbePlan.java',ROOT/'ProbeActivity.java',ROOT/'AndroidManifest.xml',ROOT/'build.py',protocol]}
(ROOT/'build-report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
