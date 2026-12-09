#!/usr/bin/env python3
"""Check actual Java encoding against actual C placement payload validation."""
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE = HERE.parent / 'runtime-port/placement-binding'
JAVA = ROOT / 'android/src/com/bako/ringlab'


def run(args):
    result = subprocess.run(list(map(str, args)), capture_output=True,
                            text=True, timeout=45)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


def main():
    vectors = json.loads((HERE / 'wire-vectors.json').read_text())['cases']
    inputs = [MODULE / 'placement.c', MODULE / 'placement.h',
              JAVA / 'HidTransfer.java', JAVA / 'HidScript.java',
              HERE / 'wire-vectors.json', Path(__file__).resolve()]
    snapshots = {p: p.read_bytes() for p in inputs}
    rows, java_cases = [], []
    for case in vectors:
        packet = bytes.fromhex(case['request_hex'])
        assert len(packet) == 16 and packet[15] == sum(packet[:15]) & 255
        rows.append('{{' + ','.join(map(str, packet)) + '},' +
                    str(0 if case['payload_valid'] else 2) + '}')
        if 'verb' in case:
            java_cases.append('checkRequest(%d,%dL,%d,%s,"%s");' % (
                case['verb'], case['session'], case['lease_ms'],
                str(case['payload_valid']).lower(), case['request_hex']))
    native = '''#include "placement.h"
#include <assert.h>
#include <stdio.h>
struct test_case { unsigned char packet[16]; unsigned result; };
static const struct test_case cases[]={CASES};
int main(void){
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++){
  struct pwn_placement state={0};unsigned char normal[16]={3};
  assert(pwn_placement_normal(&state,1,normal)==0);
  assert(pwn_placement_command(&state,1,100,cases[i].packet,0)==cases[i].result);
 }
 puts("C placement payload vectors PASS");return 0;
}
'''.replace('CASES', ',\n'.join(rows))
    java = '''package com.bako.ringlab;
import java.util.Arrays;
public final class PlacementWireCheck {
 static final class Port implements HidTransfer.Port {
  byte[] frame;Runnable accepted;
  public void send(byte[] f,Runnable a){frame=f.clone();accepted=a;}
  public void schedule(Runnable r,long ms){} public void cancel(Runnable r){}
  public boolean canQuery(){return true;} public boolean canControl(){return true;}
  public void changed(){}
 }
 static void check(boolean ok){if(!ok)throw new AssertionError();}
 static void checksum(byte[] f){int n=0;for(int i=0;i<15;i++)n+=f[i]&255;f[15]=(byte)n;}
 static byte[] reply(byte[] request){
  byte[] f=new byte[16];f[0]=0x72;f[1]=(byte)0xf4;f[2]=request[2];
  f[3]=request[3];f[4]=request[4];f[9]=33;f[10]=3;f[11]=1;checksum(f);return f;
 }
 static byte[] unhex(String h){byte[] f=new byte[h.length()/2];
  for(int i=0;i<f.length;i++)f[i]=(byte)Integer.parseInt(h.substring(2*i,2*i+2),16);return f;}
 static void checkRequest(int verb,long session,int lease,boolean valid,String expected){
  Port p=new Port();HidTransfer h=new HidTransfer(p,255);h.setConnected(true);
  check(h.refresh());p.accepted.run();check(h.onFrame(reply(p.frame)));
  check(h.isStatusKnown());check(h.placement(verb,session,lease)==valid);
  if(!valid){check(!h.isBusy());return;}
  check(Arrays.equals(p.frame,unhex(expected)));
  p.accepted.run();byte[] bad=reply(p.frame);bad[12]=1;checksum(bad);
  check(!h.onFrame(bad)&&h.isBusy());check(h.onFrame(reply(p.frame)));
  check(!h.isBusy()&&h.getCompletedOperation()==HidTransfer.PLACEMENT);
  check(h.getStatus().contains("unverified"));
 }
 public static void main(String[] args){CASES
  System.out.println("Java placement encoding and reserved-ACK guards PASS");}
}
'''.replace('CASES', '\n'.join(java_cases))
    with tempfile.TemporaryDirectory(prefix='r11c-placement-wire-', dir='/tmp') as tmp:
        tmp = Path(tmp)
        for path, data in snapshots.items():
            if path.suffix in ('.c', '.h', '.java'):
                (tmp / path.name).write_bytes(data)
        (tmp / 'wire.c').write_text(native)
        (tmp / 'PlacementWireCheck.java').write_text(java)
        run([shutil.which('clang'), '-std=c11', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=address,undefined', '-g', '-O1', tmp / 'wire.c',
             tmp / 'placement.c', '-o', tmp / 'wire'])
        print(run([tmp / 'wire']))
        run(['javac', '--release', '8', '-d', tmp, tmp / 'HidScript.java',
             tmp / 'HidTransfer.java', tmp / 'PlacementWireCheck.java'])
        print(run(['java', '-cp', tmp, 'com.bako.ringlab.PlacementWireCheck']))
    report = {'payload_vectors_passed': len(vectors),
              'java_api_cases_passed': len(java_cases),
              'source_sha256': {str(p): hashlib.sha256(b).hexdigest()
                                for p, b in snapshots.items()},
              'scope': 'Java encoding/C payload only; source authority and physical completion unproved',
              'device_calls': 0, 'flash_ready': False}
    (HERE / 'wire-checks.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
