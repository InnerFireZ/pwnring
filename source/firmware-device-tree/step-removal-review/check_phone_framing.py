#!/usr/bin/env python3
"""Verify named supplied-APK framing and execute its extracted byte-order method."""
from pathlib import Path
import hashlib,json,subprocess,tempfile
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
def main():
 p=HERE/'phone-framing-evidence.json';d=json.loads(p.read_text());records=d['records']
 assert all(r['subject']['identity']['sha256']=='7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1' for r in records)
 sources={r['normalized_result']['method']['name']:r['normalized_result']['source']['text'] for r in records if 'normalized_result' in r}
 for n in ('parserAndDispatchReqData','parserAndDispatchNotifyData'):
  assert 'acceptData(Arrays.copyOfRange(bArr, 1, bArr.length - 1))' in sources[n]
 factory=next(r for r in records if 'relevant_source' in r)
 assert 'case 72:' in factory['relevant_source'] and 'return new TodaySportDataRsp();' in factory['relevant_source']
 named=json.loads((HERE/'phone-evidence.json').read_text())
 today=next(r['normalized_result']['source']['text'] for r in named['records'] if r.get('normalized_result',{}).get('class_name','').endswith('.TodaySportDataRsp'))
 assert 'setTotalSteps(BLEDataFormatUtils.bytes2Int(new byte[]{bArr[0], bArr[1], bArr[2]}))' in today
 apk=ROOT/'QRing_1.0.0.35_APKPure.apk';assert hashlib.sha256(apk.read_bytes()).hexdigest()=='7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1'
 method=sources['bytes2Int']
 harness='''public static void main(String[] args) { int[] values={0,1,0x1234,0x123456,0xffffff}; for(int v:values){ byte[] payload={(byte)(v>>>16),(byte)(v>>>8),(byte)v}; if(bytes2Int(payload)!=v)throw new AssertionError("byte order"); } System.out.println("PASS:5 actual APK big-endian24 vectors"); }'''
 with tempfile.TemporaryDirectory(prefix='r11c-step-phone-',dir='/tmp') as tmp:
  source=Path(tmp)/'ExtractedByteOrder.java';source.write_text('public final class ExtractedByteOrder {\n'+method+'\n'+harness+'\n}\n')
  subprocess.run(['javac','-d',tmp,str(source)],check=True)
  subprocess.run(['java','-cp',tmp,'ExtractedByteOrder'],check=True)
 result=dict(apk_sha256=hashlib.sha256(apk.read_bytes()).hexdigest(),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),evidence_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),both_parsers_strip_command_and_checksum=True,command72_selects_named_today_step_decoder=True,first_three_payload_bytes_named_total_steps=True,actual_apk_byte_order_vectors=5,wire_step_bytes='frame[1..3], big-endian24',apk_executed=False,device_calls=False,flash_ready=False)
 (HERE/'phone-framing-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:2 framing paths, command72 factory association, named step field; no APK/device execution')
if __name__=='__main__':main()
