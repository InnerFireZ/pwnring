#!/usr/bin/env python3
"""One independent hot/private host case; old regression main is not executed."""
from pathlib import Path
import hashlib,json,subprocess,tempfile
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[5]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    receipt=json.loads((HERE/'checks.json').read_text());fit=json.loads((HERE/'fit.json').read_text())
    assert receipt['candidate_sha256']==fit['candidate_sha256']=='16307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd'
    for path,pin in receipt['source_sha256'].items():assert sha((HERE/Path(path).name).read_bytes())==pin,path
    original=ROOT/'analysis/r11c-1304-stock/runtime-port/runtime_test.c'
    assert sha(original.read_bytes())==receipt['source_sha256'][str(original.relative_to(ROOT))]
    staged=(HERE/'staged_test.c').read_text();assert staged.count('int main(void){')==1
    prefix=staged.split('int main(void){')[0]
    assert prefix.count('#include "../../runtime_test.c"')==1
    prefix=prefix.replace('#include "../../runtime_test.c"','#include "'+str(original)+'"')
    (HERE/'focused_fixture_prefix.h').write_text(prefix)
    commands=json.loads((HERE/'commands.json').read_text())
    compile_command=next(c for c in commands if c and c[0]=='/usr/bin/clang' and '-fsanitize=address,undefined' in c and '-DPWNRING_R11C_HOT_LAYOUT' in c and '-DRUNTIME_WITH_PRIVATE' in c)
    source_hashes={};upstream=ROOT/'analysis/r11c-1304-stock/runtime-port/placement-binding/integration'
    with tempfile.TemporaryDirectory(prefix='pwn-focused-restoration-',dir='/tmp') as d:
        command=[]
        for value in compile_command:
            path=Path(value)
            if value==str(upstream):value=str(HERE)
            elif path.suffix=='.c':
                if path.name=='staged_test.c':value=str(HERE/'focused_main.c')
                elif path.name in ('hid_runtime_staged.c','placement_bridge.c','placement.c'):value=str(HERE/path.name)
                source_hashes[value]=sha(Path(value).read_bytes())
            command.append(value)
        command[command.index('-o')+1]=str(Path(d)/'focused')
        compiled=subprocess.run(command,capture_output=True,text=True);assert compiled.returncode==0,compiled.stderr
        result=subprocess.run([str(Path(d)/'focused')],capture_output=True,text=True);assert result.returncode==0,result.stderr
    assert 'Independent focused placement PASS:' in result.stdout and 'R11C runtime PASS:' not in result.stdout
    output=dict(candidate_sha256=fit['candidate_sha256'],subject_bridge_sha256=sha((HERE/'placement_bridge.c').read_bytes()),
        command=command,result=result.stdout.strip(),compiled_sources=source_hashes,fixture_prefix_sha256=sha(prefix.encode()),
        old_regression_main_executed=False,real_command_cache_queue_postlude_tick_executed=True,
        model_and_submit_host_interfaces_only=True,native_or_physical_completion_proved=False,production_changes=False,flash_ready=False)
    (HERE/'focused-review.json').write_text(json.dumps(output,indent=2)+'\n');print(result.stdout.strip())
if __name__=='__main__':main()
