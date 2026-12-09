"""Reuse frozen staged tests with only variant bridge input/output paths changed."""
from pathlib import Path
import hashlib,json,sys,types
HERE=Path(__file__).resolve().parent;BASE=HERE.parent;VARIANT=HERE/'remove_redundant_getter'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
frozen=json.loads((BASE/'checks.json').read_text());before={BASE/name:sha(BASE/name) for name in ['placement_bridge.c','placement_bridge.h','hid_runtime_staged.c','staged_test.c','check_staged.py','m0_staged_check.py','checks.json','commands.json']}
assert frozen['candidate_sha256']=='16307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd'
source=(BASE/'check_staged.py').read_text();changes=[("HERE/'placement_bridge.c'","VARIANT/'placement_bridge.c'"),("build=HERE/'build'","build=VARIANT/'build'"),("(HERE/'checks.json').write_text","(VARIANT/'checks.json').write_text"),("(HERE/'commands.json').write_text","(VARIANT/'commands.json').write_text")]
for old,new in changes:
 assert old in source,old;source=source.replace(old,new)
module=types.ModuleType('isolated_size_validation');module.__file__=str(BASE/'check_staged.py');module.VARIANT=VARIANT
sys.path.insert(0,str(BASE));exec(compile(source,str(BASE/'check_staged.py'),'exec'),module.__dict__);module.main()
r=json.loads((VARIANT/'checks.json').read_text());r['source_sha256'].pop(str((BASE/'placement_bridge.c').relative_to(module.ROOT)))
r['source_sha256'].update({str(p.relative_to(module.ROOT)):sha(p) for p in [VARIANT/'placement_bridge.c',VARIANT/'placement_bridge.h',Path(__file__)]})
r.update({'bridge_only_variant':True,'frozen_subject_sha256':frozen['candidate_sha256'],'flash_saving_vs_frozen_bytes':frozen['flash_bytes']-r['flash_bytes'],'test_adapter':{'frozen_checker_sha256':sha(BASE/'check_staged.py'),'only_input_output_path_substitutions':changes,'changed_test_assertions':False},'original_frozen_files_unchanged':all(sha(p)==v for p,v in before.items()),'production_selected':False})
assert r['original_frozen_files_unchanged'] and r['flash_saving_vs_frozen_bytes']==12
(VARIANT/'checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'test-adapter.json').write_text(json.dumps(r['test_adapter'],indent=2)+'\n');print('PASS isolated getter-only variant:12B saved; frozen source/receipts preserved')
