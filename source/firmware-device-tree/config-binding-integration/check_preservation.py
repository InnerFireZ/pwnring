#!/usr/bin/env python3
"""Read-only closure of preserved inputs, relocations and symbolic hook guards."""
import ast,collections,hashlib,importlib.util,json
from pathlib import Path
spec=importlib.util.spec_from_file_location('i',Path(__file__).with_name('check_integration.py'));i=importlib.util.module_from_spec(spec);spec.loader.exec_module(i)
HERE=i.HERE; ROOT=i.ROOT; BASE=i.BASE
sha=i.sha; report=json.loads((HERE/'map-checks.json').read_text());obj=i.COMBINED
assert sha(obj)==report['combine']['combined_sha256']
oldsecs=set(i.allocated(i.A38))-{i.BOOT}
prior=collections.Counter(x for x in i.relocs(i.A38) if x[0] in oldsecs)
current=collections.Counter(x for x in i.relocs(obj) if x[0] in oldsecs)
assert current==prior
original=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
fn={r['name']:r for r in report['function_map']};hooks=[]
planner=BASE/'image-layout/reviewed_patches.py';tree=ast.parse(planner.read_text());values={}
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('CALLS','FIXED_PATCHES'):
        values[node.targets[0].id]=ast.literal_eval(node.value)
for a,expected,symbol in values['CALLS']:
    assert original[a-0x825fb0:a-0x825fb0+len(bytes.fromhex(expected))].hex()==expected
    assert symbol in fn and fn[symbol]['size']>=2
    target=int(fn[symbol]['address'],16);assert target&1
    d=(target&~1)-(a+4);assert -(1<<22)<=d<(1<<22) and not d%2
    hooks.append(dict(address=hex(a),expected=expected,target_symbol=symbol,target=hex(target),kind='symbolic_BL'))
for a,expected,replacement,purpose in values['FIXED_PATCHES']:
    assert original[a-0x825fb0:a-0x825fb0+len(bytes.fromhex(expected))].hex()==expected
    assert len(bytes.fromhex(expected))==len(bytes.fromhex(replacement))
    hooks.append(dict(address=hex(a),expected=expected,replacement=replacement,purpose=purpose,kind='fixed_metadata'))
assert len(hooks)==23
# Repoint the existing boot hook, adding only the three new configuration routes.
byaddr={r['address']:r for r in hooks}
for r in report['configuration_route_metadata']:
    if r['address'] in byaddr:
        old=byaddr[r['address']];assert old['expected']==r['expected'] and old['target_symbol']==r['target_symbol'] and old['target']==r['target']
    else:hooks.append(r)
hooks+=report['retirement_patch_metadata']
occupied=set()
for r in hooks:
    a=int(r['address'],16);b=bytes.fromhex(r['expected']);positions=set(range(a,a+len(b)))
    assert not positions&occupied,(r,positions&occupied);occupied|=positions
    assert original[a-0x825fb0:a-0x825fb0+len(b)]==b
# New body is equal to tested cold prototype; its only changed declaration is getter ownership.
assert i.allocated(HERE/'boot.o')[i.BOOT].data()==i.allocated(i.COLD/'build/stock17_boot_cfg.o')[i.BOOT].data()
assert i.allocated(obj)['.text.runtime_private_store_port'].data()==i.allocated(i.A38)['.text.runtime_private_store_port'].data()
# New veneer is the documented two-instruction R1-scratch adapter, not a substitute body.
assert i.allocated(obj)['.text.pwn_cfg_scalar12_veneer'].data()[:4].hex()=='00490847'
assert i.allocated(obj)['.text.pwn_cfg_bulk_original_proxy'].data().hex()=='10b517e3'
assert i.undef(obj)==i.PORTS
pins=json.loads((i.H/'release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
artifacts=['configuration-bound-candidate.o','stock17_boot_cfg_bound.c','revision_storage.c','scalar_veneer.S','boot.o','state.o','scalar-veneer.o','without-old-boot.o','strict-configuration.ld','strict-failure.map','strict-attempt.json','combine-checks.json','map-checks.json','symbolic-patches.json','check_integration.py','check_map.py']
result=dict(passed=True,original_nonboot_relocations_exact= sum(prior.values()),total_allocated_relocations=sum(i.relocs(obj).values()),
   fixed_original_hook_records_checked=23,all_guarded_symbolic_patch_records=len(hooks),hooks=hooks,
   old_attempts_unmodified_sha256={n:sha(i.OLD/n) for n in ['strict-attempt.json','strict-failure.map','strict-failure-map.ld','numeric-step-menu-combined.o']},
   files_sha256={n:sha(HERE/n) for n in artifacts},planner_sha256=sha(planner),
   canonical195_inputs_unchanged=True,original_getter_body_unchanged=True,boot_matches_cold_prototype=True,
   no_new_link_in_this_check=True,no_serialization=True,no_model_submit_substitution=True,production_selected=False,flash_ready=False)
(HERE/'preservation-checks.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:result[k] for k in ['passed','original_nonboot_relocations_exact','total_allocated_relocations','fixed_original_hook_records_checked','all_guarded_symbolic_patch_records']},indent=2))
