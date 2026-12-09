#!/usr/bin/env python3
"""Guarded compiled variant in the unchanged actual native Menu harness."""
from pathlib import Path
import hashlib,importlib.util,inspect,itertools,json,re,subprocess,sys
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1]
SOURCE=HERE/'stock17_step_menu.c'
GUARDS=('PWNRING_SELECT_STOCK17_MENU_ABI','PWNRING_NO_HEART_MENU','PWNRING_NO_STEP_MENU')
NEXT=bytes.fromhex('401cc0b2022801d0032800d105207047')
RESTORE=bytes.fromhex('6879022801d0032801d10520687100287047')
MENU_PIN='1e7a12c9a7c90777349db5cce2e1c8a962c7b785846ed68b6a40fa5382de6d81'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('step_menu_compiled_source',BASE/'runtime-port/menu-binding/check_menu.py')
checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker);proof=checker.proof

def direct_abi(raw,ram,overlay):
    cpu=proof.stock.setup(raw,ram,overlay);cpu.mem_map(0x850000,0x1000);cpu.mem_write(0x850000,NEXT+RESTORE)
    registers=[UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,*proof.SAVED]
    for value in range(256):
        saved={reg:0xa1230000+i for i,reg in enumerate(registers)}
        for reg,word in saved.items():cpu.reg_write(reg,word)
        cpu.reg_write(UC_ARM_REG_R0,0x12340000|value);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
        cpu.emu_start(0x850001,0x1000,count=30)
        expected=(value+1)&255;expected=5 if expected in (2,3) else expected
        assert cpu.reg_read(UC_ARM_REG_R0)==expected
        assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and all(cpu.reg_read(r)==v for r,v in saved.items())
    for value in range(256):
        expected=5 if value in (2,3) else value;memory=bytearray([0xa5]*48);memory[5]=value;cpu.mem_write(0x20dbb4,bytes(memory))
        saved={reg:0xa1230000+i for i,reg in enumerate(registers)};saved[UC_ARM_REG_R5]=0x20dbb4
        for reg,word in saved.items():cpu.reg_write(reg,word)
        cpu.reg_write(UC_ARM_REG_R0,0xdeadbeef);cpu.reg_write(UC_ARM_REG_APSR,0xf0000000);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
        cpu.emu_start(0x850001+len(NEXT),0x1000,count=30);memory[5]=expected
        assert bytes(cpu.mem_read(0x20dbb4,48))==bytes(memory) and cpu.reg_read(UC_ARM_REG_R0)==expected
        assert cpu.reg_read(UC_ARM_REG_APSR)&0xf0000000==(0x60000000 if expected==0 else 0x20000000)
        assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and all(cpu.reg_read(r)==v for r,v in saved.items())
    return dict(cases=512,next_upper_input_bits_and_uxtb_cases=256,restore_cmp0_nzcv_cases=256,other_registers_preserved=True,only_saved_byte_written=True)

def main():
    canonical=BASE/'runtime-port/menu-binding/stock17_menu.c';assert sha(canonical)==MENU_PIN
    status=BASE/'runtime-port/release-status.json';inputs=json.loads(status.read_text())['sources_sha256'];assert len(inputs)==195 and all(sha(ROOT/n)==v for n,v in inputs.items())
    protected=[canonical,status,BASE/'runtime-port/menu-binding/check_menu.py',BASE/'pulse-removal-review/menu-check.py'];before={str(p):sha(p) for p in protected}
    changes=[('if current==2:expected[13]=expected[5]=5','if current in (1,2):expected[13]=expected[5]=5'),('if saved==3:expected[13]=expected[5]=5','if saved in (2,3):expected[13]=expected[5]=5'),('assert cycle==[1,2,5,1,2,5,1]','assert cycle==[1,5,1,5,1,5,1]')]
    comparison=inspect.getsource(proof.compare)
    for old,new in changes:assert comparison.count(old)==1;comparison=comparison.replace(old,new)
    exec(compile(comparison,'<isolated-step-menu-expectations>','exec'),proof.__dict__)
    proof.INCREMENT=NEXT;proof.RESTORE=RESTORE
    flags=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
    build=HERE/'build';build.mkdir(exist_ok=True);obj=build/'stock17-step-menu.o';commands=[];refusals=[]
    for bits in itertools.product((False,True),repeat=3):
        if all(bits):continue
        args=[*flags,*['-D'+n for n,b in zip(GUARDS,bits) if b],'-c',str(SOURCE),'-o',str(obj)];commands.append(args);result=subprocess.run(args,capture_output=True,text=True,timeout=30)
        assert result.returncode and 'error:' in result.stderr;refusals.append(dict(selected=[n for n,b in zip(GUARDS,bits) if b],rejected=True))
    args=[*flags,*['-D'+n for n in GUARDS],'-c',str(SOURCE),'-o',str(obj)];commands.append(args);subprocess.run(args,check=True,capture_output=True,text=True)
    result=checker.check_compiled(obj)
    assert [result['functions'][n]['bytes'] for n in ('pwn_stock17_menu_next','pwn_stock17_menu_restore')]==[16,18]
    result['code_bytes']=sum(f['bytes'] for f in result['functions'].values());assert result['code_bytes']==34 and result['cantunwind_bytes']==16
    raw=proof.stock.ORIGINAL.read_bytes();proof.qualify(raw);proof.stock.validate(raw);ram,overlay,unused=proof.stock.initialize(raw)
    leaf=direct_abi(raw,ram,overlay);candidate=proof.Menu(raw,ram,overlay,True)
    assert candidate.run(12,2,0x11)[13]==12
    assert candidate.run(1,12,0x0f)[13]==12 and candidate.run(12,12,0x0f)[13]==12
    attributes=subprocess.run(['readelf','-A',str(obj)],check=True,capture_output=True,text=True).stdout
    assert re.search(r'Tag_CPU_arch:\s+v6S-M\b',attributes) and re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attributes)
    assert all(sha(Path(p))==v for p,v in before.items()) and all(sha(ROOT/n)==v for n,v in inputs.items())
    report=dict(original_sha256=proof.PIN,compile_guards=list(GUARDS),missing_selector_rejections=refusals,arm=result,leaf_abi=leaf,code_bytes=34,baseline_code_bytes=26,code_delta_bytes=8,cantunwind_bytes=16,new_ram_bytes=0,current_and_saved12_preserved=True,native_expectation_changes=changes,object_path=str(obj.relative_to(ROOT)),object_sha256=sha(obj),source_sha256={str(p.relative_to(ROOT)):sha(p) for p in [SOURCE,Path(__file__),BASE/'runtime-port/menu-binding/check_menu.py',BASE/'pulse-removal-review/menu-check.py']},frozen195_inputs_unchanged=True,canonical_menu_unchanged=True,production_selected=False,full_step_removal_proved=False,hardware_tested=False,flash_ready=False)
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');print(json.dumps({k:report[k] for k in ['code_bytes','code_delta_bytes','object_sha256','leaf_abi','frozen195_inputs_unchanged','flash_ready']},indent=2));print('Native Menu comparisons:',result['native_caller_checks'])
if __name__=='__main__':main()
