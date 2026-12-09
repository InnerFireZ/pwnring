#!/usr/bin/env python3
"""Pinned stock17 cold-service comparison; emulator-only legacy retirement, no image."""
from pathlib import Path
import hashlib,importlib.util,json,struct,sys,tempfile
from unicorn import UC_HOOK_MEM_READ
from unicorn.arm_const import *

HERE=Path(__file__).resolve().parent
BASE=HERE.parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(BASE/'display-transport-port'))
import check_gatt_register as registration
spec=importlib.util.spec_from_file_location('legacy_cold_ram_fixture',BASE/'ram-init-port/check_ram_init.py')
ram=importlib.util.module_from_spec(spec);spec.loader.exec_module(ram)
PIN=ram.SHA256
ENTRY=0x83a964
RETIRED=(0x845a00,0x845e2c)
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
SERVICES=[0x82dc78,0x82db62,0x82da50,0x82de96,ENTRY]
SENDERS=[0x829cec,0x829d22,0x829d4c,0x829d9a,0x829dc4]

def validate(raw):
    ram.validate(raw)
    assert raw[ENTRY-ram.BIAS:ENTRY-ram.BIAS+4]==bytes.fromhex('3eb51549')
    assert raw[0x82d822-ram.BIAS:0x82d826-ram.BIAS]==bytes.fromhex('0df09ff8')
    assert raw[0x82d826-ram.BIAS:0x82d828-ram.BIAS]==bytes.fromhex('2071')

class Cold(ram.Fixture):
    def __init__(self,raw,pages,retired,fill,builtin=0,capacity=6,fail_service=None,compiled=()):
        self.pages=pages;self.compiled=compiled;self.retired=retired;self.builtin=builtin;self.capacity=capacity
        self.fail_service=fail_service;self.phase='boot';self.order=[];self.registrations=[]
        self.opaque=[];self.allocations=[];self.send_calls=[];self.active_service=None
        self.poison_touches=[];self.selectors=[];self.end_result=0x13572468
        super().__init__(raw,True,fill)
        self.cpu.mem_map(0x800000,0x20000)
        for address,data in pages:self.cpu.mem_write(address,data)
        self.cpu.mem_map(0x850000,0x30000)
        for address,data in compiled:self.cpu.mem_write(address,data)
        self.cpu.mem_write(0x82d7f6,bytes([capacity,0x20]))
        if retired:
            self.cpu.mem_write(ENTRY,bytes.fromhex('ff207047'))
            self.cpu.mem_write(RETIRED[0],b'\xa5'*(RETIRED[1]-RETIRED[0]))
        self.cpu.hook_add(UC_HOOK_MEM_READ,self.poison_read)
    def poison_read(self,cpu,access,address,size,value,ignored):
        if self.retired and address<RETIRED[1] and address+size>RETIRED[0]:
            self.poison_touches.append([hex(address),size]);raise AssertionError('Retired table read')
    def returned(self,value=0):
        self.cpu.reg_write(UC_ARM_REG_R0,value);self.cpu.reg_write(UC_ARM_REG_PC,self.cpu.reg_read(UC_ARM_REG_LR))
    def code(self,cpu,address,size,ignored):
        args=[cpu.reg_read(r) for r in REGS]
        if self.retired and RETIRED[0]<=address<RETIRED[1]:raise AssertionError('Retired table executed')
        if address==0x1000:cpu.emu_stop();return
        if address in SERVICES:
            self.active_service=address
            if address!=ENTRY or not self.retired:self.order.append(address)
        if address==0x4926:
            assert args[0] in (0x3100,0x3102,0x3104),hex(args[0])
            self.selectors.append(hex(args[0]));return
        if address==0x83c008:
            if self.phase=='services':
                assert self.active_service in SERVICES
                self.registrations.append({'wrapper':hex(self.active_service),'attributes':hex(args[1]),'bytes':args[2]})
                if self.active_service==self.fail_service:
                    self.returned(0);return
            return # Actual pinned SDK/native registration path, not a synthetic ID.
        if address==0x810ed0:self.returned(1);return
        if address==0x12c8a:
            assert args[0]==0 and args[1]==28*(self.capacity+2*self.builtin)
            self.allocations.append(args[1]);cpu.mem_write(registration.TABLE,bytes(args[1]));self.returned(registration.TABLE);return
        if address==0x816660:
            assert self.builtin and args[:2]==[1,1];self.opaque.append('optional builtin initializer');self.returned();return
        if address==0x80e560:
            assert args[1]==28 and args[0]%28==0;self.returned(args[0]//28);return
        if address==0x5aa8:self.returned();return
        if address==0x83c12c:
            assert args[0]==1;self.opaque.append('stock feature helper');self.returned(1);return
        if address==0x83ad52:
            assert args[1]==1;self.opaque.append('stock auxiliary profile helper');self.returned(9);return
        if address==0x82e4f8:
            self.opaque.append('stock final initializer subhelper');self.returned(self.end_result);return
        if address==0x83c0d2:
            self.send_calls.append(args);raise AssertionError('Cold legacy sender reached native send')
        if address in (0x3f848,0x3f914,0x3f7a8):super().code(cpu,address,size,ignored);return
        # The allocator/helper/activation stubs above are the same documented
        # boundaries as check_gatt_register; all other executed bytes must exist.
        registration.readable(self.raw,self.pages,self.compiled,address,size)
    def invoke(self,address,*args):
        for reg,value in zip(REGS,args):self.cpu.reg_write(reg,value)
        for i,reg in enumerate(SAVED):self.cpu.reg_write(reg,0xa5000000+i)
        self.cpu.reg_write(UC_ARM_REG_SP,0x203000);self.cpu.reg_write(UC_ARM_REG_LR,0x1001)
        self.cpu.mem_write(0x202d00,b'\x5a'*32)
        self.cpu.emu_start(address|1,0x1000,count=100000)
        assert self.cpu.reg_read(UC_ARM_REG_PC)==0x1000,'Instruction bound exceeded'
        assert self.cpu.reg_read(UC_ARM_REG_SP)==0x203000
        assert [self.cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
        assert self.read(0x202d00,32)==b'\x5a'*32
        return self.cpu.reg_read(UC_ARM_REG_R0)
    def cold(self):
        self.invoke(0x826450);self.invoke(0x826470);self.invoke(0x8269e4,0)
        assert self.read(0x20db9a,2)==b'\0\0'
        self.cpu.mem_write(0x207484,bytes([self.builtin]));self.cpu.mem_write(0x20775c,b'\0')
        self.cpu.mem_write(0x2077a0,bytes(16));self.phase='services'
        before=self.read(0x20e030,3024);heap=self.read(0x20ec00,256)
        assert self.invoke(0x82d7f4)==self.end_result
        assert self.read(0x20e030,3024)==before and self.read(0x20ec00,256)==heap
        assert self.read(0x20db9a,2)==b'\0\0'
        assert self.read(0x2077ac,4)==struct.pack('<I',0x82d065)
        assert self.order==SERVICES[:4]+([] if self.retired else [ENTRY])
        assert self.allocations==[28*(self.capacity+2*self.builtin)]
        assert not self.poison_touches


def compare(raw,pages,fill,builtin,capacity,custom_entry,compiled,fail_service=None):
    baseline=Cold(raw,pages,False,fill,builtin,capacity,fail_service,compiled)
    retired=Cold(raw,pages,True,fill,builtin,capacity,fail_service,compiled)
    for f in (baseline,retired):f.cold()
    a,b=baseline.read(0x209be7,6),retired.read(0x209be7,6)
    assert a[:4]==b[:4] and a[5:]==b[5:] and b[4]==255
    expected=4-int(fail_service in SERVICES[:4])
    assert baseline.read(0x2077a0,1)==bytes([expected+1])
    assert retired.read(0x2077a0,1)==bytes([expected])
    # Everything in original application globals except the removed service's
    # stored ID and callback pointer must be identical. Native registry is below.
    original=bytearray(baseline.read(ram.GLOBAL_START,ram.GLOBAL_END-ram.GLOBAL_START))
    changed=bytearray(retired.read(ram.GLOBAL_START,ram.GLOBAL_END-ram.GLOBAL_START))
    differences=[ram.GLOBAL_START+i for i,(x,y) in enumerate(zip(original,changed)) if x!=y]
    assert set(differences)<=set([0x209beb,*range(0x20dba0,0x20dba4)]),list(map(hex,differences))
    assert baseline.read(registration.TABLE,28*expected)==retired.read(registration.TABLE,28*expected)
    assert retired.read(registration.TABLE+28*expected,28*(capacity+2*builtin-expected))==bytes(28*(capacity+2*builtin-expected))
    assert baseline.opaque==retired.opaque
    assert baseline.registrations[:-1]==retired.registrations
    custom_results=[]
    for f in (baseline,retired):
        f.phase='custom';count=f.read(0x2077a0,1)[0]
        f.cpu.mem_write(registration.ATTRS,bytes(range(28))*11)
        f.cpu.mem_write(0x203000,struct.pack('<II',*registration.CALLBACKS[1:]))
        f.cpu.mem_write(registration.OUT,b'\xff')
        accepted=f.invoke(custom_entry,registration.OUT,registration.ATTRS,308,registration.CALLBACKS[0])
        custom_id=f.read(registration.OUT,1)[0]
        assert custom_id==count and accepted==int(count<capacity+2*builtin)
        custom_results.append({'id':custom_id,'accepted':bool(accepted)})
    assert custom_results[1]['accepted'] and custom_results[1]['id']!=255
    before=retired.read(0x2077a0,16)
    assert retired.invoke(ENTRY,0x82d065)==255 and retired.read(0x2077a0,16)==before
    for address in SENDERS:
        retired.phase='sender';retired.invoke(address,0x201000,16,0)
    assert not retired.send_calls and retired.read(0x20db9a,2)==b'\0\0'
    return baseline,retired,{'fill':fill.hex(),'builtins_modeled':builtin,'requested_capacity':capacity,
      'allocation_bytes_preserved':baseline.allocations[0],'native_public_selectors':sorted(set(retired.selectors)),'stored_app_id_bytes_with_modeled_auxiliary':list(b),
      'native_registered_count_before':expected+1,'native_registered_count_after':expected,
      'failed_ordinary_wrapper':None if fail_service is None else hex(fail_service),
      'custom_registration_boundary':custom_results,'other_app_globals_identical':True,'legacy_cold_senders_refused':len(SENDERS),
      'retained_entry_returns_invalid_id':True,'registers_sp_redzones_preserved':True}


def main():
    raw=ram.ORIGINAL.read_bytes();validate(raw);pages,evidence=registration.captured_pages()
    results=[]
    temporary=tempfile.TemporaryDirectory(prefix='r11c-cold-register-',dir='/tmp')
    custom_entry,compiled,custom_obj_hash=registration.compile_port(Path(temporary.name))
    for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
        for builtin in (0,1):
            for capacity in (5,6):
                _,_,result=compare(raw,pages,fill,builtin,capacity,custom_entry,compiled);results.append(result)
    for failed in SERVICES[:4]:
        _,_,result=compare(raw,pages,b'\xa5',0,6,custom_entry,compiled,failed);results.append(result)
    for at in (ENTRY-ram.BIAS,0x82d822-ram.BIAS,RETIRED[0]-ram.BIAS):
        bad=bytearray(raw);bad[at]^=1
        try:validate(bad)
        except (ValueError,AssertionError):pass
        else:raise AssertionError('Changed original accepted')
    assert hashlib.sha256(ram.ORIGINAL.read_bytes()).hexdigest()==PIN
    report={'original_sha256':PIN,'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
      'dependency_source_sha256':{str(p.relative_to(BASE)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (BASE/'ram-init-port/check_ram_init.py',BASE/'display-transport-port/check_gatt_register.py',BASE/'display-transport-port/check_gatt_send.py',BASE/'display-transport-port/stock17_gatt_register.c')},
      'cases':results,'original_corruption_rejections':3,'legacy_entry_patch_emulator_only':{'address':hex(ENTRY),'expected':'3eb51549','replacement':'ff207047'},
      'poisoned_table_span':[hex(a) for a in RETIRED],'native_current_capture_inputs':evidence,
      'executed':'Original cold BSS/data/overlay initializer; service initializer and retained wrappers; recorded public native server-init/registration; legacy sender gates',
      'substitutions':['ROM copies/clear/compare/log','allocation returns private synthetic service table','server-init platform readiness returns1','optional built-in initialization body','stock feature/auxiliary-profile helper and final initializer subhelper bodies','attribute-count arithmetic quotient'],
      'custom_registration_port_object_sha256':custom_obj_hash,'custom_registration_boundary_executed':True,'custom_attributes_fixture_only':True,'custom_keyboard_runtime_initialization_executed':False,'hardware_tested':False,'firmware_image_created':False,'flash_ready':False}
    temporary.cleanup()
    (HERE/'cold-init-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'cold_initialization_cases':len(results),'cold_sender_refusals':len(results)*len(SENDERS),'original_corruption_rejections':3,'flash_ready':False}))

if __name__=='__main__':main()
