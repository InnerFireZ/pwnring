#!/usr/bin/env python3
"""Independent public CLOCK API arithmetic/ABI checks; no device operations."""
from pathlib import Path
import hashlib,io,json,shutil,struct,subprocess,sys,tempfile
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.arm_const import *

HERE=Path(__file__).resolve().parent
PROBE=HERE.parent
ROOT=HERE.parents[3]
CAPTURE=PROBE/'third-pass'
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/os/os_sched.h')
MASK=(1<<32)-1
REGS=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]


def captured_clock():
    receipt=json.loads((CAPTURE/'capture-checks.json').read_bytes())
    assert receipt['clock_scope_only'] and receipt['all_operations_successful'] and receipt['uart_restore_acknowledged']
    assert (receipt['address'],receipt['hardware'],receipt['firmware'])==('XX:XX:XX:XX:XX:XX','RT11C_V1.0','RT11C_1.00.12_250610')
    wanted={0x13160:64,0x132a8:16,0x13850:96,0x13c10:8,0xfcf6:64,0x201580:8}
    rows={int(row['address'],16):row for row in receipt['samples']}
    samples={}
    for address,size in wanted.items():
        data=(CAPTURE/('clock-%08x.sample'%address)).read_bytes();row=rows[address]
        assert len(data)==row['bytes']==size and row['repeats_match'] and hashlib.sha256(data).hexdigest()==row['sha256']
        samples[address]=data
    assert struct.unpack_from('<II',samples[0x132a8],4)==(0x201580,0x201584)
    assert struct.unpack('<II',samples[0x13c10])==(0x200364,0x200464)
    assert samples[0x201580]==bytes(8)
    return samples,receipt


NATIVE_INPUTS={0x10014:4,0x20037d:1,0x200484:4,0x3f97a:64,0x3f9d0:64}


def load_native_clock_capture(*directories):
    """Merge explicit CLOCK-only receipts; missing native coverage is an error."""
    base,previous=captured_clock();available={}
    wanted={**{a:len(data) for a,data in base.items()},**NATIVE_INPUTS}
    for directory in map(Path,directories):
        receipt=json.loads((directory/'capture-checks.json').read_bytes())
        if not (receipt['clock_scope_only'] and receipt['all_operations_successful'] and receipt['uart_restore_acknowledged']):
            raise ValueError('CLOCK capture/restore is not verified')
        if any(receipt[key]!=previous[key] for key in ('address','hardware','firmware')):
            raise ValueError('CLOCK capture identity differs')
        for row in receipt['samples']:
            address=int(row['address'],16)
            if address not in wanted:continue
            data=(directory/('clock-%08x.sample'%address)).read_bytes()
            if not (len(data)==row['bytes']==wanted[address] and row['repeats_match'] and hashlib.sha256(data).hexdigest()==row['sha256']):
                raise ValueError('CLOCK sample hash/length mismatch '+hex(address))
            if address in base and data!=base[address]:raise ValueError('Prior CLOCK guard differs '+hex(address))
            if address in available and data!=available[address]['data']:raise ValueError('CLOCK captures disagree '+hex(address))
            available[address]={'data':data,'sha256':row['sha256']}
    missing=set(wanted)-set(available)
    if missing:raise ValueError('Missing pinned CLOCK samples: '+', '.join(hex(a) for a in sorted(missing)))
    return {address:available[address] for address in NATIVE_INPUTS}


def make_clock_cpu(native_inputs=None):
    """Return(cpu, values, counters); default models kernel/math as before.

    Native inputs are explicit address->{data,sha256}; use the receipt loader.
    Native mode executes captured getter/division and never models their results.
    call() changes only the captured counter input, not guard/Hz/clock patch slots.
    """
    samples,_=captured_clock();native=native_inputs is not None;counter=None
    if native:
        if not isinstance(native_inputs,dict) or set(native_inputs)!=set(NATIVE_INPUTS):
            raise ValueError('Native mode requires every exact CLOCK metadata/math sample')
        for address,size in NATIVE_INPUTS.items():
            record=native_inputs[address]
            if not isinstance(record,dict) or set(record)!={'data','sha256'}:raise ValueError('Native sample requires data/SHA-256')
            data=bytes(record['data'])
            if len(data)!=size or hashlib.sha256(data).hexdigest()!=record['sha256']:
                raise ValueError('Native CLOCK sample hash/length mismatch '+hex(address))
            samples[address]=data
        base=struct.unpack('<I',samples[0x10014])[0];counter=base+0xc
        if base&3 or not 0x200000<=counter<=0x20fffc or 0x20efb0<=counter<0x20f000:
            raise ValueError('Captured kernel counter cannot be placed safely in this fixture')
        if any(a<counter+4 and counter<a+len(data) for a,data in samples.items()):
            raise ValueError('Kernel counter overlaps captured CLOCK metadata')
        hz=struct.unpack('<I',samples[0x200484])[0];guard=samples[0x20037d][0]
        if guard&1 or not hz:raise ValueError('Captured mode does not select a positive-Hz native CLOCK fallback')
    cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
    for address,size in [(0x1000,0x1000),(0xf000,0x1000),(0x10000,0x1000),(0x13000,0x1000),(0x3f000,0x1000),(0x200000,0x10000)]:cpu.mem_map(address,size)
    for address,data in samples.items():cpu.mem_write(address,data)
    values={'raw_ticks':0,'hz':hz if native else 100,'guard':guard if native else 0,'patch_time':None,'patch_ticks':None,'patch_accept':True}
    seen={'kernel':0,'division':0,'time_patch':0,'ticks_patch':0}
    if native:seen.update(native_kernel_instructions=0,native_math_instructions=0)
    allowed=[(0x13162,0x131a0),(0x13850,0x1388c)]
    if native:allowed.extend([(0xfcf6,0xfcfc),(0x3f97a,0x3f9ba),(0x3f9d0,0x3fa10)])
    def return_to_caller():cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    def hook(c,address,size,ignored):
        if native:
            if 0xfcf6<=address<0xfcfc:seen['native_kernel_instructions']+=1
            if 0x3f97a<=address<0x3f9ba or 0x3f9d0<=address<0x3fa10:seen['native_math_instructions']+=1
        if address==0xfcf6:
            seen['kernel']+=1
            if not native:c.reg_write(UC_ARM_REG_R0,values['raw_ticks']&MASK);return_to_caller()
        elif address==0x3f97a:
            seen['division']+=1
            if not native:
                a,b=c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)
                assert a==1000 and b==values['hz'] and b>0
                c.reg_write(UC_ARM_REG_R0,a//b);c.reg_write(UC_ARM_REG_R1,a%b);return_to_caller()
        elif address in (0x20a000,0x20a100):
            if native:raise AssertionError('Uncaptured CLOCK patch callback in native mode')
            key='patch_time' if address==0x20a000 else 'patch_ticks';seen['time_patch' if address==0x20a000 else 'ticks_patch']+=1
            pointer=c.reg_read(UC_ARM_REG_R0);value=values[key]
            assert value is not None and 0x20ef00<=pointer<=0x20eff8
            c.mem_write(pointer,struct.pack('<Q',value));c.reg_write(UC_ARM_REG_R0,int(values['patch_accept']))
            c.reg_write(UC_ARM_REG_R1,0xfadebeef);return_to_caller()
        elif address==0x1000:c.emu_stop()
        elif address<0x200000 and not any(a<=address<b for a,b in allowed):
            raise AssertionError('Unexpected CLOCK control flow '+hex(address))
    cpu.hook_add(UC_HOOK_CODE,hook)
    if native:
        reads=[(a,a+len(data)) for a,data in samples.items()]+[(counter,counter+4),(0x20efb0,0x20f000)]
        def memory(c,access,address,size,value,ignored):
            pc=c.reg_read(UC_ARM_REG_PC)
            if any(a<=pc<b for a,b in allowed) and not any(a<=address and address+size<=b for a,b in reads):
                raise AssertionError('Uncaptured CLOCK data read '+hex(address))
        cpu.hook_add(UC_HOOK_MEM_READ,memory)
    cpu._clock_values=values;cpu._clock_native_counter=counter
    return cpu,values,seen


def call(cpu,address):
    values=cpu._clock_values;counter=cpu._clock_native_counter
    if counter is None:
        cpu.mem_write(0x20037d,bytes([values['guard']&255]))
        cpu.mem_write(0x200484,struct.pack('<I',values['hz']))
        cpu.mem_write(0x201580,struct.pack('<II',0 if values['patch_time'] is None else 0x20a001,0 if values['patch_ticks'] is None else 0x20a101))
    else:cpu.mem_write(counter,struct.pack('<I',values['raw_ticks']&MASK))
    saved=[0x41000000+i for i in range(len(REGS))]
    for reg,value in zip(REGS,saved):cpu.reg_write(reg,value)
    cpu.mem_write(0x20efb0,b'\xa5'*32);cpu.reg_write(UC_ARM_REG_SP,0x20f000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
    cpu.emu_start(address|1,0x1000,count=1000)
    assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x20f000
    assert [cpu.reg_read(reg) for reg in REGS]==saved and cpu.mem_read(0x20efb0,32)==b'\xa5'*32
    return cpu.reg_read(UC_ARM_REG_R0),cpu.reg_read(UC_ARM_REG_R1)


def check_native_clock(*directories):
    inputs=load_native_clock_capture(*directories);cpu,values,seen=make_clock_cpu(native_inputs=inputs)
    unchanged={a:bytes(cpu.mem_read(a,len(record['data']))) for a,record in inputs.items()}
    unchanged[0x201580]=bytes(cpu.mem_read(0x201580,8))
    points=[0,1,2,9,10,99,100,999,1000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
    seed=0x594d5a31
    for _ in range(32):seed=(1664525*seed+1013904223)&MASK;points.append(seed)
    for ticks in points:
        values['raw_ticks']=ticks
        assert call(cpu,0x13162)==((ticks*(1000//values['hz']))&MASK,0)
        assert call(cpu,0x13180)==(ticks,0)
    assert seen['kernel']==2*len(points) and seen['division']==len(points) and not seen['time_patch'] and not seen['ticks_patch']
    assert seen['native_kernel_instructions']==3*seen['kernel'] and seen['native_math_instructions']>seen['division']
    assert all(bytes(cpu.mem_read(a,len(data)))==data for a,data in unchanged.items())
    missing_tail={a:record for a,record in inputs.items() if a!=0x3f9d0}
    corrupt={**inputs,0x10014:{'data':inputs[0x10014]['data'],'sha256':'0'*64}}
    rejected=0
    for bad in ({},missing_tail,corrupt):
        try:make_clock_cpu(native_inputs=bad)
        except ValueError:rejected+=1
        else:raise AssertionError('Native mode accepted absent/unpinned metadata or tail')
    traces=[json.loads((Path(directory)/'capture-checks.json').read_bytes())['trace_sha256'] for directory in directories]
    report={'native_api_calls':2*len(points),'missing_or_unpinned_rejected':rejected,'actual_kernel_getter_executed':True,
            'actual_integer_division_executed':True,'kernel_counter_address':hex(cpu._clock_native_counter),'captured_config_hz':values['hz'],
            'captured_use_alios':values['guard']&1,'capture_trace_sha256':traces,'native_execution_counts':seen,
            'native_input_sha256':{hex(a):record['sha256'] for a,record in inputs.items()},
            'clock_input_substitution':'Only raw_ticks at the captured kernel base+0xc; ordinary call stack/register setup is fixture state',
            'captured_metadata_and_clock_slots_preserved':True,'no_native_body_fallback':True,
            'hardware_tested':False,'sleep_reset_continuity_proven':False,'flash_ready':False}
    (HERE/'native-clock-abi-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


def main():
    _,receipt=captured_clock();cases=0
    points=[0,1,2,9,10,99,100,999,1000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
    seed=0x594d5a31
    for _ in range(32):seed=(1664525*seed+1013904223)&MASK;points.append(seed)
    for hz in (100,1000,128,1024):
        cpu,values,seen=make_clock_cpu();values['hz']=hz
        for ticks in points:
            values['raw_ticks']=ticks
            assert call(cpu,0x13162)==((ticks*(1000//hz))&MASK,0)
            assert call(cpu,0x13180)==(ticks,0);cases+=2
        for old,new in [(0xfffffffe,0xffffffff),(0xffffffff,0),(0x7fffffff,0x80000000)]:
            q=1000//hz
            assert (((new*q)&MASK)-((old*q)&MASK))&MASK==((new-old)&MASK)*q&MASK;cases+=1
        values['guard']=1;before=seen.copy()
        assert call(cpu,0x13162)==(0,0) and call(cpu,0x13180)==(0,0)
        assert seen==before;cases+=2
        values['guard']=2
        assert call(cpu,0x13162)==((values['raw_ticks']*(1000//hz))&MASK,0);cases+=1
    cpu,values,seen=make_clock_cpu()
    for value in (0,1,0xffffffff,0x100000000,0x12345678fedcba98,0xffffffffffffffff):
        values.update(patch_time=value,patch_ticks=value,patch_accept=True,guard=1)
        assert call(cpu,0x13162)==(value&MASK,value>>32)
        assert call(cpu,0x13180)==(value&MASK,value>>32);cases+=2
    assert seen['kernel']==seen['division']==0
    values.update(guard=0,patch_accept=False,raw_ticks=123)
    assert call(cpu,0x13162)==(1230,0) and call(cpu,0x13180)==(123,0);cases+=2
    wrapper_source='''#include <stdint.h>
uint32_t fixture_time_low(void){return (uint32_t)((uint64_t(*)(void))(uintptr_t)0x13163u)();}
uint64_t fixture_time_full(void){return ((uint64_t(*)(void))(uintptr_t)0x13163u)();}
'''
    with tempfile.TemporaryDirectory(prefix='r11c-clock-abi-',dir='/tmp') as directory:
        d=Path(directory);source=d/'wrapper.c';obj=d/'wrapper.o';script=d/'wrapper.ld';image=d/'wrapper.elf';source.write_text(wrapper_source)
        subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-Oz','-ffreestanding','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
        script.write_text('SECTIONS { .text 0x208000 : { *(.text*) } .ARM.exidx : { *(.ARM.exidx*) } .ARM.attributes 0 : { *(.ARM.attributes) } }')
        subprocess.run([str(LLD),'-T',str(script),'--entry=fixture_time_low',str(obj),'-o',str(image)],check=True,capture_output=True,timeout=30)
        elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
        for section in elf.iter_sections():
            if section['sh_flags']&2 and section['sh_size']:cpu.mem_write(section['sh_addr'],section.data())
        for value in (0,1,0xffffffff,0x100000001,0xfedcba9812345678):
            values.update(patch_time=value,patch_accept=True,guard=1)
            low=call(cpu,symbols['fixture_time_low']);full=call(cpu,symbols['fixture_time_full'])
            assert low[0]==value&MASK and full==(value&MASK,value>>32);cases+=2
    q=10
    assert 128*(1000//128)==896 and 1000//1024==0
    assert ((0-((MASK*q)&MASK))&MASK)==q
    report={'checks':cases,'captured_clock_entrypoints':['0x13162','0x13180'],'sdk_header_sha256':hashlib.sha256(SDK.read_bytes()).hexdigest(),
            'capture_trace_sha256':receipt['trace_sha256'],'capture_firmware':receipt['firmware'],
            'capture_clock_patch_slots_zero':True,'compiled_m0_uint64_wrapper_abi_checked':True,
            'modeled_inputs':['kernel getter result at fcf6; default modeled mode does not consume captured10014 metadata','configHz at captured pointer200464+20','guard byte at captured pointer200364+19','integer quotient/remainder at3f97a','synthetic bool(uint64_t*) clock patch callback; never installed on device'],
            'quantization_examples':{'hz100_quantum_ms':10,'hz128_reported_ms_per128ticks':896,'hz1024_quantum_ms':0},
            'pre_scheduler_api_qualified':False,'sleep_reset_continuity_proven':False,'hardware_tested':False,'flash_ready':False}
    (HERE/'clock-abi-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'checks':cases,'compiled_m0_wrapper_abi':'passed','actual_clock_dispatch_fallback':'passed','hardware_tested':False,'flash_ready':False}))

if __name__=='__main__':
    if len(sys.argv)>1 and (sys.argv[1]!='--native-capture' or len(sys.argv)<3):
        raise SystemExit('Usage: check_clock_abi.py [--native-capture VERIFIED_CLOCK_DIRECTORY ...]')
    main()
    if len(sys.argv)>1:check_native_clock(*map(Path,sys.argv[2:]))
