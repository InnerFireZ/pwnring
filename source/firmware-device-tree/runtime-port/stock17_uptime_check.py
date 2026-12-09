"""Selected true-ms clock against captured public API/kernel/math instructions."""
import hashlib,importlib.util,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn.arm_const import UC_ARM_REG_R0
FOURTH_TRACE='65a4db222fd16220768c62abb2aaadab5c5e4dccda083b2cbe5998aeaf78d20a'
FIFTH_TRACE='f88fb00fb14e5aeced57a3e169afef8883a2736c9936d3dea1cd663420d57157'
def check_uptime(run,compiler,flags,linker,objects,temp,root,definitions=(),final=False):
 probe=root/'analysis/r11c-1304-stock/clock-api-probe';fixture=probe/'independent-review/check_clock_abi.py'
 assert hashlib.sha256(fixture.read_bytes()).hexdigest()=='9ce10bceca9ccf15fa824fee2d4d435a451bbe72ba463aaf4d3cf0cf5056ab05'
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
 sdk_pins={'inc/os/os_sched.h':'d0b16b2a1a6dc03f7f4bd7388305b50ee2994f1acfd0c7f739c7a807c9aafadb','bin/gcc/rom_symbol_gcc.axf':'d32d4ea3ba3e8225a84ba73fc133b46ee113da6b747b2c24f5b034fb5dce78ef','inc/platform/otp.h':'29c7c9169fe72f30cd64f5d98cb8aa188274656930d98e878a6c1d2bed3b7b30'}
 assert all(hashlib.sha256((sdk/n).read_bytes()).hexdigest()==h for n,h in sdk_pins.items())
 assert 'os_sys_time_get = 0x00013163 ;' in (sdk/'bin/gcc/rom_symbol_gcc.axf').read_text()
 assert 'uint64_t os_sys_time_get(void);' in (sdk/'inc/os/os_sched.h').read_text()
 spec=importlib.util.spec_from_file_location('qualified_clock_api_fixture',fixture);native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)
 directories=[probe/'fourth-pass',probe/'fifth-pass'];receipts=[]
 for directory in directories:
  receipt=json.loads((directory/'capture-checks.json').read_text())
  assert receipt['clock_scope_only'] and receipt['all_operations_successful'] and receipt['uart_restore_acknowledged'] and not receipt['firmware_written']
  assert hashlib.sha256((directory/'live-trace.jsonl').read_bytes()).hexdigest()==receipt['trace_sha256']
  assert (receipt['address'],receipt['hardware'],receipt['firmware'])==('XX:XX:XX:XX:XX:XX','RT11C_V1.0','RT11C_1.00.12_250610')
  for row in receipt['samples']:
   data=(directory/f"clock-{int(row['address'],16):08x}.sample").read_bytes()
   assert row['repeats_match'] and len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
  receipts.append(receipt)
 assert receipts[0]['trace_sha256']==FOURTH_TRACE
 assert receipts[1]['trace_sha256']==FIFTH_TRACE
 inputs=native.load_native_clock_capture(*directories)
 assert inputs[0x20037d]['data']==b'\0' and struct.unpack('<I',inputs[0x200484]['data'])[0]==100
 assert struct.unpack('<I',inputs[0x10014]['data'])[0]==0x201340
 image=temp/'selected-uptime.elf';script=temp/'uptime-fixture.ld'
 script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .ARM.exidx : { *(.ARM.exidx*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }\n')
 run([linker,'-T',script,'--entry=runtime_ticks',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 compiled=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 def setup(actual=True):
  cpu,values,seen=native.make_clock_cpu(native_inputs=inputs if actual else None);cpu.mem_map(0x850000,0x30000)
  for address,data in compiled:cpu.mem_write(address,data)
  return cpu,values,seen
 points=[0,1,2,9,10,99,100,999,1000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
 seed=0x594d5a31
 for i in range(32):seed=(1664525*seed+1013904223)&0xffffffff;points.append(seed)
 cpu,values,seen=setup();cases=[]
 for ticks in points:
  values['raw_ticks']=ticks;before=seen.copy();assert native.call(cpu,symbols['runtime_frequency'])[0]==1000 and seen==before
  actual=native.call(cpu,symbols['runtime_ticks'])[0];assert actual==(ticks*10)&0xffffffff
  cases.append({'kernel_ticks':hex(ticks),'reported_ms':hex(actual),'passed':True})
 assert seen['kernel']==seen['division']==len(points) and seen['native_kernel_instructions']==3*len(points) and seen['native_math_instructions']>len(points)
 assert not seen['time_patch'] and not seen['ticks_patch']
 wrap=[]
 for old,new in [(0xfffffffe,0xffffffff),(0xffffffff,0),(0x7fffffff,0x80000000)]:
  values['raw_ticks']=old;a=native.call(cpu,symbols['runtime_ticks'])[0];values['raw_ticks']=new;b=native.call(cpu,symbols['runtime_ticks'])[0]
  assert (b-a)&0xffffffff==10;wrap.append({'old_kernel_ticks':hex(old),'new_kernel_ticks':hex(new),'elapsed_ms':10,'passed':True})
 patch=[];modeled,model,mseen=setup(False)
 for value in [0,1,0xffffffff,0x100000001,0x12345678fedcba98,0xffffffffffffffff]:
  model.update(patch_time=value,patch_accept=True,guard=1)
  assert native.call(modeled,symbols['runtime_ticks'])[0]==value&0xffffffff
  patch.append({'synthetic_uint64_ms':hex(value),'low32_preserved':True,'passed':True})
 direct=[]
 if final:
  assert 'now_ms' in symbols
  source=temp/'clock-layout.c';layout=temp/'clock-layout.o'
  source.write_text('#include '+json.dumps(str(root/'analysis/r11c-1304-stock/runtime-port/hid_runtime.h'))+'\nconst unsigned fixture_clock_offset=offsetof(struct orbit_runtime,clock);\n_Static_assert(sizeof(struct orbit_clock)==16,"Clock ABI");\n')
  run([*flags,'-I',root/'analysis/r11c-1304-stock/runtime-port','-c',source,'-o',layout])
  le=ELFFile(io.BytesIO(layout.read_bytes()));symbol=le.get_section_by_name('.symtab').get_symbol_by_name('fixture_clock_offset')[0]
  data=le.get_section(symbol['st_shndx']).data();offset=struct.unpack_from('<I',data,int(symbol['st_value']))[0];assert 0<=offset<=2108-16
  state=0x20e040
  for ticks in points:
   values['raw_ticks']=ticks;old=((ticks-1)*10)&0xffffffff;expected=(ticks*10)&0xffffffff
   cpu.mem_write(state,b'\xa5'*2108);cpu.mem_write(state+offset,struct.pack('<IIIHH',old,old,0,1000,0));before=bytes(cpu.mem_read(state,2108));cpu.reg_write(UC_ARM_REG_R0,state)
   assert native.call(cpu,symbols['now_ms'])[0]==expected
   after=bytearray(before);struct.pack_into('<III',after,offset,expected,expected,0);assert bytes(cpu.mem_read(state,2108))==bytes(after)
   direct.append({'kernel_ticks':hex(ticks),'absolute_ms':hex(expected),'only_clock_state_updated':True,'passed':True})
 assert all(hashlib.sha256((sdk/n).read_bytes()).hexdigest()==h for n,h in sdk_pins.items())
 return {'public_api':'os_sys_time_get','actual_entry':'0x13162','documented_return':'uint64_t milliseconds since scheduler start; fallback modulo32','frequency_hz':1000,'current_kernel_hz':100,'resolution_ms':10,'capture_traces':[r['trace_sha256'] for r in receipts],'native_input_sha256':{hex(a):r['sha256'] for a,r in inputs.items()},'sdk_sha256':sdk_pins,'compiled_provider_cases':cases,'wrap_cases':wrap,'synthetic_patch_abi_cases':patch,'final_absolute_ms_cases':direct,'actual_kernel_and_division_executed':True,'clock_input_substitution':'Only kernel tick word20134c; synthetic patch cases explicitly separate','independent_fixture_sha256':hashlib.sha256(fixture.read_bytes()).hexdigest(),'no_pre_scheduler_api_call_required':True,'scheduler_lifetime_contract':'Normal APP after scheduler start; raw counter/fractional/crystal domains not used','hardware_timing_or_sleep_reset_tested':False,'flash_ready':False}
