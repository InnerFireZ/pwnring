#!/usr/bin/env python3
"""Offline exact-113 HID linker/packager. Never connects to or flashes a device.

--link-only produces review artifacts, not a firmware image. Final packaging
requires a hash-bound review manifest; see the module's --help and link report.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys

from build_text_firmware import BIAS, STOCK, STOCK_SHA, branch_link, crc16, metadata

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'analysis/gesture-fix/RT11CR_1.01.13_threshold-candidate.bin'
BASE_SHA = 'ccc397a42e6d0bc2d027f3ba3ab1751c83ee42d00bf08e8562fa01342fd057e1'
START, LIMIT = 0x848d48, 0x84a000
DEFAULT_OUT = ROOT / 'analysis/hid-project/flash-layout/build'
LOCAL_LLD = ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
DEFAULT_SOURCES = ['hid_runtime.c', 'hid_core.c', 'hid_upload.c', 'keyboard_adapter.c',
                   'keyboard_timer.c', 'security_policy.c', 'hid_device.c', 'security_ports.c', 'hid_libc.c']
HOOKS = [
    {'address': '0x82c6d8', 'expected': '1cf036fb', 'symbol': 'qring_text_handler'},
    {'address': '0x83b5f0', 'expected': '0df04afc', 'symbol': 'qring_button_single'},
    {'address': '0x83b5d4', 'expected': '0df0a6fc', 'symbol': 'qring_button_hold'},
    {'address': '0x82ccd8', 'expected': '1cf070f9', 'symbol': 'qring_disconnected'},
    {'address': '0x82d7e6', 'expected': '0df033f9', 'symbol': 'qring_hid_register'},
]

def digest(data): return hashlib.sha256(data).hexdigest()
def require(condition, message):
    if not condition: raise ValueError(message)
def run(*args):
    result = subprocess.run([str(a) for a in args], cwd=ROOT, text=True, capture_output=True)
    if result.returncode:
        raise ValueError('Command failed: ' + shlex.join([str(a) for a in args]) + '\n' + result.stderr[-6000:])
    return result.stdout
def relative(path):
    try: return str(path.resolve().relative_to(ROOT))
    except ValueError: return str(path.resolve())

def elf_parts(raw):
    require(raw[:7] == b'\x7fELF\x01\x01\x01', 'Need ELF32 little-endian')
    h = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    require(h[2] == 40 and h[11] == 40, 'Need ARM ELF with standard section headers')
    require(h[6] + h[11] * h[12] <= len(raw) and h[13] < h[12], 'Invalid section table')
    sections = [struct.unpack_from('<IIIIIIIIII', raw, h[6] + i * h[11]) for i in range(h[12])]
    sh = sections[h[13]]; strings = raw[sh[4]:sh[4]+sh[5]]
    names = [strings[s[0]:].split(b'\0', 1)[0].decode('ascii') for s in sections]
    symbols = []
    for s in sections:
        if s[1] != 2: continue
        require(s[9] == 16 and s[5] % 16 == 0 and s[6] < len(sections), 'Bad symbols')
        st = sections[s[6]]; strings = raw[st[4]:st[4]+st[5]]
        for at in range(s[4], s[4]+s[5], 16):
            name, value, size, info, other, index = struct.unpack_from('<IIIBBH', raw, at)
            name = strings[name:].split(b'\0', 1)[0].decode('ascii')
            symbols.append((name, value, size, info, index))
    return h, sections, names, symbols

def check_no_writable(raw, label):
    _, sections, names, _ = elf_parts(raw)
    for s, name in zip(sections, names):
        require(not (s[2] & 1 and s[5]), f'{label}: writable/BSS section {name} ({s[5]} bytes)')

def check_cpu(raw, path, hooks):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    h, sections, names, symbols = elf_parts(raw)
    require(h[1] == 2, 'Linked ELF must be executable')
    check_no_writable(raw, str(path))
    attrs = run('readelf', '-A', path)
    require(re.search(r'Tag_CPU_arch:\s+v6S-M\b', attrs) and
            re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b', attrs), 'Need ARMv6-M/Thumb-1 attributes')
    for name, value, size, info, index in symbols:
        require(not (index == 0 and name), 'Undefined symbol: ' + name)
    entries = {}
    for hook in hooks:
        matches = [s for s in symbols if s[0] == hook['symbol'] and s[3] & 15 == 2 and s[4] != 0]
        require(len(matches) == 1, 'Missing/ambiguous function: ' + hook['symbol'])
        value = matches[0][1]
        require(value & 1 and START <= (value & ~1) < LIMIT, 'Hook must be a local Thumb function')
        entries[hook['symbol']] = value
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    ranges, count, external = [], 0, set()
    for index, (s, name) in enumerate(zip(sections, names)):
        if not s[2] & 4 or not s[5]: continue
        require(s[2] & 2 and s[1] == 1, 'Unexpected executable section')
        mappings = sorted({(v & ~1, n.split('.')[0]) for n,v,_,_,j in symbols
                           if j == index and re.match(r'^\$[td](?:\.|$)', n)})
        require(mappings and mappings[0] == (s[3], '$t'), 'Missing initial Thumb mapping in ' + name)
        for i, (start, kind) in enumerate(mappings):
            end = mappings[i+1][0] if i+1 < len(mappings) else s[3]+s[5]
            require(s[3] <= start < end <= s[3]+s[5], 'Invalid code/data mapping')
            if kind != '$t': continue
            at = s[4]+start-s[3]; code = raw[at:at+end-start]
            instructions = list(md.disasm(code, start))
            require(sum(ins.size for ins in instructions) == len(code), 'Incomplete code decode')
            for ins in instructions:
                require(not ins.mnemonic.startswith('it') and ins.mnemonic not in ('cbz','cbnz'),
                        f'Unsupported M0 instruction {ins.address:#x}: {ins.mnemonic}')
                if ins.size == 4:
                    require(ins.mnemonic in ('bl','mrs','msr','dmb'), f'Unsupported wide instruction: {ins.mnemonic}')
                    if ins.mnemonic in ('mrs','msr'):
                        require('primask' in ins.op_str.lower(), 'Only reviewed PRIMASK MRS/MSR supported')
                    if ins.mnemonic == 'dmb': require(ins.op_str == 'sy', 'Need full-system DMB')
                if ins.mnemonic == 'bl':
                    target = int(ins.op_str.lstrip('#'), 16)
                    if not START <= target < LIMIT: external.add(target)
            count += len(instructions); ranges.append({'start':hex(start),'end_exclusive':hex(end)})
    require(count > 0, 'No checked executable instructions')
    return entries, {'attributes':attrs, 'instructions_checked':count, 'ranges':ranges,
                     'external_direct_calls':[hex(a) for a in sorted(external)]}

def extract_payload(raw):
    _, sections, names, _ = elf_parts(raw)
    loaded = []
    for s, name in zip(sections, names):
        if not s[2] & 2 or not s[5]: continue
        require(s[1] == 1 and not s[2] & 1, 'Unexpected allocated section: ' + name)
        require(s[3] >= START, 'Allocated section below payload')
        require(s[4]+s[5] <= len(raw), 'Truncated allocated section')
        loaded.append((s, name))
    require(loaded, 'No payload sections')
    end = (max(s[3]+s[5] for s,_ in loaded)+3)&~3
    require(end-START < 1024*1024, 'Unreasonable linked span')
    payload = bytearray(end-START); occupied = set()
    for s,name in loaded:
        span = set(range(s[3]-START,s[3]-START+s[5]))
        require(not occupied & span, 'Overlapping allocated sections')
        occupied |= span; payload[s[3]-START:s[3]-START+s[5]] = raw[s[4]:s[4]+s[5]]
    return bytes(payload), [{'name':n,'address':hex(s[3]),'bytes':s[5]} for s,n in loaded]

def compile_link(sources, out, linker, hooks, lto=False, callbacks=()):
    exports = hooks + [{'symbol': symbol} for symbol in callbacks]
    out.mkdir(parents=True, exist_ok=True)
    dependencies = {}; objects=[]
    flags = ['--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none',
             '-std=c99','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables',
             '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections',
             '-Wall','-Wextra','-Werror','-I',str(ROOT/'firmware/mods')]
    for i, source in enumerate(sources):
        require(source.is_file(), 'Missing source: '+str(source))
        obj=out/f'{i}-{source.stem}.o'; dep=obj.with_suffix('.d')
        run('clang',*flags,'-MM','-MF',dep,'-MT','unit',source)
        before={}
        for token in shlex.split(dep.read_text().replace('\\\n',' ').partition(':')[2]):
            path=Path(token);path=path if path.is_absolute() else ROOT/path
            name=relative(path);before[name]=digest(path.read_bytes())
            require(name not in dependencies or dependencies[name]==before[name], 'Dependency changed between translation units: '+name)
        run('clang',*flags,'-MMD','-MF',dep,'-c',source,'-o',obj)
        check_no_writable(obj.read_bytes(), str(source))
        after={}
        for token in shlex.split(dep.read_text().replace('\\\n',' ').partition(':')[2]):
            path=Path(token); path=path if path.is_absolute() else ROOT/path
            after[relative(path)]=digest(path.read_bytes())
        require(before==after, 'Dependencies changed while compiling '+str(source))
        dependencies.update(after)
        if lto:
            run('clang',*flags,'-flto','-c',source,'-o',obj)
        objects.append(obj)
    script=out/'payload.ld'
    script.write_text('''OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(qring_text_handler)
SECTIONS {
 . = 0x848d48;
 .text : ALIGN(4) { *(.text .text.*) }
 .rodata : ALIGN(4) { *(.rodata .rodata.*) }
 __payload_end = ALIGN(4);
 /DISCARD/ : { *(.ARM.exidx* .ARM.extab* .comment .note.GNU-stack) }
 .ARM.attributes 0 : { *(.ARM.attributes) }
}
''')
    elf=out/'payload.elf'
    run(linker,'--gc-sections','--no-undefined','-T',script,'-Map='+str(out/'payload.map'),
        *['--undefined='+h['symbol'] for h in exports],'-o',elf,*objects)
    raw=elf.read_bytes(); payload,sections=extract_payload(raw)
    for name,old in dependencies.items():
        require(digest((ROOT/name).read_bytes())==old, 'Source changed during compile: '+name)
    # Sizing precedes the strict symbol-range check so oversize builds can try LTO.
    report={'lto':lto,'bytes':len(payload),'budget_bytes':LIMIT-START,'remaining_bytes':LIMIT-START-len(payload),
            'elf_sha256':digest(raw),'payload_sha256':digest(payload),'sources_sha256':dependencies,'sections':sections}
    if len(payload)<=LIMIT-START:
        entries,cpu=check_cpu(raw,elf,exports);report.update(entries={k:hex(v) for k,v in entries.items()},cpu=cpu)
        (out/'payload.bin').write_bytes(payload)
    else:
        report['oversize']=True
        (out/'payload.bin').unlink(missing_ok=True)
    (out/'link-report.json').write_text(json.dumps(report,indent=2)+'\n')
    return payload,raw,report

def hooks_for(review):
    hooks=review.get('hooks',HOOKS) if review else HOOKS
    require(isinstance(hooks,list), 'hooks must be a list')
    for required in HOOKS: require(required in hooks, 'Required exact hook missing: '+required['symbol'])
    seen=set()
    for h in hooks:
        require(set(h)=={'address','expected','symbol'}, 'Unexpected hook fields')
        site=int(h['address'],0); old=bytes.fromhex(h['expected'])
        require(site%2==0 and 0x826400<=site and site+4<=START and len(old)==4, 'Invalid hook range')
        require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',h['symbol']) is not None, 'Invalid symbol')
        span=set(range(site,site+4));require(not seen&span,'Overlapping hooks');seen|=span
    return hooks

def assemble_images(payload, entries, hooks, patches):
    stock=STOCK.read_bytes();base=BASE.read_bytes()
    require(digest(stock)==STOCK_SHA and digest(base)==BASE_SHA,'Wrong stock/base image')
    require(len(payload)%4==0 and START+len(payload)<=LIMIT,'Payload exceeds reviewed image bound')
    require(BIAS+len(base)==0x849000 and BIAS+len(stock)==START,'Unexpected original extent')
    result=bytearray(base[:START-BIAS])+payload;allowed=set()
    changes=[]
    for h in hooks:
        site=int(h['address'],0);at=site-BIAS;old=bytes.fromhex(h['expected'])
        require(base[at:at+4]==old,'Hook bytes differ: '+hex(site))
        target=entries[h['symbol']];new=branch_link(site,target)
        result[at:at+4]=new;allowed.update(range(at,at+4))
        changes.append(dict(h,replacement=new.hex(),entry=hex(target)))
    for patch in patches:
        require(set(patch) in ({'address','expected','replacement'}, {'address','expected','symbol'}),'Unexpected data-patch fields')
        site=int(patch['address'],0);at=site-BIAS
        old=bytes.fromhex(patch['expected'])
        if 'symbol' in patch:
            require(len(old)==4 and site%4==0,'Callback pointer must be an aligned word')
            new=struct.pack('<I',entries[patch['symbol']])
        else: new=bytes.fromhex(patch['replacement'])
        require(old and len(old)==len(new) and 0x826400<=site and site+len(old)<=START,'Invalid data patch')
        span=set(range(at,at+len(old)));require(not allowed&span,'Overlapping patches')
        require(base[at:at+len(old)]==old,'Data-patch base mismatch')
        result[at:at+len(new)]=new;allowed|=span;changes.append(dict(patch,replacement=new.hex()))
    versions=[i for i in range(len(stock)) if stock.startswith(b'1.00.09',i)]
    require(len(versions)==4,'Unexpected stock version positions')
    for at in versions:
        require(result[at:at+7]==b'1.01.13','Unexpected base version')
        result[at:at+7]=b'1.00.09'
    struct.pack_into('<I',result,0xb0,0x1041);struct.pack_into('<H',result,0x52,0x0981)
    candidate=bytes(metadata(result,b'1.02.01',0x70041))
    recovery=bytes(metadata(bytearray(stock),b'1.02.02',0x71041))
    meta=set(range(4,16))|set(range(0x52,0x54))|set(range(0x56,0x5c))|set(range(0xb0,0xb4))
    meta|={i for at in versions for i in range(at,at+7)}
    require(all(a==b or i in allowed|meta for i,(a,b) in enumerate(zip(base[:START-BIAS],candidate))), 'Unapproved existing-image difference')
    require(candidate[START-BIAS:]==payload,'Payload changed during packaging')
    require(all(a==b or i in meta for i,(a,b) in enumerate(zip(stock,recovery))),'Recovery differs outside metadata')
    for image in [candidate,recovery]:
        require(len(image)<=0x24050,'OTA maximum exceeded')
        require(struct.unpack_from('<H',image,0x56)[0]==crc16(image[0x450:]),'Application CRC mismatch')
        require(struct.unpack_from('<I',image,12)[0]==sum(image[0x50:])&0xffffffff,'Wrapper checksum mismatch')
        require(all(struct.unpack_from('<I',image,p)[0]==len(image)-0x50 for p in [4,8]),'Wrapper length mismatch')
        require(struct.unpack_from('<I',image,0x58)[0]==len(image)-0x450,'Application length mismatch')
    return candidate,recovery,changes

def analysis_elf(candidate, linked, entry):
    _,sections,names,_=elf_parts(linked);s=sections[names.index('.ARM.attributes')];attrs=linked[s[4]:s[4]+s[5]]
    code=candidate[0x450:];names=b'\0.text\0.ARM.attributes\0.shstrtab\0';code_at=0x100
    attrs_at=code_at+len(code);strings_at=attrs_at+len(attrs);table=(strings_at+len(names)+3)&~3
    raw=bytearray(table+160);ident=b'\x7fELF\x01\x01\x01'+bytes(9)
    struct.pack_into('<16sHHIIIIIHHHHHH',raw,0,ident,2,40,1,entry,52,table,0x05000000,52,32,1,40,4,3)
    struct.pack_into('<IIIIIIII',raw,52,1,code_at,0x826400,0x826400,len(code),len(code),5,4)
    raw[code_at:attrs_at]=code;raw[attrs_at:strings_at]=attrs;raw[strings_at:strings_at+len(names)]=names
    for i,record in enumerate([(0,0,0,0,0,0,0,0,0,0),(1,1,6,0x826400,code_at,len(code),0,0,4,0),
                               (7,0x70000003,0,0,attrs_at,len(attrs),0,0,1,0),(23,3,0,0,strings_at,len(names),0,0,1,0)]):
        struct.pack_into('<IIIIIIIIII',raw,table+i*40,*record)
    return bytes(raw)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--link-only',action='store_true',help='Compile/size/check only; never create a flash image')
    mode.add_argument('--review-manifest',type=Path,help='JSON schema1 with base_sha256, sources_sha256, hooks, data_patches')
    parser.add_argument('--hook-manifest',type=Path,help='Link-only JSON hooks/data_patches, retaining callback symbols')
    parser.add_argument('--source',type=Path,action='append',help='Explicit C file; repeat to override the default source set')
    parser.add_argument('--out',type=Path,default=DEFAULT_OUT)
    parser.add_argument('--linker',type=Path)
    parser.add_argument('--lto',action='store_true',help='Use LTO immediately; otherwise retry with LTO only if oversized')
    args=parser.parse_args()
    require(not args.hook_manifest or args.link_only,'--hook-manifest is only valid with --link-only')
    review=json.loads(args.review_manifest.read_text()) if args.review_manifest else None
    interface=json.loads(args.hook_manifest.read_text()) if args.hook_manifest else review
    if review:
        require(review.get('schema')==1 and review.get('base_sha256')==BASE_SHA,'Wrong review schema/base digest')
    hooks=hooks_for(interface)
    patches=interface.get('data_patches',[]) if interface else []
    require(isinstance(patches,list),'data_patches must be a list')
    callbacks=[]
    for patch in patches:
        require(set(patch) in ({'address','expected','replacement'},{'address','expected','symbol'}),'Unexpected data-patch fields')
        if 'symbol' in patch:
            require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',patch['symbol']) is not None,'Invalid callback symbol')
            callbacks.append(patch['symbol'])
        site=int(patch['address'],0);old=bytes.fromhex(patch['expected'])
        require(old and 0x826400<=site and site+len(old)<=START,'Invalid data patch range')
        require(BASE.read_bytes()[site-BIAS:site-BIAS+len(old)]==old,'Data-patch base mismatch')
    callbacks=sorted(set(callbacks))
    require(digest(STOCK.read_bytes())==STOCK_SHA and digest(BASE.read_bytes())==BASE_SHA,'Wrong stock/base image')
    for h in hooks:
        at=int(h['address'],0)-BIAS
        require(BASE.read_bytes()[at:at+4]==bytes.fromhex(h['expected']),'Hook does not match pinned113: '+h['address'])
    sources=[s.resolve() for s in (args.source or [ROOT/'firmware/mods'/n for n in DEFAULT_SOURCES])]
    require(len(set(sources))==len(sources),'Duplicate source paths')
    linker=args.linker or (LOCAL_LLD if LOCAL_LLD.is_file() else shutil.which('ld.lld'))
    require(linker is not None,'No LLD installed; provide --linker (no system tool installation is performed)')
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    payload,linked,report=compile_link(sources,out/('lto' if args.lto else 'plain'),linker,hooks,args.lto,callbacks)
    if report.get('oversize') and not args.lto:
        payload,linked,report=compile_link(sources,out/'lto',linker,hooks,True,callbacks)
    require(not report.get('oversize'),f'Payload {report["bytes"]} exceeds {LIMIT-START}-byte allowance; see link report')
    report.update(base_sha256=BASE_SHA,stock_sha256=STOCK_SHA,start=hex(START),end_exclusive=hex(START+len(payload)),
                  linker_version=run(linker,'--version').strip(),hooks=hooks,flash_images_created=False,hardware_tested=False)
    if args.link_only:
        report['review_manifest_template']={'schema':1,'base_sha256':BASE_SHA,'sources_sha256':report['sources_sha256'],
                                             'hooks':hooks,'data_patches':patches}
    else:
        require(review.get('sources_sha256')==report['sources_sha256'],'Review must pin exactly all compiled C/header dependencies')
        require(isinstance(review.get('data_patches'),list),'Review must explicitly list data_patches (possibly empty)')
        entries={k:int(v,0) for k,v in report['entries'].items()}
        candidate,recovery,changes=assemble_images(payload,entries,hooks,review['data_patches'])
        artifacts={'RT11CR_1.02.01_hid-candidate.bin':candidate,'RT11CR_1.02.02_stock-recovery.bin':recovery,
                   'RT11CR_1.02.01_hid-analysis.elf':analysis_elf(candidate,linked,entries['qring_text_handler'])}
        for name,data in artifacts.items():
            path=out/name;require(not path.exists() or path.read_bytes()==data,'Refusing to replace different artifact: '+str(path))
        for name,data in artifacts.items():(out/name).write_bytes(data)
        report.update(flash_images_created=True,patches=changes,review_manifest_sha256=digest(args.review_manifest.read_bytes()),
                      artifacts={name:{'bytes':len(data),'sha256':digest(data)} for name,data in artifacts.items()})
    (out/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['bytes','remaining_bytes','lto','start','end_exclusive','flash_images_created']},indent=2))

if __name__=='__main__':
    try: main()
    except (ValueError, OSError, KeyError, struct.error) as error:
        print('HID build refused: '+str(error),file=sys.stderr);raise SystemExit(1)
