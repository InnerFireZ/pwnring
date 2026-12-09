#!/usr/bin/env python3
"""Exact113 keyboard-only firmware builder; default is link-only, never flashes.

Packaging requires --review-manifest copied from a reviewed link-only report.
It restores known-working113 code in the separately versioned recovery image.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import build_hid_firmware as h

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / 'analysis/hid-project/flash-layout'
PROTOTYPE = HERE / 'multiregion_link.py'
DEFAULT_OUT = HERE / 'keyboard-production'
REGIONS = [
    ('append',0x848d48,0x84a000),('hid_callbacks',0x83a88c,0x83aa94),
    ('hid_literals',0x83aa98,0x83aab4),('hid_assets',0x846ffc,0x847434),
    ('swipe_timer_body',0x83866c,0x8386de),('swipe_start_body',0x8386e2,0x838774),
    ('swipe_tables',0x846a4e,0x846c7a),('mouse_body',0x829cd4,0x829d06),
    ('mouse_neutral_body',0x829d0a,0x829d30),('digitizer_body',0x829d34,0x829d7e),
    ('consumer_body',0x829d82,0x829da8),('consumer_neutral_body',0x829dac,0x829dd0),
    ('sender_literals',0x829dd0,0x829de0),
]
HOOKS = h.HOOKS + [
    {'address':'0x826878','expected':'06f08ffb','symbol':'qring_io_dispatch'},
    {'address':'0x82cfb8','expected':'fff770ff','symbol':'qring_gap_dispatch'},
]
CALLBACKS = [
    {'address':'0x8464b4','expected':'cfdb8200','symbol':'orbit_uart_write'},
    {'address':'0x8463f0','expected':'b7da8200','symbol':'orbit_ota_write'},
    {'address':'0x8465bc','expected':'a1dd8200','symbol':'orbit_aux_write'},
]
STUB_ADDRESSES = [0x838668,0x8386de,0x829cd0,0x829d06,0x829d30,0x829d7e,0x829da8]
TOOL_PATHS = [Path(__file__).resolve(),ROOT/'firmware/mods/build_hid_firmware.py',
              ROOT/'firmware/mods/build_text_firmware.py',PROTOTYPE,HERE/'hid-interface.json']
VERSIONS = {'candidate':{'version':'1.02.01','counter':0x70041},
            'recovery':{'version':'1.02.02','counter':0x71041}}
require = h.require


def hash_files(paths):
    return {h.relative(p):h.digest(p.read_bytes()) for p in paths}


def pinned_base():
    base=h.BASE.read_bytes()
    require(h.digest(base)==h.BASE_SHA and h.BIAS+len(base)==0x849000,'Wrong exact113 base')
    require(h.digest(h.STOCK.read_bytes())==h.STOCK_SHA,'Wrong immutable original')
    require(base[0x83aa94-h.BIAS:0x83aa98-h.BIAS]==bytes.fromhex('10cd2000'),'Shared literal differs')
    return base


def region_contract(base):
    return [{'name':name,'start':hex(start),'end_exclusive':hex(end),
             'existing_base_bytes':max(0,min(end,h.BIAS+len(base))-start),
             'base_sha256':h.digest(base[start-h.BIAS:min(end-h.BIAS,len(base))])}
            for name,start,end in REGIONS]


def required_stubs(base):
    return [{'address':hex(a),'expected':base[a-h.BIAS:a-h.BIAS+4].hex(),
             'replacement':'00207047'} for a in STUB_ADDRESSES]


def validate_ranges(regions,stubs,hooks,callbacks,base):
    occupied=set()
    for region in regions:
        lo=int(region['start'],0);hi=int(region['end_exclusive'],0)
        require(0x826400<=lo<hi<=h.LIMIT,'Invalid region extent')
        span=set(range(lo,hi));require(not occupied&span,'Overlapping regions');occupied|=span
        existing=base[lo-h.BIAS:min(hi-h.BIAS,len(base))]
        require(region['existing_base_bytes']==len(existing) and region['base_sha256']==h.digest(existing),
                'Region baseline hash differs')
    require(regions==region_contract(base),'Region contract differs from reviewed exact layout')
    require(stubs==required_stubs(base),'Missing or changed required legacy stub')
    require(hooks==HOOKS and callbacks==CALLBACKS,'Hook/callback contract differs')
    for patch in hooks+callbacks+stubs:
        site=int(patch['address'],0);old=bytes.fromhex(patch['expected'])
        require(len(old)==4 and 0x826400<=site and site+4<=h.START,'Invalid fixed patch extent')
        require(base[site-h.BIAS:site-h.BIAS+4]==old,'Fixed patch bytes differ')
        span=set(range(site,site+4));require(not occupied&span,'Overlapping fixed patch/region');occupied|=span
    return occupied


def inspect_link(elf,report,base):
    """Independently check the linked byte ranges; never trust a size report alone."""
    require(report.get('experimental_link_only') is True and not report.get('flash_images_created'),
            'Need an ELF-only linker result')
    require(report.get('unrelocated_reclaimed_pointer_check')=='passed','Legacy dependency check missing')
    expected_regions=region_contract(base)
    require([(r['name'],r['start'],r['end_exclusive']) for r in report['regions']]==
            [(r['name'],r['start'],r['end_exclusive']) for r in expected_regions],'Linker region set differs')
    raw=elf.read_bytes();_,sections,names,_=h.elf_parts(raw);segments=[];occupied=set()
    for s,name in zip(sections,names):
        if not s[2]&2 or not s[5]:continue
        require(s[1]==1 and not s[2]&1 and name.startswith('.part_'),'Unexpected allocated section')
        require(s[4]+s[5]<=len(raw),'Truncated ELF section')
        require(any(lo<=s[3] and s[3]+s[5]<=hi for _,lo,hi in REGIONS),'Allocated section escaped regions')
        span=set(range(s[3],s[3]+s[5]));require(not occupied&span,'Overlapping linked sections');occupied|=span
        segments.append((s[3],raw[s[4]:s[4]+s[5]]))
    require(segments,'No allocated sections')
    exports=HOOKS+[{'symbol':p['symbol']} for p in CALLBACKS]
    previous=h.START
    try:
        h.START=min(lo for _,lo,_ in REGIONS)
        entries,cpu=h.check_cpu(raw,elf,exports)
    finally:h.START=previous
    require(all(any(lo<=(v&~1)<hi for _,lo,hi in REGIONS) for v in entries.values()),'Hook outside actual regions')
    require(report['entries']=={k:hex(v) for k,v in entries.items()},'Entry report differs from ELF')
    return raw,segments,entries,cpu


def contract(report,linked,tools,base):
    return {'schema':1,'base_sha256':h.BASE_SHA,'original_sha256':h.STOCK_SHA,
            'sources_sha256':report['sources_sha256'],'build_tools_sha256':tools,
            'linked_elf_sha256':h.digest(linked),'regions':region_contract(base),
            'hooks':HOOKS,'callbacks':CALLBACKS,'stubs':required_stubs(base),
            'versions':VERSIONS,'unused_region_fill':'ff','preserve_shared_literal':'83aa94:10cd2000'}


def validate_review(review,expected,base):
    validate_ranges(review.get('regions',[]),review.get('stubs',[]),review.get('hooks',[]),
                    review.get('callbacks',[]),base)
    require(set(review)==set(expected),'Review manifest fields differ')
    require(review==expected,'Review manifest is stale or does not pin exact sources/tools/ELF/layout')


def version_locations(base):
    stock=h.STOCK.read_bytes();locs=[i for i in range(len(stock)) if stock.startswith(b'1.00.09',i)]
    require(len(locs)==4 and all(base[i:i+7]==b'1.01.13' for i in locs),'Unexpected113 version fields')
    return locs


def metadata_offsets(base):
    locs=version_locations(base)
    return set(range(4,16))|set(range(0x52,0x54))|set(range(0x56,0x5c))|set(range(0xb0,0xb4))|\
           {i for at in locs for i in range(at,at+7)}


def set_version(image,base,version,counter):
    result=bytearray(image)
    for at in version_locations(base):
        require(result[at:at+7]==b'1.01.13','Version field was overwritten by code')
        result[at:at+7]=b'1.00.09'
    struct.pack_into('<I',result,0xb0,0x1041);struct.pack_into('<H',result,0x52,0x0981)
    return bytes(h.metadata(result,version.encode('ascii'),counter))


def verify_image(image):
    require(len(image)%4==0 and 0x450<len(image)<=0x24050,'Invalid OTA image extent')
    require(struct.unpack_from('<H',image,0x56)[0]==h.crc16(image[0x450:]),'Application CRC mismatch')
    require(struct.unpack_from('<I',image,12)[0]==sum(image[0x50:])&0xffffffff,'Wrapper checksum mismatch')
    require(all(struct.unpack_from('<I',image,p)[0]==len(image)-0x50 for p in [4,8]),'Wrapper length mismatch')
    require(struct.unpack_from('<I',image,0x58)[0]==len(image)-0x450,'Application length mismatch')


def verify_prefix(image,base,allowed_addresses):
    allowed=metadata_offsets(base)|{a-h.BIAS for a in allowed_addresses}
    require(len(image)>=len(base),'Candidate truncated working baseline')
    require(all(x==y or i in allowed for i,(x,y) in enumerate(zip(base,image))),
            'Unexpected existing-prefix write outside reviewed regions/hooks/stubs/metadata')
    require(image[0x83aa94-h.BIAS:0x83aa98-h.BIAS]==bytes.fromhex('10cd2000'),'Shared literal was changed')


def assemble(segments,entries,review,base):
    allowed=validate_ranges(review['regions'],review['stubs'],review['hooks'],review['callbacks'],base)
    end=max(h.BIAS+len(base),max(at+len(data) for at,data in segments));end=(end+3)&~3
    require(end<=h.LIMIT,'Candidate exceeds verified OTA-admitted bound')
    image=bytearray(base)+bytearray(b'\xff'*(end-h.BIAS-len(base)))
    for _,lo,hi in REGIONS:
        hi=min(hi,end)
        if lo<hi:image[lo-h.BIAS:hi-h.BIAS]=b'\xff'*(hi-lo)
    used=set()
    for at,data in segments:
        require(data and any(lo<=at and at+len(data)<=hi for _,lo,hi in REGIONS),'Segment outside reviewed region')
        span=set(range(at,at+len(data)));require(not used&span,'Overlapping segments');used|=span
        image[at-h.BIAS:at-h.BIAS+len(data)]=data
    patches=[]
    for patch in review['hooks']+review['callbacks']+review['stubs']:
        site=int(patch['address'],0)
        if 'replacement' in patch:new=bytes.fromhex(patch['replacement'])
        elif patch in review['hooks']:new=h.branch_link(site,entries[patch['symbol']])
        else:new=struct.pack('<I',entries[patch['symbol']])
        require(len(new)==4,'Unexpected patch width');image[site-h.BIAS:site-h.BIAS+4]=new
        patches.append(dict(patch,replacement=new.hex()))
    candidate=set_version(image,base,**VERSIONS['candidate'])
    recovery=set_version(base,base,**VERSIONS['recovery'])
    verify_prefix(candidate,base,allowed)
    require(len(recovery)==len(base),'Recovery baseline length changed')
    meta=metadata_offsets(base)
    require(all(a==b or i in meta for i,(a,b) in enumerate(zip(base,recovery))),
            'Recovery does not preserve exact113 code and append')
    for at,data in segments:require(candidate[at-h.BIAS:at-h.BIAS+len(data)]==data,'Packaged section differs')
    for patch in patches:
        at=int(patch['address'],0)-h.BIAS
        require(candidate[at:at+4]==bytes.fromhex(patch['replacement']),'Packaged patch differs')
    for image in [candidate,recovery]:verify_image(image)
    return candidate,recovery,patches


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--link-only',action='store_true',help='Default; no firmware image is created')
    mode.add_argument('--review-manifest',type=Path,help='Exact reviewed manifest from link-only report')
    parser.add_argument('--out',type=Path,default=DEFAULT_OUT)
    args=parser.parse_args();base=pinned_base();out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    before=hash_files(TOOL_PATHS)
    result=subprocess.run([sys.executable,str(PROTOTYPE),'--out',str(out/'layout')],cwd=ROOT,capture_output=True,text=True)
    require(result.returncode==0,'ELF-only linker refused:\n'+result.stderr[-6000:])
    require(hash_files(TOOL_PATHS)==before,'Build tools changed during link')
    layout=json.loads((out/'layout/placement-report.json').read_text())
    linked,segments,entries,cpu=inspect_link(out/'layout/multiregion.elf',layout,base)
    for path,old in layout['sources_sha256'].items():
        require(h.digest((ROOT/path).read_bytes())==old,'Source/header changed after link: '+path)
    expected=contract(layout,linked,before,base)
    validate_ranges(expected['regions'],expected['stubs'],expected['hooks'],expected['callbacks'],base)
    report={'flash_images_created':False,'hardware_tested':False,'base_sha256':h.BASE_SHA,
            'linked_elf_sha256':h.digest(linked),'placed_bytes':sum(len(data) for _,data in segments),
            'capacity_bytes':sum(hi-lo for _,lo,hi in REGIONS),'entries':{k:hex(v) for k,v in entries.items()},
            'cpu':cpu,'review_manifest_template':expected}
    if args.review_manifest:
        review=json.loads(args.review_manifest.read_text());validate_review(review,expected,base)
        candidate,recovery,patches=assemble(segments,entries,review,base)
        files={'RT11CR_1.02.01_keyboard-candidate.bin':candidate,
               'RT11CR_1.02.02_working113-recovery.bin':recovery,
               'RT11CR_1.02.01_keyboard-analysis.elf':h.analysis_elf(candidate,linked,entries['qring_text_handler'])}
        for name,data in files.items():
            p=out/name;require(not p.exists() or p.read_bytes()==data,'Refusing to replace different artifact: '+name)
        require(hash_files(TOOL_PATHS)==before,'Build tools changed before packaging')
        for path,old in layout['sources_sha256'].items():
            require(h.digest((ROOT/path).read_bytes())==old,'Source/header changed before packaging: '+path)
        for name,data in files.items():(out/name).write_bytes(data)
        report.update(flash_images_created=True,patches=patches,
                      review_manifest_sha256=h.digest(args.review_manifest.read_bytes()),
                      artifacts={n:{'bytes':len(d),'sha256':h.digest(d)} for n,d in files.items()})
    (out/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['placed_bytes','capacity_bytes','flash_images_created']},indent=2))

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,TypeError,struct.error) as error:
        print('Keyboard firmware build refused: '+str(error),file=sys.stderr);raise SystemExit(1)
