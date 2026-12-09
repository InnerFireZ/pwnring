"""Fixture-only reclaim proof; no additional caller-selected production range is enabled."""
from pathlib import Path
import hashlib,sys,types

HERE=Path(__file__).resolve().parent
LAYOUT=HERE.parent
sys.path.insert(0,str(LAYOUT))
import metadata as production_metadata
import reviewed_patches as production_patches


def copied_module(name,path,replacements=(),supplied=None):
    """Run trusted packaging source in an isolated namespace; fail on source drift."""
    source=Path(path).read_text()
    for before,after,count in replacements:
        if source.count(before)!=count:raise ValueError('Prototype source pattern changed: '+before)
        source=source.replace(before,after)
    module=types.ModuleType(name);module.__file__=str(path)
    module.__dict__.update(supplied or {})
    exec(compile(source,str(path),'exec'),module.__dict__)
    return module


def fixture_packager(stock_path,stock_sha256,reclaimed=()):
    """Return isolated modules for exact fixture ranges(start, expected_bytes).

    Empty ranges retain append-only behavior. Nonempty ranges on the actual stock
    SHA are explicitly refused: no additional production reclaim range is accepted.
    """
    stock_path=Path(stock_path);original=stock_path.read_bytes()
    if hashlib.sha256(original).hexdigest()!=stock_sha256:raise ValueError('Fixture stock SHA mismatch')
    if reclaimed and stock_sha256==production_metadata.PIN:raise ValueError('No additional caller-selected production reclaim range is accepted')
    append=0x826000+len(original)-0x50
    protected=set(range(0x450))|{i for at in production_metadata.VERSION_OFFSETS for i in range(at,at+7)}
    for address,size in [(a,4) for a,_,_ in production_patches.CALLS]+[(a,len(bytes.fromhex(old))) for a,old,_,_ in production_patches.FIXED_PATCHES]:
        offset=address-0x826000+0x50;protected.update(range(offset,offset+size))
    ranges=[]
    for address,expected in reclaimed:
        expected=bytes(expected);end=address+len(expected);offset=address-0x826000+0x50
        if address&1 or len(expected)<2 or len(expected)&1 or not 0x826400<=address<end<=append:
            raise ValueError('Reclaim range must be aligned original code, outside headers')
        if protected.intersection(range(offset,offset+len(expected))):raise ValueError('Reclaim overlaps reviewed hooks/metadata')
        if original[offset:offset+len(expected)]!=expected:raise ValueError('Reclaim original bytes mismatch')
        ranges.append((address,end))
    ranges.sort()
    if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise ValueError('Overlapping reclaim ranges')
    def fits_reclaim(start,end):return any(a<=start<end<=b for a,b in ranges)
    def fits_flash(start,end):return append<=start<end<=0x84a000 or fits_reclaim(start,end)
    meta=copied_module('fixture_metadata',LAYOUT/'metadata.py')
    meta.STOCK=stock_path;meta.PIN=stock_sha256
    validator=copied_module('fixture_validator',LAYOUT/'validate_elf.py')
    validator.STOCK=stock_path;validator.STOCK_PIN=stock_sha256;validator.flash_range=fits_flash
    planner=copied_module('fixture_patches',LAYOUT/'reviewed_patches.py',[
        ('import metadata','',1),('from validate_elf import validate_bytes,flash_range','',1),
    ],{'metadata':meta,'validate_bytes':validator.validate_bytes,'flash_range':fits_flash})
    assembler=copied_module('fixture_assembler',LAYOUT/'assemble_current.py',[
        ('import metadata','',1),('import reviewed_patches','',1),
        ('from validate_elf import flash_range,reclaimed_range','',1),
    ],{'metadata':meta,'reviewed_patches':planner,'flash_range':fits_flash,'reclaimed_range':fits_reclaim})
    return types.SimpleNamespace(metadata=meta,validator=validator,planner=planner,assembler=assembler,reclaimed_ranges=ranges)
