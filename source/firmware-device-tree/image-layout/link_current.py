#!/usr/bin/env python3
"""Link a complete current-ring runtime; never stub ports, package or approve it."""
from pathlib import Path
import argparse, hashlib, json, subprocess, sys, tempfile
import metadata

HERE = Path(__file__).resolve().parent
LLD = metadata.ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'

def link(source, output):
    if hashlib.sha256(metadata.STOCK.read_bytes()).hexdigest() != metadata.PIN:
        raise ValueError('Wrong exact current-ring stock base')
    destination = output.resolve()
    originals = (metadata.ROOT / 'firmware/original').resolve()
    if output.suffix.lower() != '.elf' or destination.is_relative_to(originals):
        raise ValueError('ELF output must be outside preserved original firmware')
    if source.resolve() == destination:
        raise ValueError('Output must preserve the input object')
    data = source.read_bytes()
    with tempfile.TemporaryDirectory(prefix='r11c-final-link-', dir='/tmp') as directory:
        work = Path(directory)
        snapshot = work / 'runtime.o'
        snapshot.write_bytes(data)
        candidate = work / 'runtime.elf'
        command = [str(LLD), '--no-undefined', '--fatal-warnings', '--orphan-handling=error', '--sort-section=alignment',
                   '-T', str(HERE / 'current-ring.ld'), str(snapshot), '-o', str(candidate)]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        if result.returncode:
            raise ValueError(result.stderr.strip())
        from validate_elf import validate
        report = validate(candidate)
        output.parent.mkdir(parents=True, exist_ok=True)
        # Publish only the fully linked and independently validated result.
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.r11c-link-', delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(candidate.read_bytes())
        try:
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    return {'input_sha256': hashlib.sha256(data).hexdigest(),
            'elf_sha256': hashlib.sha256(output.read_bytes()).hexdigest(),
            'validation': report, 'firmware_package_created': False, 'flash_ready': False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('object', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(link(args.object, args.output), indent=2))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
