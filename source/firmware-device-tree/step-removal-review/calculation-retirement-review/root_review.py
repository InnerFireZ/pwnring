#!/usr/bin/env python3
"""Root review: frozen provenance, exact ranges and focused native comparisons."""
from pathlib import Path
import hashlib, json, random, tempfile
import check_predicates as proof

HERE = Path(__file__).resolve().parent
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    contract_path = HERE / 'reclaim-contract.json'
    assert sha(contract_path) == 'f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
    contract = json.loads(contract_path.read_text())
    raw = (proof.ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == contract['original_sha256'] == proof.PIN
    for name, pin in contract['proof_receipts'].items():
        assert sha(HERE / name) == pin, name
    read = lambda a, n: raw[a-proof.BIAS:a-proof.BIAS+n]
    for guard in contract['source_guards']:
        expected = bytes.fromhex(guard['expected'])
        assert read(int(guard['address'], 16), len(expected)) == expected
    with tempfile.TemporaryDirectory(prefix='r11c-root-step-', dir='/tmp') as tmp:
        replacements, _ = proof.assemble(Path(tmp))
    for prefix in contract['required_retained_prefixes']:
        a = int(prefix['address'], 16)
        assert replacements[a].hex() == prefix['replacement']
        assert read(a, prefix['bytes']).hex() == prefix['expected']
    ranges = contract['potential_overwrite_ranges']
    for item in ranges:
        a, z = int(item['start'], 16), int(item['end_exclusive'], 16)
        assert a % 4 == z % 4 == 0 and z-a == item['bytes']
        assert hashlib.sha256(read(a, z-a)).hexdigest() == item['sha256']
    assert sum(item['bytes'] for item in ranges) == 676
    predicate = json.loads((HERE / 'predicate-checks.json').read_text())
    assert predicate['predicate_comparisons'] == 560 and predicate['driver_frames'] == 9800
    assert predicate['native_independent_additions'] == 140 and predicate['retained_state_equal']
    assert predicate['replacement_emission_calls'] == predicate['replacement_pending_stores'] == 0
    assert predicate['old_clear_calls'] == predicate['new_clear_calls'] == 14
    assert predicate['checker_sha256'] == sha(HERE / 'check_predicates.py')
    assert contract['remaining_local_proof_gate'] is None
    assert contract['independent_cadence_ordering_proved']
    rng = random.Random(676)
    vectors = [(a, b, prior) for a in (879, 880, 881, 0x80000000)
               for b in (4, 5, 0xffffffff) for prior in (0, 0xffffffff)]
    vectors += [(rng.getrandbits(32), rng.choice((4, 5, 6)), rng.getrandbits(32)) for _ in range(24)]
    comparisons = 0
    for entry in sorted(replacements):
        for a, b, prior in vectors:
            old, new = proof.Machine(raw), proof.Machine(raw, replacements)
            old.put(0x20dc28, prior); new.put(0x20dc28, prior)
            expected = int(proof.signed(b) >= 5 and (entry == 0x83f0e8 or proof.signed(a) >= 880))
            assert old.invoke(entry, a, b) == new.invoke(entry, a, b) == expected
            assert old.get(0x20dc28) == new.get(0x20dc28)
            comparisons += 1
    report = dict(contract_sha256=sha(contract_path), checker_sha256=sha(Path(__file__)),
        original_sha256=proof.PIN, exact_compiled_prefixes_and_source_ranges=True,
        focused_native_comparisons=comparisons, prior_driver_frames_verified=9800,
        root_reviewed_raw_bytes=676, allowed_use='isolated offline packing only',
        production_preconditions=contract['production_preconditions'][1:],
        static_limit=contract['static_limit'], substitutions=contract['substitutions'],
        shared_state_and_ram_reclaimed=False, complete_step_menu_retirement=False,
        whole_image_fit_proved=False, canonical_changes=False, flash_ready=False)
    (HERE / 'root-range-review.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'PASS:{comparisons} focused native comparisons;676B root-reviewed for isolated packing only')

if __name__ == '__main__':
    main()
