"""Exact coordinator-reviewed SDK source adaptations; no target execution."""
import difflib,hashlib,json
def generate(sdk,out):
    digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    start=sdk/'src/mcu/rtl876x/arm/startup_rtl876x_gcc.s'
    assert digest(start)=='6c3cf7d13b8c10f6b2664c70b18006cfeb3c6a0c76eb70bdac1f0d9e574f8f65'
    text=start.read_text();assert text.count('.cpu cortex-m4')==1
    assert text.count('.section RESET\n')==1
    asm=out/'startup_owned.S'
    asm.write_text(text.replace('.cpu cortex-m4','.cpu cortex-m0plus').replace('.section RESET\n','.section RESET,"ax",%progbits\n'))
    original=sdk/'src/mcu/rtl876x/system_rtl876x.c'
    assert digest(original)=='3efbe81124e93c8b7d34d4b6ad6ab864ad8922518bb9acd41707c7962f811234'
    text=original.read_text()
    call='    update_ram_layout(APP_GLOBAL_SIZE, HEAP_DATA_ON_SIZE, SHARE_CACHE_RAM_SIZE);'
    resume='    ram_init();'
    assert text.count(call)==text.count(resume)==1
    begin=text.index(call)+len(call);end=text.index(resume,begin);removed=text[begin:end]
    assert removed.startswith('\n\n#ifdef SHUTDOWN_DATARAM_SIZE')
    assert removed.endswith('//add more otp config here\n\n')
    result=text[:begin]+'\n\n    /* Retain boot-established vendor settings. */\n'+text[end:]
    assert result.count('#include "otp_config.h"')==1
    result=result.replace('#include "otp_config.h"','#include "owned_startup.h"')
    result=result.replace('#include "owned_startup.h"','#include "owned_startup.h"\n#include "startup_target_config.h"')
    result=result.replace('    /* Retain boot-established vendor settings. */','    pwn_owned_target_config(); /* Exact proved target shadow values; saved PRIMASK. */')
    # GCC accepts the vendor NULL initializer in this INTEGER bitfield; modern
    # clang rejects its void-pointer type. Preserve the exact zero value.
    old='.ctrl_flag.flag_value.enc_key_select = NULL,'
    assert result.count(old)==1
    result=result.replace(old,'.ctrl_flag.flag_value.enc_key_select = 0,')
    decl='extern uint32_t *__encryption_ram_code_length__;'
    assert result.count(decl)==1
    result=result.replace(decl,decl+'\nextern unsigned char __flash_start_exe_ad__[], __flash_start_load_ad__[];')
    header='''#else
    .load_base = 0,
    .exe_base = (uint32_t) SystemInit,
#endif'''
    assert result.count(header)==1
    result=result.replace(header,'''#else
    .load_base = (uint32_t)__flash_start_load_ad__,
    .exe_base = (uint32_t)__flash_start_exe_ad__,
#endif''')
    # These are linker-address symbols, not four-byte pointer objects.
    # Unsized arrays preserve the addresses while avoiding false scalar bounds.
    for name in ('__ram_vector_load_ad__','__ram_vector_table_length__'):
        old='extern uint32_t *'+name+';'
        assert result.count(old)==1
        result=result.replace(old,'extern uint32_t '+name+'[];')
    c=out/'system_owned.c';c.write_text(result)
    (out/'system-owned.diff').write_text(''.join(difflib.unified_diff(text.splitlines(True),result.splitlines(True),fromfile=str(original),tofile=str(c))))
    receipt=dict(original_sha256=digest(original),generated_sha256=digest(c),
      removed_span_sha256=hashlib.sha256(removed.encode()).hexdigest(),
      removed_original_line_range=[text[:begin].count('\n')+1,text[:end].count('\n')],
      changes=['Replace sample otp_config include with owned_startup.h','Replace sample override span with exact proved target shadow config under saved PRIMASK','Normalize integer enc_key_select NULL initializer to0 for clang; no value change','GNU unencrypted exe/load bases use proved even826400 linker RESET symbols','GNU vector linker symbols use unsized uint32_t arrays; address values and body unchanged'],
      assembly_metadata_changes=['cortex-m0plus ISA directive','RESET section alloc+execute flags; bytes unchanged'],
      preserved_ram_call=call,normal_ota_alternate_main_disabled=True,
      boot_established_vendor_configuration_qualified=False)
    (out/'system-owned-adaptation.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return asm,c,start,original,receipt
