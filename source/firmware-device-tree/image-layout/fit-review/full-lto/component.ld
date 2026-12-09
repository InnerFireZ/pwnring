/* Partial link only: retain ARM attributes/relocations and explicitly named roots.
   Freestanding C has no exception/unwind consumers; discard only cantunwind tables. */
SECTIONS { /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }
