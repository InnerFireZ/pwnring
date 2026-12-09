#!/usr/bin/env python3
"""Same pinned trace checks, with the exact approved v14 code ranges."""
import verify_thirteenth as check

check.PREFIX='fourteenth'
check.SPECS=check.SPECS[:3]+[(0x81de18,256),(0x81d9bc,256),(0x81be00,256)]
check.OPS=check.OPS[:4]+[(3,'fixed_code_read')]*12+[(2,'uart_restore')]

if __name__=='__main__':
    check.main()
