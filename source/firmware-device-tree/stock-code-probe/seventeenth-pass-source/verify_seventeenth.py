#!/usr/bin/env python3
"""Pinned v17 code-only allocator, disconnect/cleanup and submit ranges."""
import verify_thirteenth as check

check.PREFIX='seventeenth'
check.SPECS=check.SPECS[:3]+[(0x81f620,512),(0x81fa78,512),(0x8113dc,512)]
check.OPS=check.OPS[:4]+[(3,'fixed_code_read')]*12+[(2,'uart_restore')]

if __name__=='__main__':
    check.main()
