#!/usr/bin/env python3
"""Pinned v18: shared source-registration and lower-submit code block."""
import verify_thirteenth as check

check.PREFIX='eighteenth'
check.SPECS=check.SPECS[:3]+[(0x813afc,512),(0x29c,64)]
check.OPS=check.OPS[:4]+[(3,'fixed_code_read')]*10+[(2,'uart_restore')]

if __name__=='__main__':
    check.main()
