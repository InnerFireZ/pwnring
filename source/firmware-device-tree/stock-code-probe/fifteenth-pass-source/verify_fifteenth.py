#!/usr/bin/env python3
"""Pinned v15 trace: five actual code bodies and two required return tails."""
import verify_thirteenth as check

check.PREFIX='fifteenth'
check.SPECS=check.SPECS[:3]+[(0x81dabc,256),(0x81f784,256),
    (0x82157c,256),(0x8216a8,256),(0x820b30,256),(0x81bbd4,64),(0x81c416,32)]
check.OPS=check.OPS[:4]+[(3,'fixed_code_read')]*20+[(2,'uart_restore')]

if __name__=='__main__':
    check.main()
