#!/usr/bin/env python3
"""Pinned v16: connection source continuation and GATT capacity/registration."""
import verify_thirteenth as check

check.PREFIX='sixteenth'
check.SPECS=check.SPECS[:3]+[(0x81f884,256),(0x81f984,256),(0x821518,100),(0x82167c,44)]
check.OPS=check.OPS[:4]+[(3,'fixed_code_read')]*14+[(2,'uart_restore')]

if __name__=='__main__':
    check.main()
