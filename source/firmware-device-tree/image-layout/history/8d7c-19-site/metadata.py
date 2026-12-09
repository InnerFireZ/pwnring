"""Finalize only exact current-ring package metadata; never approves or writes firmware."""
from pathlib import Path
import hashlib,struct,sys

ROOT=Path(__file__).resolve().parents[5]
sys.path.insert(0,str(ROOT/'firmware/mods'))
from build_text_firmware import crc16  # Pure polynomial helper; no legacy target/offsets used.

STOCK=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
VERSION_OFFSETS=(0x16,0x1f00,0x7af0,0x9474)
OLD=b'1.00.17'
TARGET=b'1.04.01'

def finalize(image):
    original=STOCK.read_bytes()
    if hashlib.sha256(original).hexdigest()!=PIN:raise ValueError('Wrong exact R11C stock base')
    if len(image)<len(original) or len(image)>0x24050 or len(image)%4:
        raise ValueError('Current-ring package length/alignment outside admitted bounds')
    if image[:0x450]!=original[:0x450]:raise ValueError('Unreviewed package/application header change')
    if any(image[at:at+7]!=OLD for at in VERSION_OFFSETS):raise ValueError('Stock17 version fields changed')
    data=bytearray(image)
    for at in VERSION_OFFSETS:data[at:at+7]=TARGET
    struct.pack_into('<I',data,0x58,len(data)-0x450)
    struct.pack_into('<H',data,0x56,crc16(data[0x450:]))
    for at in (4,8):struct.pack_into('<I',data,at,len(data)-0x50)
    struct.pack_into('<I',data,12,sum(data[0x50:])&0xffffffff)
    assert data[0x52:0x56]==original[0x52:0x56] and data[0xb0:0xb4]==original[0xb0:0xb4]
    return bytes(data)
