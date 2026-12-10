"""Hand-authored GNU ar archive with opaque synthetic member bytes."""

import struct


def member(name, data):
    header = f'{name:<16}{0:<12}{0:<6}{0:<6}{"644":<8}{len(data):<10}`\n'.encode('ascii')
    return header + data + (b'\n' if len(data) % 2 else b'')


def fixture():
    tag = b'probe\0probe\0read\0'
    long_names = member('//', b'calibration_reference.o/\n')
    first_offset = 8 + len(member('/', bytes(16) + tag)) + len(long_names)
    first = member('/0', b'ELIGIBLE')
    second = member('reader.o/', b'SIGNAL')
    index = member('/', struct.pack('>IIII', 3, first_offset, first_offset + len(first), first_offset + len(first)) + tag)
    return b'!<arch>\n' + index + long_names + first + second
