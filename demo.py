from io import BytesIO
import struct

from archive import Archive, ArchiveError
from sample import fixture


def main():
    raw = fixture()
    group = Archive(BytesIO(raw))
    matches = group.symbol(b'probe')
    assert [member.name for member in matches] == ['calibration_reference.o', 'reader.o']
    assert [group.content(member) for member in matches] == [b'ELIGIBLE', b'SIGNAL']
    print('probe resolves in order to calibration_reference.o (ELIGIBLE), reader.o (SIGNAL)')
    broken = bytearray(raw)
    struct.pack_into('>I', broken, 72, 1)
    try:
        Archive(BytesIO(broken))
    except ArchiveError as error:
        print('Broken symbol rejected:', error)
    else:
        raise AssertionError('non-member offset accepted')


if __name__ == '__main__':
    main()
