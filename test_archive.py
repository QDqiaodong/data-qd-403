from io import BytesIO
import struct
import unittest

from archive import Archive, ArchiveError
from demo import main
from sample import fixture


class ArTests(unittest.TestCase):
    def test_multiple_definitions_and_bad_offset(self):
        main()

    def test_read_symbol_and_missing_symbol(self):
        archive = Archive(BytesIO(fixture()))
        (member,) = archive.symbol(b'read')
        self.assertEqual(archive.content(member), b'SIGNAL')
        self.assertEqual(archive.symbol(b'absent'), ())

    def test_offsets_must_point_to_headers_and_name_starts(self):
        raw = bytearray(fixture())
        base, = struct.unpack_from('>I', raw, 72)
        struct.pack_into('>I', raw, 72, base + 60)
        with self.assertRaisesRegex(ArchiveError, 'header offset'):
            Archive(BytesIO(raw))
        raw = bytearray(fixture())
        raw[base + 1] = ord('1')
        with self.assertRaisesRegex(ArchiveError, 'name start'):
            Archive(BytesIO(raw))
        with self.assertRaisesRegex(ArchiveError, 'truncated'):
            Archive(BytesIO(fixture()[:-1]))
