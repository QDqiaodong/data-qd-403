"""Exercise block-level recovery of a damaged working archive."""

import hashlib
import os
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO

from archive import (Archive, ArchiveError, ArchiveNeedsBlocks,
                     ArchiveRecovery, RECOVERY_BLOCK_SIZE)
from sample import member

BLOCK = RECOVERY_BLOCK_SIZE


def _index(offsets, tag):
    return member('/', struct.pack('>I', len(offsets))
                  + b''.join(struct.pack('>I', offset) for offset in offsets)
                  + tag)


def damaged_fixture():
    """A two-definition archive plus a short-named member.

    ``read.o`` and its index entry live in block 0.  Two long-named members
    export ``dup``; the first has an all-zero body large enough to fill block
    2 completely, the second is a generated pattern.  Returns
    ``(original, working, digests, missing)`` where ``working`` has filler
    bytes in every missing block.
    """
    tag = b'dup\0dup\0read\0'
    titles = member('//', b'shared.o/\nother.o/\n')
    read_data = b'SIGNAL'
    first_data = bytes(100000)          # all zeros, covers block 2 fully
    second_data = bytes((i * 37 + 11) & 0xFF for i in range(50000))

    read_part = member('read.o/', read_data)
    first_part = member('/0', first_data)
    second_part = member('/10', second_data)
    # The index size is fixed by the tag and symbol count; a placeholder that
    # names three members gives the exact metadata sizes.
    base = 8 + len(_index([0, 0, 0], tag)) + len(titles)
    read_header = base
    first_header = read_header + len(read_part)
    second_header = first_header + len(first_part)
    index = _index([first_header, second_header, read_header], tag)
    assert len(index) == len(_index([0, 0, 0], tag))

    original = (b'!<arch>\n' + index + titles
                + read_part + first_part + second_part)
    first_body = first_header + 60
    assert first_body < 2 * BLOCK
    assert first_body + len(first_data) >= 3 * BLOCK
    assert original[first_body:first_body + len(first_data)] == first_data

    digests = [hashlib.sha256(original[i:i + BLOCK]).digest()
               for i in range(0, len(original), BLOCK)]
    missing = (2, 3, 4)
    frames = []
    for number in range(len(digests)):
        pos = number * BLOCK
        chunk = original[pos:pos + BLOCK]
        if number in missing:
            chunk = bytes([0xA5]) * len(chunk)
        frames.append(chunk)
    working = b''.join(frames)
    assert len(working) == len(original)
    return original, working, digests, missing


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.path = os.path.join(self.dir, 'lib.a')
        self.original, self.working, self.digests, self.missing = \
            damaged_fixture()
        with open(self.path, 'wb') as out:
            out.write(self.working)
        self.ident = os.stat(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def _read_path(self):
        with open(self.path, 'rb') as source:
            return source.read()

    def _reopen(self):
        return ArchiveRecovery(self.path, self.digests, self.missing)

    def _blocks(self, number):
        pos = number * BLOCK
        return self.original[pos:pos + BLOCK]

    def _aux_bytes(self):
        total = 0
        seen = set()
        for name in os.listdir(self.dir):
            full = os.path.join(self.dir, name)
            if not os.path.isfile(full) or os.path.islink(full):
                continue
            info = os.stat(full)
            if info.st_ino in seen or info.st_ino == self.ident.st_ino:
                continue
            seen.add(info.st_ino)
            total += info.st_size
        return total

    def test_short_symbol_delivered_despite_unrelated_loss(self):
        with self._reopen() as recovery:
            ((member_obj, data),) = recovery.read_symbol(b'read')
            self.assertEqual(data, b'SIGNAL')
            self.assertEqual(member_obj.name, 'read.o')
            self.assertEqual(recovery.read_symbol(b'absent'), ())
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            # The second member's header is itself unconfirmed, so its body
            # extent (and block 4) is not yet determinable.
            self.assertEqual(caught.exception.blocks, (2, 3))
            self.assertIsInstance(caught.exception, ArchiveError)

    def test_zero_block_still_needs_confirmation(self):
        # The lost block 2 is byte-identical to what the working file already
        # shows, but it is unconfirmed until accepted.
        with self._reopen() as recovery:
            recovery.accept(3, self._blocks(3))
            recovery.accept(4, self._blocks(4))
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            self.assertEqual(caught.exception.blocks, (2,))
            recovery.accept(2, self._blocks(2))
            pairs = recovery.read_symbol(b'dup')
            self.assertEqual([m.name for m, _ in pairs],
                             ['shared.o', 'other.o'])
            self.assertEqual(pairs[0][1], bytes(100000))
            self.assertEqual(pairs[1][1], self.original[
                pairs[1][0].offset:pairs[1][0].offset + pairs[1][0].size])
            self.assertEqual(len(pairs[0][1]), 100000)

    def test_finish_reports_then_restores_archive(self):
        with self._reopen() as recovery:
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.finish()
            self.assertEqual(caught.exception.blocks, self.missing)
            for number in (4, 2):
                recovery.accept(number, self._blocks(number))
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.finish()
            self.assertEqual(caught.exception.blocks, (3,))
            recovery.accept(3, self._blocks(3))
            self.assertIsNone(recovery.finish())
            self.assertIsNone(recovery.finish())
        self.assertEqual(self._read_path(), self.original)
        self.assertLessEqual(self._aux_bytes(), 3 << 20)
        archive = Archive(BytesIO(self._read_path()))
        pairs = archive.symbol(b'dup')
        self.assertEqual([m.name for m in pairs], ['shared.o', 'other.o'])
        self.assertEqual(archive.content(pairs[0]), bytes(100000))
        self.assertEqual(archive.content(pairs[1]),
                         self.original[pairs[1].offset:
                                       pairs[1].offset + pairs[1].size])
        ((read_member,),) = [archive.symbol(b'read')]
        self.assertEqual(archive.content(read_member), b'SIGNAL')

    def test_bad_donations_leave_state_unchanged(self):
        with self._reopen() as recovery:
            good = self._blocks(3)
            cases = [
                (3, good[:-1]),
                (3, good + b'x'),
                (3, bytes([good[0] ^ 1]) + good[1:]),
                (5, good),
                (3, 'text'),
            ]
            for number, data in cases:
                with self.assertRaises(ArchiveError):
                    recovery.accept(number, data)
            # Until the second member's header (block 3) is confirmed its body
            # extent is unknown, so only blocks 2 and 3 are determinable.
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            self.assertEqual(caught.exception.blocks, (2, 3))
            self.assertIsNone(recovery.accept(3, bytearray(good)))
            self.assertIsNone(recovery.accept(3, good))
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            self.assertEqual(caught.exception.blocks, (2, 4))

    def test_descriptor_validation(self):
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, self.digests[:-1], self.missing)
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, self.digests, (2, 2))
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, self.digests, (0, 1, 2, 3, 4, 5))
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, self.digests, (-1,))
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, [b'x'] * len(self.digests), ())
        with self.assertRaises(ArchiveError):
            ArchiveRecovery(self.path, self.digests, (True,))

    def test_confirmed_blocks_survive_reopen_and_finish_is_idempotent(self):
        recovery = self._reopen()
        recovery.accept(2, self._blocks(2))
        recovery.close()
        with self._reopen() as recovery:
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            self.assertEqual(caught.exception.blocks, (3,))
            recovery.accept(3, self._blocks(3))
            recovery.accept(4, self._blocks(4))
            recovery.finish()
        # Reopening after completion still confirms nothing is due.
        with self._reopen() as recovery:
            self.assertIsNone(recovery.finish())
            self.assertEqual(len(recovery.read_symbol(b'dup')), 2)
        self.assertEqual(self._read_path(), self.original)

    _KILL_CHILD = r'''
import os, signal, sys
sys.path.insert(0, sys.argv[1])
from archive import ArchiveRecovery
path, block = sys.argv[2], int(sys.argv[3])
digests = [bytes.fromhex(value) for value in sys.argv[4].split(',')]
missing = tuple(int(v) for v in sys.argv[5].split(','))
recovery = ArchiveRecovery(path, digests, missing)
with open(sys.argv[6], 'rb') as source:
    block_bytes = source.read()
size = 32768 if block != len(digests) - 1 else len(block_bytes) - block * 32768
data = block_bytes[block * 32768:block * 32768 + size]
recovery.accept(block, data)
os.kill(os.getpid(), signal.SIGKILL)
os._exit(0)
'''

    def test_sigkill_after_accept_keeps_confirmed_block(self):
        donor = os.path.join(self.dir, 'donor.bin')
        with open(donor, 'wb') as out:
            out.write(self.original)
        elsewhere = tempfile.mkdtemp(dir=self.dir, prefix='runner-')
        script = os.path.join(elsewhere, 'kill_accept.py')
        with open(script, 'w', encoding='ascii') as out:
            out.write(self._KILL_CHILD)
        project = os.path.dirname(os.path.abspath(__file__))
        for block in (2, 3):
            result = subprocess.run([
                sys.executable, '-B', script, project, self.path, str(block),
                ','.join(digest.hex() for digest in self.digests),
                ','.join(str(value) for value in self.missing), donor,
            ], cwd=elsewhere)
            self.assertEqual(result.returncode, -signal.SIGKILL)
        with self._reopen() as recovery:
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.finish()
            self.assertEqual(caught.exception.blocks, (4,))
            with self.assertRaises(ArchiveNeedsBlocks) as caught:
                recovery.read_symbol(b'dup')
            self.assertEqual(caught.exception.blocks, (4,))
            recovery.accept(4, self._blocks(4))
            self.assertIsNone(recovery.finish())
        self.assertEqual(self._read_path(), self.original)
        archive = Archive(BytesIO(self._read_path()))
        self.assertEqual(len(archive.symbol(b'dup')), 2)

    def test_untouched_bytes_and_length_preserved_before_finish(self):
        with self._reopen() as recovery:
            recovery.accept(2, self._blocks(2))
            self.assertEqual(self._read_path(), self.working)
            self.assertEqual(os.stat(self.path).st_size, len(self.working))
            recovery.accept(3, self._blocks(3))
            recovery.accept(4, self._blocks(4))
            self.assertEqual(self._read_path(), self.working)
            recovery.finish()
        self.assertEqual(self._read_path(), self.original)


if __name__ == '__main__':
    unittest.main()
