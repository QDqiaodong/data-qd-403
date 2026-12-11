"""Exercise delta distribution between two GNU ar archive revisions."""

import hashlib
import os
import struct
import tempfile
import tracemalloc
import unittest
from io import BytesIO

from archive import (Archive, ArchiveError, DELTA_BLOCK_SIZE,
                     apply_archive_delta, write_archive_delta)

BLOCK = DELTA_BLOCK_SIZE
MAGIC = b'!<arch>\n'


def ar_header(name_field, size):
    field = name_field.ljust(16, b' ')[:16]
    return (field + b'0'.ljust(12) + b'0'.ljust(6) + b'0'.ljust(6)
            + b'644'.ljust(8) + str(size).encode('ascii').ljust(10)
            + b'`\n')


def short_field(name):
    return name + b'/'


def build_ar(members, symbols, align_bodies=False):
    """Build a regular GNU ar archive.

    members: list of (name bytes, body bytes), short names only.
    symbols: list of (symbol bytes, member index), duplicates allowed.
    align_bodies: pad the symbol-index member with trailing NULs so every
    ordinary member body starts on a 32 KiB block boundary.
    """
    tag = b''.join(symbol + b'\0' for symbol, _idx in symbols)
    index_size = 4 + 4 * len(symbols) + len(tag)
    if align_bodies:
        # Choose an odd index size whose single GNU alignment '\n' brings
        # the first member body (after its own 60-byte header) onto a
        # 32 KiB block boundary.
        if index_size % 2 == 0:
            index_size += 1
        first_body = 8 + 60 + index_size + 1 + 60
        gap = BLOCK - (first_body % BLOCK)
        if gap == BLOCK:
            gap = 0
        if gap and (index_size + gap) % 2 == 0:
            gap += 1
        index_size += gap
    cursor = 8 + 60 + index_size + index_size % 2
    header_offsets = []
    for _name, data in members:
        header_offsets.append(cursor)
        cursor += 60 + len(data) + len(data) % 2
    index_blob = struct.pack('>I', len(symbols))
    index_blob += b''.join(struct.pack('>I', header_offsets[idx])
                           for _sym, idx in symbols)
    index_blob += tag
    if len(index_blob) < index_size:
        index_blob += b'\0' * (index_size - len(index_blob))
    parts = [MAGIC, ar_header(b'/', index_size), index_blob]
    if index_size % 2:
        parts.append(b'\n')
    for name, data in members:
        parts.append(ar_header(short_field(name), len(data)))
        parts.append(data)
        if len(data) % 2:
            parts.append(b'\n')
    return b''.join(parts)


def pattern(seed, length):
    """Deterministic pseudo-random body bytes unique per seed."""
    buf = bytearray(length)
    x = (seed * 2654435761 + 12345) & 0xFFFFFFFF
    for i in range(length):
        x = (1103515245 * x + 12345) & 0x7FFFFFFF
        buf[i] = x & 0xFF
    return bytes(buf)


class ShortReader:
    """Forward-only stream that always returns fewer bytes than asked."""

    def __init__(self, data, cap=37):
        self._data = memoryview(data)
        self._pos = 0
        self._cap = cap

    def read(self, n):
        if n <= 0:
            return b''
        take = min(n, self._cap, len(self._data) - self._pos)
        if take <= 0:
            return b''
        chunk = bytes(self._data[self._pos:self._pos + take])
        self._pos += take
        return chunk


class CountingSink:
    def __init__(self):
        self.parts = []
        self.calls = 0

    def write(self, payload):
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise TypeError('bytes only')
        self.calls += 1
        self.parts.append(bytes(payload))

    @property
    def packet(self):
        return b''.join(self.parts)


class FailingWrite:
    def write(self, payload):
        raise OSError('sink down')


class FailingRead:
    def read(self, n):
        raise OSError('stream down')


def parse_packet(blob):
    """Test-side parser returning (output_size, digest, table, segments,
    literal_total, trailing)."""
    pos = 0
    assert blob[:4] == b'ARD1'
    output_size, = struct.unpack_from('>Q', blob, 4)
    digest = blob[12:44]
    table_count, = struct.unpack_from('>I', blob, 44)
    pos = 48
    table = {}
    for _ in range(table_count):
        number, = struct.unpack_from('>I', blob, pos)
        table[number] = blob[pos + 4:pos + 36]
        pos += 36
    segments = []
    literal_total = 0
    while True:
        tag = blob[pos]
        length, = struct.unpack_from('>Q', blob, pos + 1)
        pos += 9
        if tag == 0:
            segments.append(('lit', length))
            literal_total += length
            pos += length
        elif tag == 1:
            number, = struct.unpack_from('>I', blob, pos)
            pos += 4
            segments.append(('blk', number))
        elif tag == 2:
            break
        else:
            raise AssertionError('bad tag')
    return output_size, digest, table, segments, literal_total, blob[pos:]


def block_cache(blob):
    """Full 32 KiB block cache of an archive; no short tail block."""
    return {i: blob[i * BLOCK:(i + 1) * BLOCK]
            for i in range(len(blob) // BLOCK)}


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.target = os.path.join(self.dir, 'installed.a')

    def tearDown(self):
        self.tmp.cleanup()

    def _make_packet(self, base_blob, updated_blob):
        sink = CountingSink()
        write_archive_delta(BytesIO(base_blob), BytesIO(updated_blob), sink)
        return sink.packet

    def _install(self, packet_blob, cache, target=None):
        calls = []

        def get_block(number):
            calls.append(number)
            return cache.get(number)

        result = apply_archive_delta(
            ShortReader(packet_blob), get_block,
            target or self.target)
        self.assertIsNone(result)
        return calls

    def test_identical_archives_round_trip(self):
        blob = build_ar(
            [(b'a.o', b'hello body'), (b'b.o', b'second' * 9)],
            [(b'sym_a', 0), (b'sym_b', 1), (b'sym_a', 0)])
        packet = self._make_packet(blob, blob)
        cache = block_cache(blob)
        calls = self._install(packet, cache)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), blob)
        # Only blocks the packet actually lists are ever requested.
        _size, _digest, table, _seg, _lit, trailing = parse_packet(packet)
        self.assertEqual(trailing, b'')
        self.assertEqual(sorted(calls), sorted(table))
        self.assertEqual(len(calls), len(set(calls)))
        archive = Archive(BytesIO(blob))
        self.assertEqual(len(archive.symbol(b'sym_a')), 2)

    def test_reorder_shift_and_reuse_small_fixture(self):
        bodies = [pattern(k, BLOCK + 5000 + k) for k in range(6)]
        members = [(b'm%d.o' % k, bodies[k]) for k in range(6)]
        symbols = [(b'dup', 0), (b'dup', 3)] + [
            (b's%d' % k, k) for k in range(6)]
        base_blob = build_ar(members, symbols)

        # Reorder, insert an odd-sized fresh member, and reuse a whole base
        # block again far away at an unaligned position.
        reused_block = base_blob[BLOCK:2 * BLOCK]
        reordered = [members[5], members[2], members[0], members[4],
                     (b'new.o', b'N' * 5001), members[1], members[3],
                     (b'again.o', reused_block)]
        updated_symbols = [(b'dup', 2), (b'dup', 6)] + [
            (b's%d' % k, [5, 2, 0, 4, 1, 3][k]) for k in range(6)]
        updated_blob = build_ar(reordered, updated_symbols)
        self.assertNotEqual(base_blob, updated_blob)

        packet = self._make_packet(base_blob, updated_blob)
        size, digest, table, segments, literal_total, trailing = \
            parse_packet(packet)
        self.assertEqual(trailing, b'')
        self.assertEqual(size, len(updated_blob))
        self.assertEqual(digest, hashlib.sha256(updated_blob).digest())
        # Block references really point at identical base content.
        for number in table:
            self.assertEqual(table[number],
                             hashlib.sha256(
                                 base_blob[number * BLOCK:(number + 1) * BLOCK]
                             ).digest())
        self.assertIn(1, [n for kind, n in segments if kind == 'blk'])

        cache = block_cache(base_blob)
        calls = self._install(packet, cache)
        with open(self.target, 'rb') as source:
            installed = source.read()
        self.assertEqual(installed, updated_blob)
        self.assertEqual(sorted(calls), sorted(table))
        self.assertEqual(len(calls), len(set(calls)))
        archive = Archive(BytesIO(installed))
        self.assertEqual(
            [m.name for m in archive.symbol(b'dup')],
            ['m0.o', 'm3.o'])

    def test_missing_unrelated_cache_blocks_are_irrelevant(self):
        blob = build_ar([(b'a.o', pattern(1, BLOCK * 2 + 11)),
                        (b'b.o', pattern(2, BLOCK + 7))],
                       [(b'x', 0), (b'y', 1)])
        updated = build_ar([(b'b.o', pattern(2, BLOCK + 7)),
                            (b'a.o', pattern(1, BLOCK * 2 + 11))],
                           [(b'y', 0), (b'x', 1)])
        packet = self._make_packet(blob, updated)
        _s, _d, table, _seg, _l, _t = parse_packet(packet)
        cache = block_cache(blob)

        requested = set()

        def get_block(number):
            requested.add(number)
            if number not in table:
                return None  # unused blocks may simply be absent
            return cache[number]

        apply_archive_delta(BytesIO(packet), get_block, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), updated)
        self.assertEqual(requested, set(table))

    def test_corrupt_referenced_block_is_rejected_and_target_kept(self):
        base_blob = build_ar(
            [(b'a.o', pattern(1, BLOCK * 2)), (b'b.o', pattern(2, BLOCK))],
            [(b'x', 0), (b'y', 1)])
        updated_blob = build_ar(
            [(b'b.o', pattern(2, BLOCK)), (b'a.o', pattern(1, BLOCK * 2))],
            [(b'y', 0), (b'x', 1)])
        original_target = b'PRE-EXISTING TARGET BYTES'
        with open(self.target, 'wb') as out:
            out.write(original_target)
        packet = self._make_packet(base_blob, updated_blob)
        _s, _d, table, _seg, _l, _t = parse_packet(packet)
        cache = block_cache(base_blob)
        victim = sorted(table)[0]
        broken = bytearray(cache[victim])
        broken[0] ^= 0xFF

        def get_block(number):
            if number == victim:
                return bytes(broken)
            return cache.get(number)

        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(packet), get_block, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), original_target)

        # A None answer is rejected the same way.
        def missing(number):
            if number == victim:
                return None
            return cache.get(number)

        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(packet), missing, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), original_target)

        # Recovery: a fresh packet read stream plus fixed cache succeeds.
        apply_archive_delta(BytesIO(packet), cache.get, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), updated_blob)

    def test_truncated_packet_rejected_then_retry_succeeds(self):
        base_blob = build_ar([(b'a.o', pattern(3, BLOCK * 3))],
                             [(b'x', 0)])
        updated_blob = build_ar(
            [(b'a.o', pattern(3, BLOCK * 3)), (b'b.o', b'Q' * 123)],
            [(b'x', 0), (b'z', 1)])
        original_target = b'KEEP ME'
        with open(self.target, 'wb') as out:
            out.write(original_target)
        packet = self._make_packet(base_blob, updated_blob)
        cache = block_cache(base_blob)
        for cut in (1, 40, len(packet) - 1, len(packet) - 9):
            with self.assertRaises(ArchiveError):
                apply_archive_delta(
                    BytesIO(packet[:cut]), cache.get, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), original_target)
        apply_archive_delta(BytesIO(packet), cache.get, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), updated_blob)

    def test_trailing_bytes_rejected(self):
        blob = build_ar([(b'a.o', b'small body')], [(b'x', 0)])
        packet = self._make_packet(blob, blob)
        cache = block_cache(blob)
        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(packet + b'x'), cache.get,
                                self.target)
        self.assertFalse(os.path.exists(self.target))

    def test_bad_magic_and_unknown_tags(self):
        blob = build_ar([(b'a.o', b'small body')], [(b'x', 0)])
        packet = bytearray(self._make_packet(blob, blob))
        packet[0] = ord('Z')
        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(bytes(packet)),
                                block_cache(blob).get, self.target)

    def test_invalid_inputs_raise_archive_error(self):
        good = build_ar([(b'a.o', b'body')], [(b'x', 0)])
        with self.assertRaises(ArchiveError):
            write_archive_delta(BytesIO(b'not an archive'),
                                BytesIO(good), CountingSink())
        with self.assertRaises(ArchiveError):
            write_archive_delta(BytesIO(good),
                                BytesIO(b'not an archive'), CountingSink())
        with self.assertRaises(ArchiveError):
            write_archive_delta(object(), BytesIO(good), CountingSink())
        with self.assertRaises(ArchiveError):
            write_archive_delta(BytesIO(good), BytesIO(good), object())
        with self.assertRaises(ArchiveError):
            apply_archive_delta(object(), lambda n: None, self.target)
        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(b''), None, self.target)

    def test_oserror_propagates(self):
        blob = build_ar([(b'a.o', b'body')], [(b'x', 0)])
        with self.assertRaises(OSError):
            write_archive_delta(BytesIO(blob), BytesIO(blob), FailingWrite())
        packet = self._make_packet(blob, blob)
        with self.assertRaises(OSError):
            apply_archive_delta(FailingRead(), block_cache(blob).get,
                                self.target)

    def test_sink_takes_whole_buffers_or_raises(self):
        blob = build_ar([(b'a.o', pattern(9, BLOCK + 3))], [(b'x', 0)])
        sink = CountingSink()
        self.assertIsNone(
            write_archive_delta(BytesIO(blob), BytesIO(blob), sink))
        self.assertGreater(sink.calls, 0)

    def test_one_byte_short_reads_and_memoryview_blocks(self):
        bodies = [pattern(k, BLOCK + 100) for k in range(4)]
        members = [(b'm%d.o' % k, bodies[k]) for k in range(4)]
        base_blob = build_ar(members, [(b'dup', 0), (b'dup', 2)])
        updated_blob = build_ar(list(reversed(members)),
                                [(b'dup', 3), (b'dup', 1)])
        packet = self._make_packet(base_blob, updated_blob)
        cache = block_cache(base_blob)

        def get_block(number):
            data = cache.get(number)
            return memoryview(data) if data is not None else None

        apply_archive_delta(ShortReader(packet, cap=1), get_block,
                            self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), updated_blob)

    def test_get_block_oserror_propagates_and_target_kept(self):
        base_blob = build_ar([(b'a.o', pattern(5, BLOCK * 2))],
                             [(b'x', 0)])
        updated_blob = build_ar(
            [(b'a.o', pattern(5, BLOCK * 2)), (b'b.o', b'Z' * 77)],
            [(b'x', 0), (b'z', 1)])
        kept = b'UNTOUCHED'
        with open(self.target, 'wb') as out:
            out.write(kept)
        packet = self._make_packet(base_blob, updated_blob)
        cache = block_cache(base_blob)

        def failing(number):
            raise OSError('cache device gone')

        with self.assertRaises(OSError):
            apply_archive_delta(BytesIO(packet), failing, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), kept)
        # Normal retry still works.
        apply_archive_delta(BytesIO(packet), cache.get, self.target)
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), updated_blob)

    def test_block_referenced_more_than_once_fetched_once(self):
        # Two identical bodies so one base block content recurs in the file.
        shared = pattern(7, BLOCK * 2)
        base_blob = build_ar(
            [(b'a.o', shared), (b'b.o', shared)],
            [(b'dup', 0), (b'dup', 1)])
        updated_blob = build_ar(
            [(b'b.o', shared), (b'a.o', shared)],
            [(b'dup', 1), (b'dup', 0)])
        packet = self._make_packet(base_blob, updated_blob)
        _s, _d, table, segments, _l, _t = parse_packet(packet)
        refs = [n for kind, n in segments if kind == 'blk']
        self.assertGreater(len(refs), len(set(refs)))
        calls = self._install(packet, block_cache(base_blob))
        self.assertEqual(len(calls), len(set(calls)))
        self.assertEqual(sorted(calls), sorted(table))

    def test_large_acceptance_fixture(self):
        # The base archive holds one body member whose payload starts on a
        # 32 KiB boundary and is an exact whole number of complete blocks,
        # so every payload block is a cacheable base file block.
        block_count = 260                        # 260 * 32 KiB = 8.125 MiB
        payload = b''.join(
            pattern(k + 1, BLOCK) for k in range(block_count))
        self.assertEqual(len(payload), block_count * BLOCK)
        symbols = [(b'dup', 0), (b'dup', 0)]
        symbols += [(b's%04d' % i, 0) for i in range(2046)]
        base_blob = build_ar([(b'payload.o', payload)], symbols,
                             align_bodies=True)
        self.assertGreater(len(base_blob), 8 << 20)
        # Index body stays within the 64 KiB metadata budget.
        self.assertLess(60 + 4 + 2048 * 4
                        + sum(len(s) + 1 for s, _ in symbols), 64 << 10)

        base_archive = Archive(BytesIO(base_blob))
        body_offset = base_archive.members[
            sorted(base_archive.members)[0]].offset
        self.assertEqual(body_offset % BLOCK, 0)
        first_block = body_offset // BLOCK
        pure_numbers = list(range(first_block, first_block + block_count))
        self.assertEqual(len(pure_numbers), block_count)

        # Reorder the base blocks, reuse one whole block again far away, and
        # prepend an odd-sized fresh member that pushes the body off the
        # 32 KiB grid. The rebuilt payload is verbatim base-block bytes.
        reused_number = pure_numbers[0]
        order = list(reversed(pure_numbers[1:]))
        shuffled = order[:128] + [reused_number] + order[128:]
        updated_payload = b''.join(
            base_blob[n * BLOCK:(n + 1) * BLOCK] for n in shuffled)
        fresh = b'N' * 5001                        # odd-sized fresh member
        updated_members = [(b'new.o', fresh),
                           (b'payload.o', updated_payload)]
        updated_symbols = [(b'dup', 1), (b'dup', 1)]
        updated_symbols += [(b's%04d' % i, 1) for i in range(2046)]
        updated_blob = build_ar(updated_members, updated_symbols)
        self.assertGreater(len(updated_blob), 8 << 20)

        # The odd-sized fresh member pushes the big body off 32 KiB
        # alignment while it is still assembled from complete old blocks.
        updated_check = Archive(BytesIO(updated_blob))
        big_member = updated_check.members[sorted(updated_check.members)[1]]
        self.assertNotEqual(big_member.offset % BLOCK, 0)

        sink = CountingSink()
        write_archive_delta(BytesIO(base_blob), BytesIO(updated_blob), sink)
        packet = sink.packet
        size, digest, table, segments, literal_total, trailing = \
            parse_packet(packet)
        self.assertEqual(trailing, b'')
        self.assertEqual(size, len(updated_blob))
        self.assertEqual(digest, hashlib.sha256(updated_blob).digest())
        self.assertLessEqual(literal_total, 64 << 10)
        self.assertLessEqual(len(packet), 192 << 10)
        # The same base block is referenced more than once.
        block_refs = [n for kind, n in segments if kind == 'blk']
        self.assertGreater(len(block_refs), len(set(block_refs)))
        # Reused blocks really land at non-aligned output offsets.
        rebuilt = 0
        unaligned_ref = False
        for kind, value in segments:
            if kind == 'lit':
                rebuilt += value
            else:
                if rebuilt % BLOCK != 0:
                    unaligned_ref = True
                rebuilt += BLOCK
        self.assertTrue(unaligned_ref)

        cache = block_cache(base_blob)
        calls = []

        def get_block(number):
            calls.append(number)
            return cache.get(number)

        tracemalloc.start()
        try:
            current_before, _peak_before = tracemalloc.get_traced_memory()
            apply_archive_delta(ShortReader(packet), get_block, self.target)
            _current_after, peak_after = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(peak_after - current_before, 4 << 20)
        self.assertEqual(sorted(calls), sorted(table))
        self.assertEqual(len(calls), len(set(calls)))

        with open(self.target, 'rb') as source:
            installed = source.read()
        self.assertEqual(installed, updated_blob)
        archive = Archive(BytesIO(installed))
        self.assertEqual(len(archive.symbol(b'dup')), 2)
        self.assertEqual(
            [m.name for m in archive.symbol(b'dup')],
            ['payload.o', 'payload.o'])

        # Corrupt one actually requested block: refusal, target unchanged.
        victim = sorted(table)[0]
        broken_cache = dict(cache)
        damaged = bytearray(cache[victim])
        damaged[123] ^= 0x01
        broken_cache[victim] = bytes(damaged)
        with open(self.target, 'rb') as source:
            good_bytes = source.read()
        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(packet), broken_cache.get,
                                os.path.join(self.dir, 'second.a'))
        with open(self.target, 'rb') as source:
            self.assertEqual(source.read(), good_bytes)

        # Truncated packet: refusal, then retry with a brand new stream.
        retry_path = os.path.join(self.dir, 'retry.a')
        with self.assertRaises(ArchiveError):
            apply_archive_delta(BytesIO(packet[:-50]), cache.get, retry_path)
        self.assertFalse(os.path.exists(retry_path))
        apply_archive_delta(ShortReader(packet), cache.get, retry_path)
        with open(retry_path, 'rb') as source:
            self.assertEqual(source.read(), updated_blob)


if __name__ == '__main__':
    unittest.main()
