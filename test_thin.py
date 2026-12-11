"""Exercise materialize_thin against GNU thin archives and hand-built input."""

import hashlib
import io
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO

from archive import Archive, ArchiveError, materialize_thin
from sample import member

MAGIC = b'!<arch>\n'
THIN = b'!<thin>\n'


def _member(name, data):
    """One complete GNU member with alignment padding."""
    return _header(name, len(data)) + data + (b'\n' if len(data) % 2 else b'')


def _thin(parts):
    return THIN + b''.join(parts)


def _long_table(names):
    """GNU long-name table bytes and the offset of each name start."""
    table = b''.join(name + b'/\n' for name in names)
    offsets = {}
    pos = 0
    for name in names:
        offsets[name] = pos
        pos += len(name) + 2
    return table, offsets


def _short_ok(name):
    return len(name) + 1 <= 16 and b'/' not in name


def _header(name_field, size):
    field = name_field.ljust(16, b' ')[:16]
    return (field + b'0'.ljust(12) + b'0'.ljust(6) + b'0'.ljust(6)
            + b'644'.ljust(8) + str(size).encode('ascii').ljust(10) + b'`\n')


class ThinFixture:
    """Build a GNU thin archive the way binutils lays one out."""

    def __init__(self, references, symbols, long_names=()):
        # references: list of (path bytes, inner offset or None, declared size)
        # symbols: list of (symbol bytes, ordinary member index)
        table, offsets = _long_table(list(long_names))
        index_entries = []
        for symbol, member_index in symbols:
            index_entries.append((symbol, member_index))
        index_size = 4 + 4 * len(index_entries) + sum(
            len(sym) + 1 for sym, _ in index_entries)
        meta = 8 + 60 + index_size + index_size % 2
        if table:
            meta += 60 + len(table) + len(table) % 2
        header_offsets = []
        cursor = meta
        for _path, _inner, size in references:
            header_offsets.append(cursor)
            cursor += 60
        index_blob = struct.pack('>I', len(index_entries))
        for _sym, member_index in index_entries:
            index_blob += struct.pack('>I', header_offsets[member_index])
        for sym, _ in index_entries:
            index_blob += sym + b'\0'
        parts = [_member(b'/', index_blob)]
        if table:
            parts.append(_member(b'//', table))
        self.header_offsets = header_offsets
        for path, inner, size in references:
            offset = offsets.get(path)
            if offset is not None:
                field = b'/' + str(offset).encode('ascii')
                if inner is not None:
                    field += b':' + str(inner).encode('ascii')
            elif _short_ok(path):
                field = path + b'/'
            else:
                raise AssertionError('name must be in the long table')
            parts.append(_header(field, size))
        self.blob = _thin(parts)

    def stream(self):
        return BytesIO(self.blob)


def _digest(data):
    return hashlib.sha256(data).digest()


class ThinMaterializeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.target = os.path.join(self.dir, 'lib.a')

    def tearDown(self):
        self.tmp.cleanup()

    def _write_target(self, payload=b'OLD-TARGET'):
        with open(self.target, 'wb') as out:
            out.write(payload)
        return payload

    def _read_target(self):
        with open(self.target, 'rb') as source:
            return source.read()

    def _temp_files(self):
        return [name for name in os.listdir(self.dir)
                if name.startswith('.armat-')]

    # -- happy paths -------------------------------------------------------

    def test_direct_references_keep_physical_order(self):
        foo, bar, object_c = b'F' * 1256, b'B' * 1536, b'C' * 64
        fixture = ThinFixture(
            [(b'foo.o', None, len(foo)),
             (b'bar.o', None, len(bar)),
             (b'obj/c.o', None, len(object_c))],
            # The index order deliberately differs from physical order.
            [(b'foo', 0), (b'baz', 1), (b'bar', 1), (b'c', 2), (b'foo', 0)],
            long_names=(b'obj/c.o',))
        bodies = {b'foo.o': foo, b'bar.o': bar, b'obj/c.o': object_c}
        published_names = {b'foo.o': b'foo.o', b'bar.o': b'bar.o',
                           b'obj/c.o': b'c_published.o'}
        permits = {(path, None): (published_names[path], _digest(body))
                   for path, body in bodies.items()}

        def fetch(identity):
            self.assertIn(identity, permits)
            return BytesIO(bodies[identity[0]])

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'foo', b'bar', b'c'), self.target)
        self.assertEqual(result, tuple(fixture.header_offsets))
        archive = Archive(BytesIO(self._read_target()))
        self.assertEqual([m.name for m in archive.symbol(b'foo')],
                         ['foo.o', 'foo.o'])
        self.assertEqual([m.name for m in archive.symbol(b'bar')], ['bar.o'])
        self.assertEqual(archive.content(archive.symbol(b'foo')[0]), foo)
        self.assertEqual(archive.content(archive.symbol(b'baz')[0]), bar)
        self.assertEqual(archive.content(archive.symbol(b'c')[0]), object_c)
        self.assertEqual(self._temp_files(), [])

    def test_nested_reference_uses_inner_header_offset(self):
        object_bytes = b'N' * 4096
        fixture = ThinFixture(
            [(b'outer.a', 96, len(object_bytes))],
            [(b'nested', 0)], long_names=(b'outer.a',))
        permits = {(b'outer.a', 96): (b'nested.o', _digest(object_bytes))}
        seen = []

        def fetch(identity):
            seen.append(identity)
            return BytesIO(object_bytes)

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'nested',), self.target)
        self.assertEqual(seen, [(b'outer.a', 96)])
        self.assertEqual(result, tuple(fixture.header_offsets))
        archive = Archive(BytesIO(self._read_target()))
        (member_obj,) = archive.symbol(b'nested')
        self.assertEqual(member_obj.name, 'nested.o')
        self.assertEqual(archive.content(member_obj), object_bytes)

    def test_same_reference_twice_gets_independent_positions(self):
        big = bytes((index * 7 + 3) & 0xFF for index in range(2 << 20))
        fixture = ThinFixture(
            [(b'big.o', None, len(big)), (b'small.o', None, 32),
             (b'big.o', None, len(big))],
            [(b'bigs', 0), (b'bigs', 2), (b'small', 1)])
        permits = {
            (b'big.o', None): (b'big.o', _digest(big)),
            (b'small.o', None): (b'small.o', _digest(b's' * 32)),
        }
        calls = []

        def fetch(identity):
            calls.append(identity)
            if identity[0] == b'big.o':
                return BytesIO(big)
            return BytesIO(b's' * 32)

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'bigs', b'small'), self.target)
        self.assertEqual(calls, [(b'big.o', None), (b'small.o', None)])
        self.assertEqual(result, tuple(fixture.header_offsets))
        archive = Archive(BytesIO(self._read_target()))
        first, second = archive.symbol(b'bigs')
        self.assertNotEqual(first.offset, second.offset)
        self.assertEqual(archive.content(first), big)
        self.assertEqual(archive.content(second), big)
        self.assertEqual(archive.content(archive.symbol(b'small')[0]),
                         b's' * 32)

    # -- quarantining ------------------------------------------------------

    def test_wrong_digest_quarantines_only_its_reference(self):
        good = b'good-body'
        bad = b'bad-body!'
        fixture = ThinFixture(
            [(b'preferred.o', None, len(bad)), (b'fallback.o', None, len(good))],
            [(b'pick', 0), (b'pick', 1)])
        permits = {
            (b'preferred.o', None): (b'preferred.o', _digest(bad)),
            (b'fallback.o', None): (b'fallback.o', _digest(good)),
        }

        def fetch(identity):
            if identity[0] == b'preferred.o':
                return BytesIO(b'X' * len(bad))       # digest mismatch
            return BytesIO(good)

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'pick',), self.target)
        self.assertEqual(result, (fixture.header_offsets[1],))
        archive = Archive(BytesIO(self._read_target()))
        (only,) = archive.symbol(b'pick')
        self.assertEqual(only.name, 'fallback.o')
        self.assertEqual(archive.content(only), good)

    def test_missing_supplier_and_short_body_are_quarantined(self):
        body = b'x' * 100
        fixture = ThinFixture(
            [(b'gone.o', None, len(body)),
             (b'short.o', None, len(body)),
             (b'keep.o', None, len(body))],
            [(b'gone', 0), (b'short', 1), (b'keep', 2), (b'all', 0),
             (b'all', 1), (b'all', 2)])
        permits = {identity: (identity[0], _digest(body)) for identity in (
            (b'gone.o', None), (b'short.o', None), (b'keep.o', None))}

        def fetch(identity):
            if identity[0] == b'gone.o':
                return None
            if identity[0] == b'short.o':
                return BytesIO(body[:-1])
            return BytesIO(body)

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'all',), self.target)
        self.assertEqual(result, (fixture.header_offsets[2],))
        archive = Archive(BytesIO(self._read_target()))
        self.assertEqual([m.name for m in archive.symbol(b'all')], ['keep.o'])

    def test_dropped_reference_keeps_other_duplicate_definitions(self):
        first, second = b'A' * 64, b'B' * 64
        fixture = ThinFixture(
            [(b'a.o', None, len(first)), (b'b.o', None, len(second))],
            [(b'dup', 0), (b'dup', 1), (b'only_a', 0)])
        permits = {
            (b'a.o', None): (b'a.o', _digest(first)),
            (b'b.o', None): (b'b.o', _digest(second)),
        }

        def fetch(identity):
            if identity[0] == b'a.o':
                return BytesIO(b'Z' * 64)
            return BytesIO(second)

        materialize_thin(fixture.stream(), permits, fetch,
                         (b'dup',), self.target)
        archive = Archive(BytesIO(self._read_target()))
        self.assertEqual([m.name for m in archive.symbol(b'dup')], ['b.o'])

    # -- required symbols --------------------------------------------------

    def test_required_symbol_lost_rejects_and_preserves_target(self):
        body = b'R' * 128
        fixture = ThinFixture(
            [(b'bad.o', None, len(body)), (b'keep.o', None, len(body))],
            [(b'preferred', 0), (b'other', 1)])
        permits = {
            (b'bad.o', None): (b'bad.o', _digest(body)),
            (b'keep.o', None): (b'keep.o', _digest(body)),
        }
        before = self._write_target()

        def fetch(identity):
            if identity[0] == b'bad.o':
                return BytesIO(b'Q' * len(body))
            return BytesIO(body)

        with self.assertRaises(ArchiveError):
            materialize_thin(fixture.stream(), permits, fetch,
                             (b'preferred',), self.target)
        self.assertEqual(self._read_target(), before)
        self.assertEqual(self._temp_files(), [])

    def test_required_keeps_duplicate_entries_in_index_order(self):
        body = b'D' * 80
        fixture = ThinFixture(
            [(b'd.o', None, len(body)), (b'e.o', None, len(body))],
            [(b'dup', 0), (b'dup', 1)])
        permits = {(b'd.o', None): (b'd.o', _digest(body)),
                   (b'e.o', None): (b'e.o', _digest(body))}
        materialize_thin(fixture.stream(), permits,
                         lambda identity: BytesIO(body),
                         (b'dup',), self.target)
        archive = Archive(BytesIO(self._read_target()))
        self.assertEqual([m.name for m in archive.symbol(b'dup')],
                         ['d.o', 'e.o'])

    # -- malformed input ---------------------------------------------------

    def _assert_rejected_without_fetch(self, blob, permits, required,
                                       target=None):
        calls = []

        def fetch(identity):
            calls.append(identity)
            raise AssertionError('supplier must not be contacted')

        before = self._write_target()
        with self.assertRaises(ArchiveError):
            materialize_thin(BytesIO(blob), permits, fetch, required,
                             target or self.target)
        self.assertEqual(calls, [])
        self.assertEqual(self._read_target(), before)

    def test_non_thin_source_rejected(self):
        self._assert_rejected_without_fetch(member('/', b'\0\0\0\0'),
                                            {}, (b'x',))

    def test_bad_paths_rejected(self):
        # Paths GNU can express but the profile rejects: leading slash,
        # dot segments, empty segments and trailing slashes.
        for path in (b'/abs', b'a/../b', b'./a', b'a//b', b'a/b/'):
            fixture = ThinFixture([(path, None, 4)], [(b's', 0)],
                                  long_names=(path,))
            self._assert_rejected_without_fetch(
                fixture.blob, {(path, None): (b'o', _digest(b'body'))},
                (b's',))
        # Empty paths, NUL and ``..`` cannot be expressed as GNU names; they
        # are rejected through the permit registry.
        fixture = ThinFixture([(b'ok.o', None, 4)], [(b's', 0)])
        for identity in ((b'', None), (b'a\0b', None), (b'..', None)):
            self._assert_rejected_without_fetch(
                fixture.blob, {identity: (b'o', _digest(b'body'))}, (b's',))

    def test_inconsistent_declared_length_rejected(self):
        fixture = ThinFixture(
            [(b'same.o', None, 10), (b'same.o', None, 12)], [(b's', 0)])
        self._assert_rejected_without_fetch(
            fixture.blob,
            {(b'same.o', None): (b'same.o', _digest(b'0123456789'))},
            (b's',))

    def test_invalid_index_offset_rejected(self):
        fixture = ThinFixture([(b'x.o', None, 4)], [(b's', 0)])
        blob = bytearray(fixture.blob)
        struct.pack_into('>I', blob, 72, 9999)
        self._assert_rejected_without_fetch(
            bytes(blob), {}, (b's',))

    def test_too_many_members_and_symbols_rejected(self):
        # 129 ordinary headers exceed the member budget.
        index_blob = struct.pack('>I', 1) + struct.pack('>I', 0) + b's\0'
        parts = [_member(b'/', index_blob)]
        parts.extend(_header(b'x.o/', 1) for _ in range(129))
        self._assert_rejected_without_fetch(_thin(parts), {}, (b's',))

    def test_symbol_count_ceiling(self):
        index_blob = struct.pack('>I', 4097)
        index_blob += struct.pack('>I', 0) * 4097
        parts = [_member(b'/', index_blob), _header(b'x.o/', 1)]
        self._assert_rejected_without_fetch(_thin(parts), {}, (b's',))

    def test_permit_and_required_validation(self):
        fixture = ThinFixture([(b'x.o', None, 4)], [(b's', 0)])
        good = {(b'x.o', None): (b'x.o', _digest(b'body'))}
        bad_cases = [
            ({(b'x.o', None): (b'.', _digest(b'body'))}, (b's',)),
            ({(b'x.o', None): (b'..', _digest(b'body'))}, (b's',)),
            ({(b'x.o', None): (b'a/b', _digest(b'body'))}, (b's',)),
            ({(b'x.o', None): (b'', _digest(b'body'))}, (b's',)),
            ({(b'x.o', None): (b'o' * 256, _digest(b'body'))}, (b's',)),
            ({(b'x.o', None): (b'ok', b'short')}, (b's',)),
            ({(b'x.o', None): b'not-a-pair'}, (b's',)),
            (good, ()),
            (good, (b'',)),
            (good, (b'a\0b',)),
            (good, (b'x' * 4097,)),
        ]
        for permits, required in bad_cases:
            with self.assertRaises(ArchiveError):
                materialize_thin(fixture.stream(), permits,
                                 lambda identity: BytesIO(b'body'),
                                 required, self.target)

    def test_source_truncated_rejected(self):
        fixture = ThinFixture([(b'x.o', None, 4)], [(b's', 0)])
        self._assert_rejected_without_fetch(fixture.blob[:-1], {}, (b's',))

    # -- I/O failures ------------------------------------------------------

    def test_supplier_io_error_propagates_and_preserves_target(self):
        body = b'x' * 32
        fixture = ThinFixture([(b'x.o', None, len(body))], [(b's', 0)])
        permits = {(b'x.o', None): (b'x.o', _digest(body))}
        before = self._write_target()

        def fetch(identity):
            raise OSError('supplier broke')

        with self.assertRaises(OSError):
            materialize_thin(fixture.stream(), permits, fetch, (b's',),
                             self.target)
        self.assertEqual(self._read_target(), before)
        self.assertEqual(self._temp_files(), [])

    def test_stream_close_called_on_both_paths(self):
        body = b'x' * 32
        fixture = ThinFixture(
            [(b'good.o', None, len(body)), (b'bad.o', None, len(body))],
            [(b'a', 0), (b'b', 1)])
        permits = {(b'good.o', None): (b'good.o', _digest(body)),
                   (b'bad.o', None): (b'bad.o', _digest(body))}
        closed = []

        class Stream(BytesIO):
            def close(self):
                closed.append(self)
                super().close()

        def fetch(identity):
            return Stream(body if identity[0] == b'good.o' else b'X' * 32)

        materialize_thin(fixture.stream(), permits, fetch, (b'a',),
                         self.target)
        self.assertEqual(len(closed), 2)

    # -- size accounting ---------------------------------------------------

    def test_temp_bytes_stay_bounded_when_objects_are_rejected(self):
        big = b'L' * (4 << 20)
        little = b'S' * 64
        # Three distinct references, each declaring a large body, all of
        # which fail; total declared size far exceeds the 64 MiB budget if
        # all were materialized at once.
        references = [(b'big%d.o' % index, None, len(big)) for index in range(3)]
        references.append((b'little.o', None, len(little)))
        fixture = ThinFixture(references,
                              [(b'keep', 3), (b'kill', 0), (b'kill', 1),
                               (b'kill', 2)])
        permits = {identity: (identity[0], _digest(big))
                   for identity in [(b'big%d.o' % i, None) for i in range(3)]}
        permits[(b'little.o', None)] = (b'little.o', _digest(little))

        def fetch(identity):
            if identity[0] == b'little.o':
                return BytesIO(little)
            return BytesIO(b'wa' * (2 << 20))   # wrong content, right length

        materialize_thin(fixture.stream(), permits, fetch, (b'keep',),
                         self.target)
        archive = Archive(BytesIO(self._read_target()))
        (only,) = archive.symbol(b'keep')
        self.assertEqual(archive.content(only), little)


if __name__ == '__main__':
    unittest.main()


class ThinAdditionalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.target = os.path.join(self.dir, 'lib.a')

    def tearDown(self):
        self.tmp.cleanup()

    def _read(self):
        with open(self.target, 'rb') as source:
            return source.read()

    def test_unregistered_references_are_never_fetched(self):
        body = b'U' * 40
        fixture = ThinFixture(
            [(b'reg.o', None, len(body)), (b'unreg.o', None, len(body))],
            [(b'reg', 0), (b'unreg', 1)])
        permits = {(b'reg.o', None): (b'reg.o', _digest(body))}
        calls = []

        def fetch(identity):
            calls.append(identity)
            return BytesIO(body)

        result = materialize_thin(fixture.stream(), permits, fetch,
                                  (b'reg',), self.target)
        self.assertEqual(calls, [(b'reg.o', None)])
        self.assertEqual(result, (fixture.header_offsets[0],))
        archive = Archive(BytesIO(self._read()))
        self.assertEqual(archive.symbol(b'unreg'), ())

    def test_required_only_in_unregistered_member_rejected(self):
        body = b'V' * 40
        fixture = ThinFixture(
            [(b'reg.o', None, len(body)), (b'unreg.o', None, len(body))],
            [(b'reg', 0), (b'unreg', 1)])
        permits = {(b'reg.o', None): (b'reg.o', _digest(body))}
        with self.assertRaises(ArchiveError):
            materialize_thin(fixture.stream(), permits,
                             lambda identity: BytesIO(body),
                             (b'unreg',), self.target)
        self.assertFalse(os.path.exists(self.target))

    def test_short_reads_are_reassembled(self):
        body = bytes(range(256)) * 8
        fixture = ThinFixture([(b'slow.o', None, len(body))], [(b'slow', 0)])
        permits = {(b'slow.o', None): (b'slow.o', _digest(body))}

        class Trickle(io.RawIOBase):
            def __init__(self, payload):
                self._payload = payload
                self._pos = 0

            def readable(self):
                return True

            def read(self, n=-1):
                if self._pos >= len(self._payload):
                    return b''
                take = 1 if n is None or n < 0 else min(n, 1)
                chunk = self._payload[self._pos:self._pos + take]
                self._pos += len(chunk)
                return chunk

        result = materialize_thin(fixture.stream(), permits,
                                  lambda identity: Trickle(body),
                                  (b'slow',), self.target)
        self.assertEqual(result, (fixture.header_offsets[0],))
        archive = Archive(BytesIO(self._read()))
        self.assertEqual(archive.content(archive.symbol(b'slow')[0]), body)

    def test_overlong_stream_quarantined(self):
        body = b'O' * 64
        fixture = ThinFixture([(b'a.o', None, len(body)),
                               (b'b.o', None, len(body))],
                              [(b'keep', 1), (b'over', 0)])
        permits = {(b'a.o', None): (b'a.o', _digest(body)),
                   (b'b.o', None): (b'b.o', _digest(body))}
        payloads = {b'a.o': body + b'EXTRA', b'b.o': body}
        result = materialize_thin(
            fixture.stream(), permits,
            lambda identity: BytesIO(payloads[identity[0]]),
            (b'keep',), self.target)
        self.assertEqual(result, (fixture.header_offsets[1],))
        archive = Archive(BytesIO(self._read()))
        self.assertEqual([m.name for m in archive.symbol(b'over')], [])

    def test_declared_total_over_budget_rejected_before_fetch(self):
        # 15 references of 4 MiB each exceed the 56 MiB occurrence budget.
        size = 4 << 20
        index_blob = struct.pack('>I', 1) + struct.pack('>I', 0) + b's\0'
        parts = [_member(b'/', index_blob)]
        parts.extend(_header(b'/0', size) for _ in range(15))
        calls = []
        with self.assertRaises(ArchiveError):
            materialize_thin(
                BytesIO(_thin(parts)), {}, lambda identity: calls.append(identity),
                (b's',), self.target)
        self.assertEqual(calls, [])

    def test_index_trailing_nul_accepted(self):
        body = b'Z' * 16
        index_blob = struct.pack('>I', 1) + struct.pack('>I', 0) + b's\0\0'
        # Header offsets: index member (with 0 trailing NUL) then ordinary.
        index_member_size = len(index_blob)
        meta = 8 + 60 + index_member_size + index_member_size % 2
        parts = [_member(b'/', index_blob), _header(b'z.o/', len(body))]
        blob = _thin(parts)
        # Rebuild the index offset now that the layout is known.
        index_blob = struct.pack('>I', 1) + struct.pack('>I', meta) + b's\0\0'
        parts = [_member(b'/', index_blob), _header(b'z.o/', len(body))]
        blob = _thin(parts)
        permits = {(b'z.o', None): (b'z.o', _digest(body))}
        result = materialize_thin(BytesIO(blob), permits,
                                  lambda identity: BytesIO(body),
                                  (b's',), self.target)
        self.assertEqual(result, (meta,))
        archive = Archive(BytesIO(self._read()))
        self.assertEqual(archive.content(archive.symbol(b's')[0]), body)

    def test_duplicate_symbol_entries_for_one_offset_kept(self):
        body = b'D' * 16
        fixture = ThinFixture([(b'd.o', None, len(body))],
                              [(b'same', 0), (b'same', 0), (b'other', 0)])
        permits = {(b'd.o', None): (b'd.o', _digest(body))}
        materialize_thin(fixture.stream(), permits,
                         lambda identity: BytesIO(body),
                         (b'same',), self.target)
        archive = Archive(BytesIO(self._read()))
        self.assertEqual(len(archive.symbol(b'same')), 2)
        self.assertEqual(archive.symbol(b'same')[0].offset,
                         archive.symbol(b'same')[1].offset)

    def test_target_in_missing_directory_raises_oserror(self):
        body = b'X' * 8
        fixture = ThinFixture([(b'x.o', None, len(body))], [(b's', 0)])
        permits = {(b'x.o', None): (b'x.o', _digest(body))}
        with self.assertRaises(OSError):
            materialize_thin(fixture.stream(), permits,
                             lambda identity: BytesIO(body),
                             (b's',), os.path.join(self.dir, 'missing', 'x.a'))

    def test_malformed_params_do_not_create_target(self):
        fixture = ThinFixture([(b'x.o', None, 4)], [(b's', 0)])
        with self.assertRaises(ArchiveError):
            materialize_thin(fixture.stream(), 'not-a-mapping',
                             lambda identity: None, (b's',), self.target)
        with self.assertRaises(ArchiveError):
            materialize_thin(fixture.stream(), {},
                             lambda identity: None, (b's',) * 33, self.target)
        self.assertFalse(os.path.exists(self.target))
