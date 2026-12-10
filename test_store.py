"""Exercise ArchiveStore revisioned in-place publication."""

import os
import signal
import struct
import tempfile
import unittest
from io import BytesIO

from archive import (Archive, ArchiveBusy, ArchiveConflict, ArchiveError,
                     ArchiveStore)
from sample import member


def two_definition_archive():
    """A GNU archive where two same-named members are >= 20 MiB apart.

    Each member stays within the 4 MiB body limit, so the separation comes
    from ordinary padding members in between.
    """
    probe_size = 2 << 20
    first_data = b'F' * probe_size
    second_data = b'S' * probe_size
    pad_data = b'P' * (4 << 20)
    pad_count = 5  # 20 MiB of padding between the probe members
    tag = b'probe\0probe\0'
    titles = member('//', b'shared_name.o/\n')

    # The index size is fixed by the tag and symbol count, so one build with
    # placeholder offsets gives the exact metadata sizes.
    placeholder = member('/', struct.pack('>III', 2, 0, 0) + tag)
    first_header = 8 + len(placeholder) + len(titles)
    first_body = first_header + 60
    second_header = (first_body + probe_size + probe_size % 2
                     + pad_count * (60 + len(pad_data) + len(pad_data) % 2))
    index = member('/', struct.pack('>III', 2, first_header, second_header)
                   + tag)
    assert len(index) == len(placeholder)
    parts = [b'!<arch>\n', index, titles, member('/0', first_data)]
    parts.extend(member(f'pad{n}.o/', pad_data) for n in range(pad_count))
    parts.append(member('/0', second_data))
    blob = b''.join(parts)
    # Sanity: the second body really is at least 20 MiB beyond the first.
    assert second_header + 60 - first_body >= 20 << 20
    return blob


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.lib = os.path.join(self.dir, 'lib.a')
        self.raw = two_definition_archive()
        with open(self.lib, 'wb') as out:
            out.write(self.raw)
        self.link = os.path.join(self.dir, 'published.a')
        os.link(self.lib, self.link)
        self.ident = os.stat(self.link)

    def tearDown(self):
        self.tmp.cleanup()

    def _read_lib(self):
        with open(self.lib, 'rb') as source:
            return source.read()

    def _open(self):
        with open(self.link, 'rb') as source:
            data = source.read()
        archive = Archive(BytesIO(data))
        members = archive.symbol(b'probe')
        self.assertEqual(len(members), 2)
        return archive, members

    def test_revision_zero_and_symbol_identity(self):
        with ArchiveStore(self.lib) as store:
            self.assertEqual(store.revision, 0)
            captured = None
            with store.snapshot() as (revision, view):
                self.assertEqual(revision, 0)
                members = view.symbol(b'probe')
                self.assertEqual(len(members), 2)
                self.assertEqual(view.content(members[0]), self.raw[
                    members[0].offset:members[0].offset + members[0].size])
                captured = (view, members[0])
                with self.assertRaises(ArchiveBusy):
                    store.snapshot()
            # The lent view is spent once the snapshot closes.
            with self.assertRaises(ArchiveError):
                captured[0].content(captured[1])
            # A later snapshot is allowed again.
            with store.snapshot() as (revision, _view):
                self.assertEqual(revision, 0)

    def test_apply_and_old_revision_reads(self):
        with ArchiveStore(self.lib) as store:
            archive, members = self._open()
            first, second = members
            with store.snapshot() as (revision, view):
                old0 = view.content(first)
                old1 = view.content(second)
                edits = [
                    (first.offset, 0, b'first-change'),
                    (second.offset, second.size - 13, b'second-change'),
                ]
                self.assertEqual(store.apply(0, edits), 1)
                # A snapshot opened at revision 0 still serves the old bytes,
                # even though the on-disk file has already changed.
                self.assertEqual(view.content(first), old0)
                self.assertEqual(view.content(second), old1)
            # After the snapshot closes, a fresh snapshot sees the new bytes.
            with store.snapshot() as (revision, view):
                self.assertEqual(revision, 1)
                new0 = view.content(first)
                new1 = view.content(second)
                self.assertEqual(new0[:12], b'first-change')
                self.assertEqual(new1[-13:], b'second-change')
            # The hard link sees the same in-place update.
            link_archive, _ = self._open()
            self.assertEqual(link_archive.content(first)[:12], b'first-change')
            self.assertEqual(link_archive.content(second)[-13:], b'second-change')

    def test_conflict_and_busy(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first = members[0]
            with self.assertRaises(ArchiveConflict):
                store.apply(3, [(first.offset, 0, b'x')])
            with store.snapshot() as (revision, view):
                self.assertEqual(store.apply(0, [(first.offset, 0, b'y')]), 1)
                with self.assertRaises(ArchiveBusy):
                    store.apply(1, [(first.offset, 0, b'z')])
            # Closing the snapshot lets the previously rejected request through.
            self.assertEqual(store.apply(1, [(first.offset, 0, b'z')]), 2)

    def test_invalid_edits_leave_archive_untouched(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first = members[0]
            before = self._read_lib()
            cases = [
                [],  # empty
                [(first.offset, 0, b'')],  # empty payload
                [(first.offset, first.size, b'x')],  # start at end
                [(first.offset, first.size - 1, b'xy')],  # overruns
                [(first.offset - 1, 0, b'x')],  # bad identity
                [(first.offset, 1, b'x'), (first.offset, 0, b'yy')],  # overlap
                [(first.offset, 0, b'x')] * 33,  # too many
                [('a', 0, b'x')],
                [(first.offset, 0, 'text')],
            ]
            for edits in cases:
                with self.assertRaises(ArchiveError):
                    store.apply(0, edits)
                self.assertEqual(store.revision, 0)
            self.assertEqual(self._read_lib(), before)

    def test_only_requested_ranges_change(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first, second = members
            before = self._read_lib()
            edits = [(first.offset, 100, b'EDIT-A'),
                     (second.offset, 200, b'EDIT-B')]
            store.apply(0, edits)
            after = self._read_lib()
            self.assertEqual(len(after), len(before))
            changed = [i for i in range(len(before)) if before[i] != after[i]]
            expected = set()
            for body, inner, payload in edits:
                expected.update(range(body + inner, body + inner + len(payload)))
            self.assertEqual(set(changed), expected)
            self.assertEqual(after[first.offset + 100:first.offset + 106], b'EDIT-A')
            self.assertEqual(after[second.offset + 200:second.offset + 206], b'EDIT-B')

    def test_overrun_after_successful_revision_is_inert(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first = members[0]
            store.apply(0, [(first.offset, 0, b'ok')])
            before = self._read_lib()
            with self.assertRaises(ArchiveError):
                store.apply(1, [(first.offset, first.size - 1, b'overflow')])
            self.assertEqual(store.revision, 1)
            self.assertEqual(self._read_lib(), before)

    def test_adjacent_ranges_are_allowed(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first = members[0]
            self.assertEqual(
                store.apply(0, [(first.offset, 0, b'ab'),
                                (first.offset, 2, b'cd')]), 1)
            link_archive, _ = self._open()
            self.assertEqual(link_archive.content(first)[:4], b'abcd')

    def test_inode_and_length_preserved(self):
        with ArchiveStore(self.lib) as store:
            _, members = self._open()
            first = members[0]
            store.apply(0, [(first.offset, 0, b'change')])
        after = os.stat(self.link)
        self.assertEqual(after.st_ino, self.ident.st_ino)
        self.assertEqual(after.st_size, self.ident.st_size)

    def _aux_bytes(self):
        total = 0
        seen = set()
        for name in os.listdir(self.dir):
            path = os.path.join(self.dir, name)
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            st = os.stat(path)
            if st.st_ino in seen or st.st_ino == self.ident.st_ino:
                continue
            seen.add(st.st_ino)
            total += st.st_size
        return total

    def test_auxiliary_files_bounded(self):
        with ArchiveStore(self.lib) as store:
            archive, members = self._open()
            first, second = members
            sample = b'x' * 8192
            edits = ([(first.offset, i * 8192, sample) for i in range(16)]
                     + [(second.offset, i * 8192, sample) for i in range(16)])
            peak = {'bytes': 0}
            real = ArchiveStore._pwrite_all
            case = self

            def measure(self, start, payload):
                peak['bytes'] = max(peak['bytes'], case._aux_bytes())
                real(self, start, payload)

            ArchiveStore._pwrite_all = measure
            try:
                store.apply(0, edits)  # 32 ranges, 256 KiB total
            finally:
                ArchiveStore._pwrite_all = real
        self.assertLessEqual(peak['bytes'], 2 << 20)
        self.assertLessEqual(self._aux_bytes(), 2 << 20)

    def test_pause_midway_snapshot_serves_old_bytes(self):
        """Halt the publisher after the first body byte moves.

        At that instant the first member is new while the second is still old.
        An open revision-0 snapshot must return both original payloads.
        """
        with ArchiveStore(self.lib) as store:
            archive, members = self._open()
            first, second = members
            with store.snapshot() as (revision, view):
                old0 = view.content(first)
                old1 = view.content(second)

            real = ArchiveStore._pwrite_all
            seen = []
            case = self

            def pause(self, start, payload):
                real(self, start, payload)
                seen.append(start)
                if len(seen) == 1:
                    # Simulate a stall after the first edit, before the second.
                    with store.snapshot() as (rev, mid):
                        case.assertEqual(rev, 0)
                        case.assertEqual(mid.content(first), old0)
                        case.assertEqual(mid.content(second), old1)

            ArchiveStore._pwrite_all = pause
            try:
                self.assertEqual(store.apply(0, [
                    (first.offset, 0, b'PAUSED--'),
                    (second.offset, second.size - 8, b'--PAUSED'),
                ]), 1)
            finally:
                ArchiveStore._pwrite_all = real
            archive, members = self._open()
            self.assertEqual(archive.content(members[0])[:8], b'PAUSED--')
            self.assertEqual(archive.content(members[1])[-8:], b'--PAUSED')

    # Injected into the child so a real SIGKILL lands after the first edit.
    _KILL_CHILD = r'''
import os, signal, sys
sys.path.insert(0, sys.argv[2])
from archive import ArchiveStore, Archive
lib = sys.argv[1]
store = ArchiveStore(lib)
with open(lib, 'rb') as source:
    archive = Archive(source)
first, second = archive.symbol(b'probe')
real = ArchiveStore._pwrite_all
state = {'n': 0}
def dying(self, start, payload):
    real(self, start, payload)
    state['n'] += 1
    if state['n'] >= 1:
        os.kill(os.getpid(), signal.SIGKILL)
ArchiveStore._pwrite_all = dying
store.apply(0, [(first.offset, 0, b'NEW-ONE'),
                (second.offset, second.size - 7, b'NEW-TWO')])
os._exit(0)  # pragma: no cover - the kill always wins
'''

    def test_real_process_kill_recovers_consistently(self):
        """SIGKILL mid-publication: reopen yields revision 0 or 1, fully."""
        import subprocess
        import sys
        elsewhere = tempfile.mkdtemp(dir=self.dir, prefix='runner-')
        script = os.path.join(elsewhere, 'kill_publish.py')
        with open(script, 'w', encoding='ascii') as out:
            out.write(self._KILL_CHILD)
        project = os.path.dirname(os.path.abspath(__file__))
        result = subprocess.run(
            [sys.executable, '-B', script, self.lib, project],
            cwd=elsewhere)
        self.assertEqual(result.returncode, -signal.SIGKILL)
        with ArchiveStore(self.lib) as store:
            revision = store.revision
            self.assertIn(revision, (0, 1))
            archive, members = self._open()
            first, second = members
            head = archive.content(first)[:7]
            tail = archive.content(second)[-7:]
            if revision == 0:
                self.assertNotEqual(head, b'NEW-ONE')
                self.assertNotEqual(tail, b'NEW-TWO')
            else:
                self.assertEqual(head, b'NEW-ONE')
                self.assertEqual(tail, b'NEW-TWO')
            self.assertEqual(store.apply(
                revision, [(first.offset, 0, b'FRESH!!')]), revision + 1)


if __name__ == '__main__':
    unittest.main()
