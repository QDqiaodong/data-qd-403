"""Resolve symbol members in the 32-bit GNU ar index format."""

import base64
import hashlib
import json
import os
import stat
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from struct import iter_unpack, pack, unpack_from

MAGIC = b'!<arch>\n'

# Profile limits shared by reading and building.
MAX_ARCHIVE = 64 << 20
MAX_MEMBER_BODY = 4 << 20
MAX_METADATA = 1 << 20
MAX_INDEX_SYMBOLS = 65536
MAX_HEADERS = 8192

# Build profile limits.
BUILD_MAX_OBJECTS = 16
BUILD_MAX_ROOTS = 16
BUILD_MAX_ENTRIES = 256
BUILD_MAX_TOTAL_BODY = 48 << 20
BUILD_MAX_NAMES = 256 << 10
MAX_SYMBOL = 4096
_IO_CHUNK = 1 << 16


class ArchiveError(ValueError):
    pass


class ArchiveNeedsBlocks(ArchiveError):
    """A recovery read still needs one or more unconfirmed blocks."""

    def __init__(self, blocks):
        self.blocks = tuple(blocks)
        super().__init__(
            'archive recovery needs blocks: %s' % (self.blocks,))


@dataclass(frozen=True)
class Member:
    name: str
    offset: int
    size: int


class Archive:
    def __init__(self, source):
        self.source = source
        self.end = source.seek(0, 2)
        if self.end > MAX_ARCHIVE or self.read(0, 8) != MAGIC:
            raise ArchiveError('expected bounded regular ar archive')
        titles = None
        index = None
        entries = {}
        pos = 8
        for _ in range(MAX_HEADERS):
            if pos == self.end:
                break
            header = self.read(pos, 60)
            size_field = header[48:58].strip()
            if header[58:] != b'`\n' or not size_field.isdigit():
                raise ArchiveError('invalid member header')
            size = int(size_field)
            body = pos + 60
            following = body + size + size % 2
            if following > self.end:
                raise ArchiveError('truncated ar member')
            if size % 2 and self.read(body + size, 1) != b'\n':
                raise ArchiveError('invalid ar alignment byte')
            name = header[:16].rstrip(b' ')
            if name in (b'/', b'//'):
                if size > MAX_METADATA or (name == b'/' and index is not None) or (name == b'//' and titles is not None):
                    raise ArchiveError('duplicate or excessive metadata')
                data = self.read(body, size)
                if name == b'/':
                    index = data
                else:
                    titles = data
            elif ((name.endswith(b'/') and not name.startswith(b'/'))
                  or (name.startswith(b'/') and name[1:].isdigit())):
                entries[pos] = (name, body, size)
            else:
                raise ArchiveError('unsupported ar member identifier')
            pos = following
        if pos != self.end or index is None:
            raise ArchiveError('missing symbol index or member budget exceeded')
        self.members = {}
        known_names = self.long_names(titles or b'')
        for offset, (name, body, size) in entries.items():
            if name.startswith(b'/'):
                absolute = int(name[1:])
                if absolute not in known_names:
                    raise ArchiveError('long-name reference is not a name start')
                name = known_names[absolute]
            else:
                name = name[:-1]
            self.members[offset] = Member(name.decode('ascii', errors='surrogateescape'), body, size)
        self.index = self.symbols(index)

    @staticmethod
    def long_names(titles):
        result = {}
        pos = 0
        while pos < len(titles):
            if pos == len(titles) - 1 and titles[pos] == 10:
                break
            end = titles.find(b'/\n', pos)
            if end <= pos:
                raise ArchiveError('invalid GNU long-name table')
            result[pos] = titles[pos:end]
            pos = end + 2
        return result

    def read(self, pos, size):
        self.source.seek(pos)
        payload = self.source.read(size)
        if len(payload) != size:
            raise ArchiveError('truncated ar archive')
        return payload

    def symbols(self, index):
        if len(index) < 4:
            raise ArchiveError('short ar symbol table')
        count, = unpack_from('>I', index, 0)
        start = 4 + count * 4
        if count > MAX_INDEX_SYMBOLS or start > len(index):
            raise ArchiveError('symbol offset table exceeds index')
        result = {}
        pos = start
        for offset, in iter_unpack('>I', index[4:start]):
            end = index.find(b'\0', pos)
            if end <= pos or offset not in self.members:
                raise ArchiveError('invalid symbol or member header offset')
            result.setdefault(index[pos:end], []).append(self.members[offset])
            pos = end + 1
        # GNU ar permits trailing NUL padding (zero or more bytes) here.
        if index[pos:].count(0) != len(index) - pos:
            raise ArchiveError('trailing symbol bytes')
        return result

    def symbol(self, name):
        return tuple(self.index.get(name, ()))

    def content(self, member):
        # A returned member bounds the caller's seek and read to the validated payload.
        if member.size > MAX_MEMBER_BODY or member not in self.members.values():
            raise ArchiveError('unknown or excessive member')
        return self.read(member.offset, member.size)


# ---------------------------------------------------------------------------
# In-place revisioned updates
# ---------------------------------------------------------------------------

STORE_MAX_EDITS = 32
STORE_MAX_EDIT_BYTES = 256 << 10
STORE_MAX_AUX_BYTES = 2 << 20
_STORE_VERSION = 1


class ArchiveConflict(ArchiveError):
    """The supplied revision is not the store's current revision."""


class ArchiveBusy(ArchiveError):
    """An open snapshot prevents the requested operation."""


class _Snapshot:
    """Context manager handing out one immutable-at-open revision."""

    def __init__(self, store, revision, view):
        self._store = store
        self.revision = revision
        self.view = view
        self._closed = False

    def __enter__(self):
        if self._closed:
            raise ArchiveError('archive snapshot is closed')
        return self.revision, self.view

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if not self._closed:
            self._closed = True
            self._store._release_snapshot(self)

    @property
    def closed(self):
        return self._closed


class _SnapshotView:
    """Archive-shaped reads frozen at the snapshot's revision."""

    def __init__(self, store, revision, snapshot):
        self._store = store
        self.revision = revision
        self._snapshot = snapshot

    def _require_live(self):
        self._store._require_open()
        if self._snapshot.closed:
            raise ArchiveError('archive snapshot is closed')

    def symbol(self, name):
        self._require_live()
        return self._store._archive.symbol(name)

    def content(self, member):
        self._require_live()
        store = self._store
        if member.size > MAX_MEMBER_BODY or member not in store._member_set:
            raise ArchiveError('unknown or excessive member')
        return store._read_at_revision(self.revision, member.offset, member.size)


class ArchiveStore:
    """Revise fixed-width member payloads in place, keeping old revisions readable.

    The archive file is never replaced, so its identity and length survive.
    Auxiliary state lives beside it as small regular files.
    """

    def __init__(self, path):
        self.path = os.fspath(path)
        directory = os.path.dirname(os.path.abspath(self.path)) or '.'
        self._directory = directory
        base = os.path.basename(self.path)
        self._revision_path = os.path.join(directory, f'.{base}.astore.rev')
        self._journal_path = os.path.join(directory, f'.{base}.astore.journal')
        self._lock_path = os.path.join(directory, f'.{base}.astore.lock')
        self._mutex = threading.Lock()
        self._apply_lock = threading.Lock()
        self._overlay = []          # (revision, start, old bytes)
        self._overlay_version = 0
        self._snapshot = None
        self._closed = False

        try:
            info = os.stat(self.path)
        except FileNotFoundError:
            raise
        if not stat.S_ISREG(info.st_mode):
            raise ArchiveError('expected a regular archive file')
        self._fd = os.open(self.path, os.O_RDWR | getattr(os, 'O_CLOEXEC', 0))
        self._lock_fd = None
        try:
            self._lock_fd = os.open(
                self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                import fcntl
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ArchiveBusy('archive store is already managed')
            except ImportError:  # pragma: no cover - non-POSIX fallback
                pass
            for stale in (self._journal_path + '.tmp',
                          self._revision_path + '.tmp'):
                try:
                    os.unlink(stale)
                except FileNotFoundError:
                    pass
            self._recover()
            size = os.fstat(self._fd).st_size
            if size > MAX_ARCHIVE:
                raise ArchiveError('expected bounded regular ar archive')
            with open(self.path, 'rb') as source:
                self._archive = Archive(source)
            self._member_set = frozenset(self._archive.members.values())
            self._members_by_body = {
                member.offset: member
                for member in self._archive.members.values()
            }
        except BaseException:
            self._close_fds()
            raise

    # -- lifecycle ---------------------------------------------------------

    def _close_fds(self):
        if getattr(self, '_fd', None) is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        if getattr(self, '_lock_fd', None) is not None:
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    def close(self):
        if not self._closed:
            self._closed = True
            snapshot = self._snapshot
            if snapshot is not None:
                snapshot.close()
            self._close_fds()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _require_open(self):
        if self._closed or self._fd is None:
            raise ArchiveError('archive store is closed')

    # -- snapshots ---------------------------------------------------------

    @property
    def revision(self):
        self._require_open()
        return self._current

    def snapshot(self):
        self._require_open()
        with self._mutex:
            if self._snapshot is not None:
                raise ArchiveBusy('an archive snapshot is already open')
            snapshot = _Snapshot(
                self, self._current,
                _SnapshotView(self, self._current, None))
            snapshot.view._snapshot = snapshot
            self._snapshot = snapshot
            return snapshot

    def _release_snapshot(self, snapshot):
        with self._mutex:
            if self._snapshot is snapshot:
                self._snapshot = None

    # -- publishing --------------------------------------------------------

    def apply(self, expected, edits):
        self._require_open()
        if (isinstance(expected, bool) or not isinstance(expected, int)
                or expected < 0):
            raise ArchiveError('expected revision must be a non-negative integer')
        parsed = self._validate_edits(edits)
        with self._apply_lock:
            with self._mutex:
                if expected != self._current:
                    raise ArchiveConflict(
                        f'expected revision {expected}, current {self._current}')
                if (self._snapshot is not None
                        and self._snapshot.revision < self._current):
                    raise ArchiveBusy('a previous revision snapshot is still open')
                target = self._current + 1
            self._publish(target, parsed)
            with self._mutex:
                self._current = target
                self._prune_overlay()
        return target

    def _prune_overlay(self):
        """Drop rollback ranges no open snapshot can still need."""
        keep_from = self._snapshot.revision + 1 if self._snapshot is not None else None
        if keep_from is None:
            self._overlay.clear()
        else:
            self._overlay[:] = [
                entry for entry in self._overlay if entry[0] >= keep_from]
        self._overlay_version += 1

    def _validate_edits(self, edits):
        if not isinstance(edits, (list, tuple)):
            raise ArchiveError('edits must be a list or tuple')
        if not 1 <= len(edits) <= STORE_MAX_EDITS:
            raise ArchiveError('edits must hold 1 to %d ranges' % STORE_MAX_EDITS)
        total = 0
        parsed = []
        per_member = {}
        for edit in edits:
            if not isinstance(edit, (list, tuple)) or len(edit) != 3:
                raise ArchiveError('each edit must be (body offset, offset, bytes)')
            body_offset, inner, payload = edit
            if isinstance(body_offset, bool) or not isinstance(body_offset, int) or body_offset < 0:
                raise ArchiveError('member body offset must be a non-negative integer')
            if isinstance(inner, bool) or not isinstance(inner, int) or inner < 0:
                raise ArchiveError('payload offset must be a non-negative integer')
            if not isinstance(payload, (bytes, bytearray, memoryview)):
                raise ArchiveError('payload must be bytes')
            payload = bytes(payload)
            if not payload:
                raise ArchiveError('payload must not be empty')
            member = self._members_by_body.get(body_offset)
            if member is None:
                raise ArchiveError('unknown member body offset')
            if inner + len(payload) > member.size:
                raise ArchiveError('edit extends beyond the member body')
            total += len(payload)
            if total > STORE_MAX_EDIT_BYTES:
                raise ArchiveError('edits exceed the byte budget')
            per_member.setdefault(body_offset, []).append(
                (inner, inner + len(payload)))
            parsed.append((member.offset + inner, payload))
        for ranges in per_member.values():
            ranges.sort()
            for previous, current in zip(ranges, ranges[1:]):
                if current[0] < previous[1]:
                    raise ArchiveError('edits overlap within a member')
        parsed.sort(key=lambda item: item[0])
        return parsed

    def _publish(self, target, parsed):
        """Durably apply parsed absolute edits, then commit the revision."""
        old = []
        for start, payload in parsed:
            current = self._pread(start, len(payload))
            old.append([start, len(payload),
                        base64.b64encode(current).decode('ascii'),
                        hashlib.sha256(current).hexdigest(),
                        hashlib.sha256(payload).hexdigest()])
        end = os.fstat(self._fd).st_size
        journal = {
            'version': _STORE_VERSION,
            'target': target,
            'size': end,
            'state': 'pending',
            'edits': old,
        }
        self._write_journal(journal)
        # Publish the rollback overlay before the first byte moves, so a
        # concurrent snapshot can reconstruct the previous revision even if
        # this process stalls or dies part way through.
        with self._mutex:
            base = len(self._overlay)
            for item, (start, _payload) in zip(old, parsed):
                self._overlay.append(
                    (target, start, base64.b64decode(item[2])))
            self._overlay_version += 1
        try:
            for start, payload in parsed:
                self._pwrite_all(start, payload)
            os.fsync(self._fd)
            journal['state'] = 'complete'
            self._write_journal(journal)
            self._write_revision(target)
            os.unlink(self._journal_path)
            self._fsync_directory()
        except BaseException:
            # Put every touched range back; the journal stays until this is
            # durable so a crash during rollback can still be recovered.
            try:
                for start, _payload in parsed:
                    self._pwrite_all(start, self._pread_old(start, len(_payload), old))
                os.fsync(self._fd)
            except BaseException:
                raise
            with self._mutex:
                del self._overlay[base:]
                self._overlay_version += 1
            try:
                os.unlink(self._journal_path)
                self._fsync_directory()
            except OSError:
                pass
            raise

    @staticmethod
    def _pread_old(start, length, old):
        for item in old:
            if item[0] == start and item[1] == length:
                return base64.b64decode(item[2])
        raise ArchiveError('missing rollback bytes')

    # -- crash recovery ----------------------------------------------------

    def _recover(self):
        record = self._read_journal()
        if record is None:
            self._current = self._read_revision()
            return
        edits = record['edits']
        target = record['target']
        states = []
        for item in edits:
            start, length = item[0], item[1]
            payload = self._pread(start, length)
            states.append(
                hashlib.sha256(payload).hexdigest() == item[4])
        if record['state'] == 'complete' or all(states):
            os.fsync(self._fd)
            self._write_revision(target)
            self._current = target
        elif not any(states):
            self._write_revision(target - 1)
            self._current = target - 1
        else:
            # A mixture is a torn publication: roll every range back.
            for item in edits:
                self._pwrite_all(item[0], base64.b64decode(item[2]))
            os.fsync(self._fd)
            self._write_revision(target - 1)
            self._current = target - 1
        try:
            os.unlink(self._journal_path)
        except FileNotFoundError:
            pass
        self._fsync_directory()

    def _read_journal(self):
        try:
            with open(self._journal_path, 'rb') as source:
                blob = source.read()
        except FileNotFoundError:
            return None
        try:
            record = json.loads(blob)
            if (record.get('version') != _STORE_VERSION
                    or record.get('state') not in ('pending', 'complete')
                    or isinstance(record.get('target'), bool)
                    or not isinstance(record.get('target'), int)
                    or record['target'] < 1
                    or record.get('size') != os.fstat(self._fd).st_size):
                raise ValueError
            edits = record['edits']
            if not isinstance(edits, list) or not 1 <= len(edits) <= STORE_MAX_EDITS:
                raise ValueError
            total = 0
            for item in edits:
                if (not isinstance(item, list) or len(item) != 5
                        or any(isinstance(value, bool) for value in item)):
                    raise ValueError
                start, length = item[0], item[1]
                if (not isinstance(start, int) or not isinstance(length, int)
                        or start < 0 or length < 1
                        or start + length > record['size']):
                    raise ValueError
                total += length
                previous = base64.b64decode(item[2], validate=True)
                if (len(previous) != length or len(item[3]) != 64
                        or len(item[4]) != 64):
                    raise ValueError
            if total > STORE_MAX_EDIT_BYTES:
                raise ValueError
            return record
        except (ValueError, KeyError, TypeError):
            raise ArchiveError('corrupt archive store journal')

    def _read_revision(self):
        try:
            with open(self._revision_path, 'rb') as source:
                blob = source.read()
        except FileNotFoundError:
            return 0
        text = blob.strip()
        if not text.isdigit():
            raise ArchiveError('corrupt archive store revision')
        return int(text)

    def _write_revision(self, revision):
        tmp = self._revision_path + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, str(revision).encode('ascii') + b'\n')
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._revision_path)
        self._fsync_directory()

    def _write_journal(self, record):
        blob = json.dumps(record, separators=(',', ':')).encode('ascii')
        tmp = self._journal_path + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._journal_path)
        self._fsync_directory()

    def _fsync_directory(self):
        try:
            fd = os.open(self._directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    # -- byte access -------------------------------------------------------

    def _pread(self, start, length):
        payload = os.pread(self._fd, length, start)
        if len(payload) != length:
            raise ArchiveError('truncated ar archive')
        return payload

    def _pwrite_all(self, start, payload):
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.pwrite(self._fd, view[written:], start + written)
            if count <= 0:
                raise OSError('short write to archive')
            written += count

    def _read_at_revision(self, revision, start, length):
        """Read one range as of ``revision`` regardless of in-flight writes."""
        while True:
            with self._mutex:
                version = self._overlay_version
                overlay = tuple(
                    (rev, at, data) for rev, at, data in self._overlay
                    if rev > revision)
            payload = bytearray(self._pread(start, length))
            # Newest revision first, so earlier edits win where they overlap.
            for _rev, at, data in sorted(overlay, key=lambda item: -item[0]):
                low = max(start, at)
                high = min(start + length, at + len(data))
                if low < high:
                    payload[low - start:high - start] = data[low - at:high - at]
            with self._mutex:
                if version == self._overlay_version:
                    return bytes(payload)


# ---------------------------------------------------------------------------
# Archive building
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Candidate:
    """One verified manifest object and its resolved location in a source."""

    source_index: int
    body_offset: int
    name: bytes
    size: int
    digest: bytes
    imports: tuple
    exports: frozenset


def _validate_roots(roots):
    if not isinstance(roots, (list, tuple)) or not roots:
        raise ArchiveError('root symbol set must be a non-empty sequence')
    if len(roots) > BUILD_MAX_ROOTS:
        raise ArchiveError('too many root symbols')
    for root in roots:
        if not isinstance(root, bytes) or not root or len(root) > MAX_SYMBOL or b'\0' in root:
            raise ArchiveError('invalid root symbol')
    return set(roots)


def _validate_manifests(manifests, source_count):
    if not isinstance(manifests, (list, tuple)) or len(manifests) != source_count:
        raise ArchiveError('manifests must correspond one-to-one with sources')
    normalized = []
    for manifest in manifests:
        if not isinstance(manifest, dict):
            raise ArchiveError('manifest must map body offsets to entries')
        entries = []
        for raw_offset, value in manifest.items():
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
                raise ArchiveError('manifest object offset must be a non-negative integer')
            if not isinstance(value, tuple) or len(value) != 2:
                raise ArchiveError('manifest entry must be (digest, imports)')
            digest, imports = value
            if not isinstance(digest, bytes) or len(digest) != 32:
                raise ArchiveError('manifest digest must be 32 raw SHA-256 bytes')
            if not isinstance(imports, tuple):
                raise ArchiveError('manifest imports must be a tuple')
            clean = []
            for symbol in imports:
                if not isinstance(symbol, bytes) or not symbol or len(symbol) > MAX_SYMBOL or b'\0' in symbol:
                    raise ArchiveError('invalid imported symbol')
                clean.append(symbol)
            entries.append((raw_offset, digest, tuple(clean)))
        normalized.append(entries)
    if sum(len(entries) for entries in normalized) > BUILD_MAX_OBJECTS:
        raise ArchiveError('too many manifest objects')
    return normalized


def _read_exact(source, pos, size):
    source.seek(pos)
    chunks = []
    remaining = size
    while remaining:
        chunk = source.read(min(remaining, _IO_CHUNK))
        if not chunk:
            raise ArchiveError('truncated ar archive')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _read_header(source, pos, end):
    """Validate one ar header without reading any ordinary member body."""
    header = _read_exact(source, pos, 60)
    if header[58:] != b'`\n':
        raise ArchiveError('invalid member header')
    size_field = header[48:58].strip()
    if not size_field.isdigit():
        raise ArchiveError('invalid member header')
    size = int(size_field)
    following = pos + 60 + size + size % 2
    if following > end:
        raise ArchiveError('truncated ar member')
    if size % 2:
        if _read_exact(source, pos + 60 + size, 1) != b'\n':
            raise ArchiveError('invalid ar alignment byte')
    return header[:16], size, following


def _read_long_names(source, body, size):
    """Parse the // table in fixed chunks; only metadata bytes are touched."""
    titles = _read_exact(source, body, size)
    names = {}
    pos = 0
    while pos < len(titles):
        if pos == len(titles) - 1 and titles[pos] == 10:
            break
        end = titles.find(b'/\n', pos)
        if end <= pos:
            raise ArchiveError('invalid GNU long-name table')
        names[pos] = titles[pos:end]
        pos = end + 2
    return names


def _scan_archive(source, wanted_offsets):
    """Walk headers only. Ordinary member bodies are never read here.

    Returns (located, header_offsets, index_location) where located maps a
    wanted body offset to (header offset, name, size).
    """
    end = source.seek(0, 2)
    if end > MAX_ARCHIVE or end < 8 or _read_exact(source, 0, 8) != MAGIC:
        raise ArchiveError('expected bounded regular ar archive')
    long_names = {}
    have_titles = False
    index_location = None
    header_offsets = set()
    located = {}
    pos = 8
    for _ in range(MAX_HEADERS):
        if pos == end:
            break
        raw_name, size, following = _read_header(source, pos, end)
        body = pos + 60
        name_field = raw_name.rstrip(b' ')
        header_offsets.add(pos)
        if name_field in (b'/', b'//'):
            if size > MAX_METADATA:
                raise ArchiveError('excessive metadata member')
            if name_field == b'//':
                if have_titles:
                    raise ArchiveError('duplicate long-name table')
                long_names = _read_long_names(source, body, size)
                have_titles = True
            else:
                if index_location is not None:
                    raise ArchiveError('duplicate symbol index')
                index_location = (body, size)
        else:
            if name_field.endswith(b'/') and not name_field.startswith(b'/'):
                name = name_field[:-1]
            elif name_field.startswith(b'/') and name_field[1:].isdigit():
                absolute = int(name_field[1:])
                if absolute not in long_names:
                    raise ArchiveError('long-name reference is not a name start')
                name = long_names[absolute]
            else:
                raise ArchiveError('unsupported ar member identifier')
            if body in wanted_offsets:
                if body in located:
                    raise ArchiveError('duplicate member at manifest offset')
                located[body] = (pos, name, size)
        pos = following
    if pos != end or index_location is None:
        raise ArchiveError('missing symbol index or member budget exceeded')
    return located, header_offsets, index_location


def _read_symbol_index(source, body, size, header_offsets, identity_by_offset):
    """Collect exports per manifest identity straight from the GNU index."""
    if size < 4:
        raise ArchiveError('short ar symbol table')
    blob = _read_exact(source, body, size)
    count, = unpack_from('>I', blob, 0)
    table_end = 4 + count * 4
    if count > MAX_INDEX_SYMBOLS or table_end > len(blob):
        raise ArchiveError('symbol offset table exceeds index')
    exports = {}
    pos = table_end
    for member_offset, in iter_unpack('>I', blob[4:table_end]):
        end = blob.find(b'\0', pos)
        if end <= pos or member_offset not in header_offsets:
            raise ArchiveError('invalid symbol or member header offset')
        symbol = blob[pos:end]
        identity = identity_by_offset.get(member_offset)
        if identity is not None:
            exports.setdefault(identity, set()).add(symbol)
        pos = end + 1
    if blob[pos:].count(0) != len(blob) - pos:
        raise ArchiveError('trailing symbol bytes')
    return exports


def _hash_member(source, body, size):
    """First registered-body read: stream once through SHA-256."""
    hasher = hashlib.sha256()
    remaining = size
    pos = body
    while remaining:
        chunk_size = min(remaining, _IO_CHUNK)
        chunk = _read_exact(source, pos, chunk_size)
        hasher.update(chunk)
        pos += chunk_size
        remaining -= chunk_size
    return hasher.digest()


def _choose(objects, roots):
    """Minimum-cost feasible set; population is capped at 16 objects."""
    n = len(objects)
    exported = set()
    for candidate in objects:
        exported.update(candidate.exports)
    if not roots <= exported:
        return None

    best = None  # (total body bytes, object count, sorted identity tuple)

    for mask in range(1, 1 << n):
        chosen = [objects[i] for i in range(n) if mask & (1 << i)]
        definitions = {}
        conflict = False
        total_body = 0
        for candidate in chosen:
            total_body += candidate.size
            for symbol in candidate.exports:
                if symbol in definitions:
                    conflict = True
                    break
            if conflict:
                break
            definitions.update((symbol, candidate) for symbol in candidate.exports)
        if conflict:
            continue

        # Every root and every selected object's import needs exactly one
        # definition inside the set (uniqueness follows from the conflict
        # check above). Self-dependencies and cycles are naturally allowed.
        if not roots <= definitions.keys():
            continue
        if any(imported not in definitions
               for candidate in chosen for imported in candidate.imports):
            continue

        key = (total_body, len(chosen),
               tuple(sorted((c.source_index, c.body_offset) for c in chosen)))
        if best is None or key < best:
            best = key

    if best is None:
        return None
    identities = set(best[2])
    return [candidate for candidate in objects
            if (candidate.source_index, candidate.body_offset) in identities]


def _ar_header(name_field, size):
    return (name_field + b'0           0     0     644     '
            + str(size).encode('ascii').rjust(10, b' ') + b'`\n')


def _write_complete_member(out, name_field, payload):
    out.write(_ar_header(name_field, len(payload)))
    out.write(payload)
    if len(payload) % 2:
        out.write(b'\n')


def _stream_member(out, source, candidate, long_offset):
    """Second registered-body read: stream straight into the output file."""
    name = candidate.name
    if long_offset is None:
        name_field = name + b'/' + b' ' * (15 - len(name))
    else:
        field = b'/' + str(long_offset).encode('ascii')
        name_field = field + b' ' * (16 - len(field))
    out.write(_ar_header(name_field, candidate.size))
    remaining = candidate.size
    pos = candidate.body_offset
    while remaining:
        chunk_size = min(remaining, _IO_CHUNK)
        chunk = _read_exact(source, pos, chunk_size)
        out.write(chunk)
        pos += chunk_size
        remaining -= chunk_size
    if candidate.size % 2:
        out.write(b'\n')


def _publish(target, selected, sources):
    """Publish to a sibling temp file and atomically replace the target."""
    target_dir = os.path.dirname(os.path.abspath(target)) or '.'
    fd, tmp_path = tempfile.mkstemp(prefix='.arbuild-', dir=target_dir)
    try:
        with os.fdopen(fd, 'wb', closefd=True) as out:
            out.write(MAGIC)

            # Identity keys keep the bookkeeping independent of dataclass hashes.
            long_table = bytearray()
            long_offsets = {}
            for candidate in selected:
                key = (candidate.source_index, candidate.body_offset)
                if not (len(candidate.name) <= 15 and b'/' not in candidate.name):
                    long_offsets[key] = len(long_table)
                    long_table.extend(candidate.name + b'/\n')

            ordered_symbols = []
            seen_symbols = set()
            for candidate in selected:
                key = (candidate.source_index, candidate.body_offset)
                for symbol in sorted(candidate.exports):
                    if symbol not in seen_symbols:
                        seen_symbols.add(symbol)
                        ordered_symbols.append((symbol, key))
            string_table = b''.join(symbol + b'\0'
                                    for symbol, _key in ordered_symbols)
            index_size = 4 + 4 * len(ordered_symbols) + len(string_table)

            cursor = len(MAGIC) + 60 + index_size + index_size % 2
            if long_table:
                cursor += 60 + len(long_table) + len(long_table) % 2
            header_offsets = {}
            for candidate in selected:
                key = (candidate.source_index, candidate.body_offset)
                header_offsets[key] = cursor
                cursor += 60 + candidate.size + candidate.size % 2

            index_blob = bytearray(pack('>I', len(ordered_symbols)))
            for _symbol, key in ordered_symbols:
                index_blob += pack('>I', header_offsets[key])
            index_blob += string_table
            _write_complete_member(out, b'/' + b' ' * 15, bytes(index_blob))

            if long_table:
                _write_complete_member(out, b'//' + b' ' * 14, bytes(long_table))

            for candidate in selected:
                key = (candidate.source_index, candidate.body_offset)
                _stream_member(out, sources[candidate.source_index],
                               candidate, long_offsets.get(key))
            out.flush()
            try:
                os.fsync(out.fileno())
            except OSError as exc:
                # Filesystems without fsync still get the atomic rename.
                if exc.errno not in (getattr(os, 'EINVAL', 22),):
                    raise
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_archive(sources, manifests, roots, target):
    """Build a self-contained GNU ar archive covering the root symbols.

    Returns the selected object identities ``(source index, body offset)`` in
    ascending order; the target's body members use the same order.
    Malformed inputs or an absent feasible set raise :class:`ArchiveError`;
    underlying read/write/publish failures raise :class:`OSError`.
    """
    if not isinstance(sources, (list, tuple)) or not 1 <= len(sources) <= 4:
        raise ArchiveError('sources must hold 1 to 4 binary sources')
    root_set = _validate_roots(roots)
    manifests_norm = _validate_manifests(manifests, len(sources))

    entry_count = 0
    body_total = 0
    name_bytes = 0
    candidates = []
    for source_index, entries in enumerate(manifests_norm):
        wanted = {offset for offset, _digest, _imports in entries}
        if len(wanted) != len(entries):
            raise ArchiveError('duplicate manifest object identity')
        source = sources[source_index]
        located, header_offsets, index_location = _scan_archive(source, wanted)
        if wanted - located.keys():
            raise ArchiveError('manifest identity does not point at a regular member')
        identity_by_offset = {header_offset: (source_index, body_offset)
                              for body_offset, (header_offset, _name, _size) in located.items()}
        exports_by_identity = _read_symbol_index(
            source, index_location[0], index_location[1],
            header_offsets, identity_by_offset)

        for body_offset, digest, imports in entries:
            header_offset, name, size = located[body_offset]
            identity = (source_index, body_offset)
            exports = exports_by_identity.get(identity)
            if not exports:
                raise ArchiveError('manifest identity must point to a member with exports')
            entry_count += len(imports) + len(exports)
            body_total += size
            name_bytes += len(name) + sum(len(symbol) for symbol in exports)
            candidates.append(_Candidate(
                source_index=source_index,
                body_offset=body_offset,
                name=name,
                size=size,
                digest=digest,
                imports=imports,
                exports=frozenset(exports),
            ))
    if entry_count > BUILD_MAX_ENTRIES:
        raise ArchiveError('too many registered imports and exports')
    if body_total > BUILD_MAX_TOTAL_BODY:
        raise ArchiveError('registered member bodies exceed the size budget')
    if name_bytes > BUILD_MAX_NAMES:
        raise ArchiveError('names and export symbols exceed the size budget')

    # First body read per registered member: integrity confirmation.
    verified = []
    for candidate in candidates:
        actual = _hash_member(sources[candidate.source_index],
                              candidate.body_offset, candidate.size)
        if actual == candidate.digest:
            verified.append(candidate)
        # A mismatch excludes only this object; the other candidates remain.
    if not verified:
        raise ArchiveError('no manifest object survived integrity confirmation')

    selected = _choose(verified, root_set)
    if selected is None:
        raise ArchiveError('no set of objects satisfies the root dependencies')
    selected.sort(key=lambda c: (c.source_index, c.body_offset))

    _publish(target, selected, sources)
    return tuple((candidate.source_index, candidate.body_offset)
                 for candidate in selected)


# ---------------------------------------------------------------------------
# Block-level recovery of a damaged working archive
# ---------------------------------------------------------------------------

RECOVERY_BLOCK_SIZE = 32 << 10
RECOVERY_MAX_MISSING = 64


class ArchiveRecovery:
    """Rebuild missing fixed-size blocks of an existing working archive.

    ``digests`` lists the original SHA-256 of every 32 KiB block (the tail
    block by its actual length).  ``missing`` names the blocks confirmed lost;
    bytes in those blocks are never trusted until ``accept`` confirms them.
    Confirmed blocks are kept in small auxiliary files beside the archive so
    they survive an abrupt process exit, and metadata reads reconstruct the
    confirmed view without depending on unrelated damaged blocks.
    """

    def __init__(self, path, digests, missing):
        self.path = os.fspath(path)
        directory = os.path.dirname(os.path.abspath(self.path)) or '.'
        self._directory = directory
        base = os.path.basename(self.path)
        self._aux_prefix = '.' + base + '.arcrcv.'
        self._fd = None

        try:
            info = os.stat(self.path)
        except FileNotFoundError:
            raise
        if not stat.S_ISREG(info.st_mode):
            raise ArchiveError('expected a regular archive file')
        length = info.st_size
        if length < 8 or length > MAX_ARCHIVE:
            raise ArchiveError('expected bounded regular ar archive')
        if not isinstance(digests, (list, tuple)):
            raise ArchiveError('digests must be a list or tuple')
        if not isinstance(missing, (list, tuple)):
            raise ArchiveError('missing must be a list or tuple')
        count = (length + RECOVERY_BLOCK_SIZE - 1) // RECOVERY_BLOCK_SIZE
        if len(digests) != count:
            raise ArchiveError('digests must cover every archive block')
        normalized = []
        for digest in digests:
            if (not isinstance(digest, (bytes, bytearray, memoryview))
                    or len(digest) != 32):
                raise ArchiveError('each block digest must be 32 bytes')
            normalized.append(bytes(digest))
        if len(missing) > RECOVERY_MAX_MISSING:
            raise ArchiveError('too many missing blocks')
        lost = set()
        for block in missing:
            if (isinstance(block, bool) or not isinstance(block, int)
                    or not 0 <= block < count):
                raise ArchiveError('missing block number is out of range')
            if block in lost:
                raise ArchiveError('duplicate missing block number')
            lost.add(block)

        self._length = length
        self._count = count
        self._digests = tuple(normalized)
        self._missing = frozenset(lost)
        self._confirmed = {}
        try:
            self._fd = os.open(
                self.path, os.O_RDWR | getattr(os, 'O_CLOEXEC', 0))
            self._clean_auxiliary()
            self._load_confirmed()
        except BaseException:
            self.close()
            raise

    # -- lifecycle ---------------------------------------------------------

    def close(self):
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _require_open(self):
        if self._fd is None:
            raise ArchiveError('archive recovery is closed')

    # -- auxiliary block store --------------------------------------------

    def _aux_path(self, block):
        return os.path.join(
            self._directory, self._aux_prefix + str(block) + '.blk')

    def _clean_auxiliary(self):
        """Drop stale temporaries and block files no longer registered."""
        try:
            entries = os.listdir(self._directory)
        except OSError:
            return
        for entry in entries:
            if not entry.startswith(self._aux_prefix):
                continue
            tail = entry[len(self._aux_prefix):]
            full = os.path.join(self._directory, entry)
            drop = False
            if tail.endswith('.tmp'):
                drop = True
            elif tail.endswith('.blk') and tail[:-4].isdigit():
                block = int(tail[:-4])
                drop = block not in self._missing
            if drop:
                try:
                    os.unlink(full)
                except FileNotFoundError:
                    pass

    def _load_confirmed(self):
        for block in self._missing:
            path = self._aux_path(block)
            try:
                with open(path, 'rb') as source:
                    data = source.read()
            except FileNotFoundError:
                continue
            if (len(data) != self._block_length(block)
                    or hashlib.sha256(data).digest() != self._digests[block]):
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                continue
            self._confirmed[block] = data

    def _store_block(self, block, data):
        final = self._aux_path(block)
        temp = final + '.tmp'
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    count = os.write(fd, view[written:])
                    if count <= 0:
                        raise OSError('short write to recovery store')
                    written += count
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temp, final)
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise
        self._fsync_directory()

    def _fsync_directory(self):
        try:
            fd = os.open(self._directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    # -- block accounting --------------------------------------------------

    def _block_length(self, block):
        if block == self._count - 1:
            return self._length - (self._count - 1) * RECOVERY_BLOCK_SIZE
        return RECOVERY_BLOCK_SIZE

    def _check_range(self, start, length):
        if (not isinstance(start, int) or not isinstance(length, int)
                or start < 0 or length < 0
                or start + length > self._length):
            raise ArchiveError('read outside the archive')

    def _pending(self, ranges):
        """Missing, unconfirmed block numbers overlapping ``ranges``."""
        needed = set()
        for start, length in ranges:
            if length <= 0:
                continue
            pos = start
            remaining = length
            while remaining:
                block = pos // RECOVERY_BLOCK_SIZE
                inner = pos - block * RECOVERY_BLOCK_SIZE
                take = min(remaining, self._block_length(block) - inner)
                if block in self._missing and block not in self._confirmed:
                    needed.add(block)
                pos += take
                remaining -= take
        return needed

    def _read(self, start, length):
        self._require_open()
        self._check_range(start, length)
        pending = self._pending([(start, length)])
        if pending:
            raise ArchiveNeedsBlocks(sorted(pending))
        payload = bytearray()
        pos = start
        remaining = length
        while remaining:
            block = pos // RECOVERY_BLOCK_SIZE
            inner = pos - block * RECOVERY_BLOCK_SIZE
            take = min(remaining, self._block_length(block) - inner)
            if block in self._missing:
                payload += self._confirmed[block][inner:inner + take]
            else:
                chunk = os.pread(self._fd, take, pos)
                if len(chunk) != take:
                    raise ArchiveError('truncated ar archive')
                payload += chunk
            pos += take
            remaining -= take
        return bytes(payload)

    def _pwrite_all(self, start, payload):
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.pwrite(self._fd, view[written:], start + written)
            if count <= 0:
                raise OSError('short write to archive')
            written += count

    # -- accepting donor blocks -------------------------------------------

    def accept(self, block, data):
        """Confirm one registered missing block from its complete raw bytes."""
        self._require_open()
        if isinstance(block, bool) or not isinstance(block, int):
            raise ArchiveError('block number must be an integer')
        if block not in self._missing:
            raise ArchiveError('block is not registered as missing')
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ArchiveError('block data must be bytes')
        data = bytes(data)
        if len(data) != self._block_length(block):
            raise ArchiveError('block length does not match the manifest')
        if hashlib.sha256(data).digest() != self._digests[block]:
            raise ArchiveError('block digest does not match the manifest')
        if block in self._confirmed:
            return None
        self._store_block(block, data)
        self._confirmed[block] = data
        return None

    # -- reading -----------------------------------------------------------

    def _index_size(self):
        head = self._read(0, 68)
        if head[:8] != MAGIC:
            raise ArchiveError('expected bounded regular ar archive')
        header = head[8:]
        if header[:16].rstrip(b' ') != b'/':
            raise ArchiveError('missing symbol index')
        if header[58:] != b'`\n' or not header[48:58].strip().isdigit():
            raise ArchiveError('invalid member header')
        size = int(header[48:58].strip())
        if size > MAX_METADATA:
            raise ArchiveError('excessive metadata member')
        if 68 + size + size % 2 > self._length:
            raise ArchiveError('truncated ar member')
        return size

    @staticmethod
    def _entries(blob):
        """Return ``(symbol, member header offset)`` in index order."""
        if len(blob) < 4:
            raise ArchiveError('short ar symbol table')
        count, = unpack_from('>I', blob, 0)
        start = 4 + count * 4
        if count > MAX_INDEX_SYMBOLS or start > len(blob):
            raise ArchiveError('symbol offset table exceeds index')
        offsets = [offset for offset, in iter_unpack('>I', blob[4:start])]
        result = []
        pos = start
        for offset in offsets:
            end = blob.find(b'\0', pos)
            if end <= pos:
                raise ArchiveError('invalid symbol')
            result.append((blob[pos:end], offset))
            pos = end + 1
        if blob[pos:].count(0) != len(blob) - pos:
            raise ArchiveError('trailing symbol bytes')
        return result

    def _header_entry(self, offset, header):
        if header[58:] != b'`\n':
            raise ArchiveError('invalid member header')
        size_field = header[48:58].strip()
        if not size_field.isdigit():
            raise ArchiveError('invalid member header')
        size = int(size_field)
        body = offset + 60
        if body + size + size % 2 > self._length:
            raise ArchiveError('truncated ar member')
        name_field = header[:16].rstrip(b' ')
        if name_field in (b'/', b'//'):
            raise ArchiveError('invalid symbol or member header offset')
        if name_field.endswith(b'/') and not name_field.startswith(b'/'):
            return name_field[:-1], None, body, size
        if name_field.startswith(b'/') and name_field[1:].isdigit():
            return None, int(name_field[1:]), body, size
        raise ArchiveError('unsupported ar member identifier')

    @staticmethod
    def _long_names(titles):
        result = {}
        pos = 0
        while pos < len(titles):
            if pos == len(titles) - 1 and titles[pos] == 10:
                break
            end = titles.find(b'/\n', pos)
            if end <= pos:
                raise ArchiveError('invalid GNU long-name table')
            result[pos] = titles[pos:end]
            pos = end + 2
        return result

    def read_symbol(self, name):
        """Return ``(Member, bytes)`` pairs, or raise if a needed block is lost."""
        self._require_open()
        if isinstance(name, (bytearray, memoryview)):
            name = bytes(name)
        if not isinstance(name, bytes):
            return ()
        index_size = self._index_size()
        entries = self._entries(self._read(68, index_size))
        offsets = [offset for symbol, offset in entries if symbol == name]
        if not offsets:
            return ()

        for offset in offsets:
            if offset < 0 or offset + 60 > self._length:
                raise ArchiveError('truncated ar member')

        pending = set()
        parsed = []
        for offset in offsets:
            unavailable = self._pending([(offset, 60)])
            if unavailable:
                pending |= unavailable
                parsed.append(None)
                continue
            parsed.append(
                self._header_entry(offset, self._read(offset, 60)))

        body_ranges = []
        needs_long_names = False
        for item in parsed:
            if item is None:
                continue
            name_bytes, reference, body, size = item
            body_ranges.append((body, size))
            if reference is not None:
                needs_long_names = True

        pending |= self._pending(body_ranges)
        titles_header = 68 + index_size + index_size % 2
        if needs_long_names:
            if titles_header + 60 > self._length:
                raise ArchiveError('truncated ar member')
            pending |= self._pending([(titles_header, 60)])
        if pending:
            raise ArchiveNeedsBlocks(sorted(pending))

        names = {}
        if needs_long_names:
            table_header = self._read(titles_header, 60)
            if table_header[:16].rstrip(b' ') != b'//':
                raise ArchiveError('invalid GNU long-name table')
            table_size_field = table_header[48:58].strip()
            if table_header[58:] != b'`\n' or not table_size_field.isdigit():
                raise ArchiveError('invalid member header')
            table_size = int(table_size_field)
            table_body = titles_header + 60
            if table_body + table_size + table_size % 2 > self._length:
                raise ArchiveError('truncated ar member')
            names = self._long_names(self._read(table_body, table_size))

        result = []
        for item in parsed:
            name_bytes, reference, body, size = item
            if reference is not None:
                if reference not in names:
                    raise ArchiveError('long-name reference is not a name start')
                resolved = names[reference]
            else:
                resolved = name_bytes
            result.append((
                Member(resolved.decode('ascii', errors='surrogateescape'),
                       body, size),
                self._read(body, size),
            ))
        return tuple(result)

    # -- completion --------------------------------------------------------

    def finish(self):
        """Write every confirmed block back, or report the blocks still due."""
        self._require_open()
        pending = sorted(self._missing.difference(self._confirmed))
        if pending:
            raise ArchiveNeedsBlocks(pending)
        if os.fstat(self._fd).st_size != self._length:
            raise ArchiveError('working archive length changed')
        for block in sorted(self._confirmed):
            self._pwrite_all(
                block * RECOVERY_BLOCK_SIZE, self._confirmed[block])
        os.fsync(self._fd)
        return None




# ---------------------------------------------------------------------------
# Materializing a GNU thin archive
# ---------------------------------------------------------------------------

THIN_MAGIC = b'!<thin>\n'
THIN_MAX_MEMBERS = 128
THIN_MAX_SYMBOLS = 4096
THIN_MAX_METADATA = 1 << 20
THIN_MAX_BODY = 4 << 20
THIN_MAX_TOTAL_BODY = 56 << 20
THIN_MAX_PERMITS = 128
THIN_MAX_REQUIRED = 32
_THIN_CHUNK = 1 << 16
_THIN_NAME_BYTES = frozenset(
    b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_')


def _thin_read(source, pos, size):
    source.seek(pos)
    chunks = []
    remaining = size
    while remaining:
        chunk = source.read(min(remaining, _THIN_CHUNK))
        if not chunk:
            raise ArchiveError('truncated thin archive')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _thin_path(raw):
    """Validate one relative POSIX path and return it unchanged."""
    if not isinstance(raw, bytes) or not raw:
        raise ArchiveError('invalid reference path')
    if b'\0' in raw or raw.startswith(b'/'):
        raise ArchiveError('invalid reference path')
    for segment in raw.split(b'/'):
        if not segment or segment in (b'.', b'..'):
            raise ArchiveError('invalid reference path')
    return raw


def _thin_long_names(titles):
    names = {}
    pos = 0
    while pos < len(titles):
        if pos == len(titles) - 1 and titles[pos] == 10:
            break
        end = titles.find(b'/\n', pos)
        if end <= pos:
            raise ArchiveError('invalid GNU long-name table')
        names[pos] = titles[pos:end]
        pos = end + 2
    return names


def _thin_reference(field, long_names):
    """Resolve one ordinary thin header to ``(path, inner offset or None)``."""
    if field.startswith(b'/'):
        rest = field[1:]
        if rest.isdigit():
            offset = int(rest)
            if offset not in long_names:
                raise ArchiveError('long-name reference is not a name start')
            return _thin_path(long_names[offset]), None
        # (/N:M) -- a GNU thin reference into a nested ordinary archive.
        head, sep, tail = rest.partition(b':')
        if sep and head.isdigit() and tail.isdigit() and tail:
            offset = int(head)
            if offset not in long_names:
                raise ArchiveError('long-name reference is not a name start')
            return _thin_path(long_names[offset]), int(tail)
        raise ArchiveError('unsupported ar member identifier')
    if field.endswith(b'/'):
        return _thin_path(field[:-1]), None
    raise ArchiveError('unsupported ar member identifier')


def _scan_thin(source):
    """Validate the outer structure without reading any ordinary body.

    Returns ``(entries, ordinary, identity_sizes)``.  ``entries`` keeps the
    source symbol-index order as ``(symbol, header offset)`` pairs, including
    duplicate definitions.  ``ordinary`` keeps physical order as
    ``(header offset, path, inner offset or None, declared size)``.
    """
    end = source.seek(0, 2)
    if end < 8 or _thin_read(source, 0, 8) != THIN_MAGIC:
        raise ArchiveError('expected a GNU thin archive')
    index = None
    index_end = None
    names = None
    ordinary = []
    identity_sizes = {}
    header_offsets = set()
    total_body = 0
    pos = 8
    while pos < end:
        if pos + 60 > end:
            raise ArchiveError('truncated thin archive')
        header = _thin_read(source, pos, 60)
        if header[58:] != b'`\n':
            raise ArchiveError('invalid member header')
        size_field = header[48:58].strip()
        if not size_field.isdigit():
            raise ArchiveError('invalid member header')
        size = int(size_field)
        name_field = header[:16].rstrip(b' ')
        body = pos + 60
        if name_field in (b'/', b'//'):
            if size > THIN_MAX_METADATA:
                raise ArchiveError('excessive metadata member')
            following = body + size
            if following > end:
                raise ArchiveError('truncated thin archive')
            if size % 2:
                if following >= end or _thin_read(source, following, 1) != b'\n':
                    raise ArchiveError('invalid ar alignment byte')
                following += 1
            if name_field == b'/':
                if pos != 8:
                    raise ArchiveError('symbol index must be the first member')
                index = _thin_read(source, body, size)
                index_end = following
            else:
                if index is None or pos != index_end:
                    raise ArchiveError('long-name table must follow the symbol index')
                names = _thin_long_names(_thin_read(source, body, size))
            pos = following
            continue
        if index is None:
            raise ArchiveError('missing symbol index')
        if size > THIN_MAX_BODY:
            raise ArchiveError('declared member body exceeds the limit')
        total_body += size
        if total_body > THIN_MAX_TOTAL_BODY:
            raise ArchiveError('declared member bodies exceed the budget')
        path, inner = _thin_reference(name_field, names or {})
        identity = (path, inner)
        previous = identity_sizes.get(identity, size)
        if previous != size:
            raise ArchiveError('inconsistent declared length for one reference')
        identity_sizes[identity] = size
        if len(ordinary) >= THIN_MAX_MEMBERS:
            raise ArchiveError('too many ordinary member headers')
        ordinary.append((pos, path, inner, size))
        header_offsets.add(pos)
        pos = pos + 60          # thin archives store no ordinary body
    if pos != end or index is None or index_end is None:
        raise ArchiveError('missing symbol index or malformed member layout')

    if len(index) < 4:
        raise ArchiveError('short ar symbol table')
    count, = unpack_from('>I', index, 0)
    table_end = 4 + count * 4
    if count > THIN_MAX_SYMBOLS or table_end > len(index):
        raise ArchiveError('symbol offset table exceeds index')
    entries = []
    cursor = table_end
    for offset, in iter_unpack('>I', index[4:table_end]):
        if offset not in header_offsets:
            raise ArchiveError('invalid symbol or member header offset')
        stop = index.find(b'\0', cursor)
        if stop <= cursor:
            raise ArchiveError('invalid symbol')
        entries.append((index[cursor:stop], offset))
        cursor = stop + 1
    if index[cursor:].count(0) != len(index) - cursor:
        raise ArchiveError('trailing symbol bytes')
    return entries, ordinary, identity_sizes


def _thin_permits(permits):
    if not isinstance(permits, Mapping):
        raise ArchiveError('permits must be a mapping')
    items = list(permits.items())
    if len(items) > THIN_MAX_PERMITS:
        raise ArchiveError('too many registered references')
    normalized = {}
    for identity, value in items:
        if not isinstance(identity, tuple) or len(identity) != 2:
            raise ArchiveError('permit identity must be (path, inner offset)')
        path, inner = identity
        if not isinstance(path, bytes):
            raise ArchiveError('permit path must be bytes')
        path = _thin_path(path)
        if inner is not None and (
                isinstance(inner, bool) or not isinstance(inner, int)
                or inner < 0):
            raise ArchiveError('inner member offset must be a non-negative integer')
        if not isinstance(value, (tuple, list)) or len(value) != 2:
            raise ArchiveError('permit value must be (name, digest)')
        name, digest = value
        if not isinstance(name, bytes) or not 1 <= len(name) <= 255:
            raise ArchiveError('published name must hold 1 to 255 bytes')
        if name in (b'.', b'..') or not all(byte in _THIN_NAME_BYTES
                                            for byte in name):
            raise ArchiveError('invalid published member name')
        if not isinstance(digest, (bytes, bytearray, memoryview)):
            raise ArchiveError('permit digest must be 32 raw SHA-256 bytes')
        digest = bytes(digest)
        if len(digest) != 32:
            raise ArchiveError('permit digest must be 32 raw SHA-256 bytes')
        normalized[(path, inner)] = (name, digest)
    return normalized


def _thin_required(required):
    if not isinstance(required, (list, tuple)):
        raise ArchiveError('required symbols must be a sequence')
    if not 1 <= len(required) <= THIN_MAX_REQUIRED:
        raise ArchiveError('required must hold 1 to %d symbols'
                           % THIN_MAX_REQUIRED)
    for symbol in required:
        if (not isinstance(symbol, bytes) or not symbol
                or len(symbol) > MAX_SYMBOL or b'\0' in symbol):
            raise ArchiveError('invalid required symbol')
    return tuple(required)


def _thin_pwrite(fd, payload, offset):
    view = memoryview(payload)
    while view:
        written = os.pwrite(fd, view, offset)
        if written <= 0:
            raise OSError('short write to archive')
        view = view[written:]
        offset += written


def _thin_copy(fd, src, dst, size):
    """Copy within one file, honouring overlap in either direction."""
    if dst == src or size <= 0:
        return
    if dst < src:
        done = 0
        while done < size:
            take = min(_THIN_CHUNK, size - done)
            chunk = os.pread(fd, take, src + done)
            if len(chunk) != take:
                raise OSError('short read from archive')
            _thin_pwrite(fd, chunk, dst + done)
            done += take
    else:
        remaining = size
        while remaining:
            take = min(_THIN_CHUNK, remaining)
            start = remaining - take
            chunk = os.pread(fd, take, src + start)
            if len(chunk) != take:
                raise OSError('short read from archive')
            _thin_pwrite(fd, chunk, dst + start)
            remaining = start


def _thin_name_field(name, long_table, long_offsets):
    if len(name) <= 15 and b'/' not in name:
        return name + b'/' + b' ' * (15 - len(name))
    offset = long_offsets.get(name)
    if offset is None:
        offset = len(long_table)
        long_offsets[name] = offset
        long_table.extend(name + b'/\n')
    field = b'/' + str(offset).encode('ascii')
    if len(field) > 16:
        raise ArchiveError('long-name table offset exceeds the header field')
    return field + b' ' * (16 - len(field))


def _thin_plan(candidates, entries, registry):
    """Lay out the complete archive for a set of candidate members.

    Returns ``(metadata, header offsets, total length)`` where ``metadata``
    holds the symbol-index and optional long-name members.
    """
    offsets = {source_offset for source_offset, _identity, _size in candidates}
    index_entries = [(symbol, offset) for symbol, offset in entries
                     if offset in offsets]
    long_table = bytearray()
    long_offsets = {}
    fields = [_thin_name_field(registry[identity][0], long_table, long_offsets)
              for _offset, identity, _size in candidates]
    index_size = (4 + 4 * len(index_entries)
                  + sum(len(symbol) + 1 for symbol, _offset in index_entries))
    front = 8 + 60 + index_size + index_size % 2
    if long_table:
        front += 60 + len(long_table) + len(long_table) % 2
    header_offsets = []
    cursor = front
    for (_source_offset, _identity, size) in candidates:
        header_offsets.append(cursor)
        cursor += 60 + size + size % 2
    index_blob = bytearray(pack('>I', len(index_entries)))
    position_by_source = {
        source_offset: header_offset
        for (source_offset, _identity, _size), header_offset
        in zip(candidates, header_offsets)}
    for _symbol, source_offset in index_entries:
        index_blob += pack('>I', position_by_source[source_offset])
    for symbol, _source_offset in index_entries:
        index_blob += symbol + b'\0'
    metadata = _ar_header(b'/' + b' ' * 15, index_size) + bytes(index_blob)
    if index_size % 2:
        metadata += b'\n'
    if long_table:
        metadata += _ar_header(b'//' + b' ' * 14, len(long_table)) + bytes(long_table)
        if len(long_table) % 2:
            metadata += b'\n'
    return metadata, header_offsets, cursor, fields


def _thin_drain(fd, stream, offset, size):
    """Stream exactly ``size`` bytes from a supplier into place."""
    hasher = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = stream.read(min(remaining, _THIN_CHUNK))
        if not chunk or not isinstance(chunk, (bytes, bytearray, memoryview)):
            return None
        if len(chunk) > remaining:
            return None
        hasher.update(chunk)
        _thin_pwrite(fd, chunk, offset)
        offset += len(chunk)
        remaining -= len(chunk)
    extra = stream.read(1)
    if extra:
        return None
    return hasher.digest()


def materialize_thin(source, permits, fetch, required, target):
    """Publish a self-contained GNU ar archive from a GNU thin archive.

    ``source`` is a seekable binary thin archive that stays unchanged for the
    call.  ``permits`` maps each fetchable reference identity
    ``(relative POSIX path bytes, inner member header offset or None)`` to a
    ``(published name bytes, 32-byte SHA-256)`` pair.  ``fetch`` is called at
    most once per identity and returns a forward-only stream or ``None``, which
    the callee closes.  A quarantined reference does not affect any other
    object.  ``required`` names 1-32 symbols that must keep at least one
    definition once quarantined members are dropped.

    Returns the outer member header offsets of the published members in their
    original physical order.  Malformed structure or parameters raise
    :class:`ArchiveError` before the supplier is contacted; supplier and
    target I/O failures raise :class:`OSError`.  The target is replaced
    atomically, so any failure leaves the old target byte-for-byte intact.
    """
    if not (hasattr(source, 'seek') and hasattr(source, 'read')):
        raise ArchiveError('source must be a seekable binary source')
    if not callable(fetch):
        raise ArchiveError('fetch must be callable')
    try:
        target = os.fspath(target)
    except TypeError:
        raise ArchiveError('target must be a filesystem path')

    entries, ordinary, _identity_sizes = _scan_thin(source)
    registry = _thin_permits(permits)
    wanted = _thin_required(required)

    candidates = []
    for header_offset, path, inner, size in ordinary:
        identity = (path, inner)
        if identity in registry:
            candidates.append((header_offset, identity, size))
    entries = tuple(entries)
    ordinary = tuple(ordinary)
    metadata, header_positions, total, fields = _thin_plan(
        candidates, entries, registry)

    directory = os.path.dirname(os.path.abspath(target)) or '.'
    try:
        fd, temp_path = tempfile.mkstemp(prefix='.armat-', dir=directory)
    except OSError:
        raise
    try:
        os.ftruncate(fd, total)
        # Bodies are written before their surrounding headers, so even an
        # evicted body region can never damage a header written earlier.

        verified = {}       # identity -> None, or the body's current offset
        for (source_offset, identity, size), position, field in zip(
                candidates, header_positions, fields):
            if identity in verified:
                body = verified[identity]
                if body is None:
                    continue
                _thin_copy(fd, body, position + 60, size)
                continue
            stream = fetch(identity)
            if stream is None or not hasattr(stream, 'read'):
                if stream is not None and hasattr(stream, 'close'):
                    stream.close()
                verified[identity] = None
                continue
            try:
                digest = _thin_drain(fd, stream, position + 60, size)
            finally:
                close = getattr(stream, 'close', None)
                if close is not None:
                    close()
            if digest is None or digest != registry[identity][1]:
                verified[identity] = None
                continue
            verified[identity] = position + 60

        survivors = []
        published = set()
        old_position = {}
        for position, (source_offset, identity, size) in zip(
                header_positions, candidates):
            old_position[source_offset] = position
            if verified[identity] is not None:
                survivors.append((source_offset, identity, size))
                published.add(source_offset)
        for symbol in wanted:
            if not any(name == symbol and offset in published
                       for name, offset in entries):
                raise ArchiveError(
                    'required symbol %r lost every definition' % (symbol,))

        final_candidates = survivors
        if len(survivors) != len(candidates):
            metadata, final_positions, total, fields = _thin_plan(
                survivors, entries, registry)
            # New positions never exceed the old ones, so shifting each
            # surviving body forward (front to back) never overwrites a body
            # that has not been copied yet.
            for (source_offset, _identity, size), position in zip(
                    survivors, final_positions):
                _thin_copy(fd, old_position[source_offset] + 60,
                           position + 60, size)
            os.ftruncate(fd, total)
        else:
            final_positions = header_positions

        # Headers, alignment bytes and the metadata last, so their bytes stay
        # final whatever the file system evicts.
        for (_source_offset, _identity, size), position, field in zip(
                final_candidates, final_positions, fields):
            _thin_pwrite(fd, _ar_header(field, size), position)
            if size % 2:
                _thin_pwrite(fd, b'\n', position + 60 + size)
        _thin_pwrite(fd, MAGIC + metadata, 0)

        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (getattr(os, 'EINVAL', 22),):
                raise
        os.close(fd)
        fd = None
        os.replace(temp_path, target)
        temp_path = None
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
        raise

    return tuple(header_offset for header_offset, _path, _inner, _size
                 in ordinary if header_offset in published)


# ---------------------------------------------------------------------------
# Delta distribution between two revisions of an ordinary GNU ar archive
# ---------------------------------------------------------------------------

DELTA_BLOCK_SIZE = 32 << 10
_DELTA_MAGIC = b'ARD1'
_DELTA_TAG_LITERAL = 0
_DELTA_TAG_BLOCK = 1
_DELTA_TAG_END = 2
_DELTA_HASH_MASK = (1 << 64) - 1
_DELTA_WINDOW = DELTA_BLOCK_SIZE
_DELTA_SCAN_CHUNK = 1 << 18          # 256 KiB scan reads
_DELTA_IO_CHUNK = 1 << 16           # 64 KiB copy/read chunks
_DELTA_TABLE_LIMIT = MAX_HEADERS * 4


def _splitmix64(state):
    state = (state + 0x9E3779B97F4A7C15) & _DELTA_HASH_MASK
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _DELTA_HASH_MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _DELTA_HASH_MASK
    return z ^ (z >> 31)


def _buzhash_table():
    """Fixed, version-independent 256-entry rolling-hash table."""
    table = []
    state = 0x123456789ABCDEF0
    for _ in range(256):
        state = _splitmix64(state)
        table.append(state)
    return tuple(table)


_DELTA_BUZ = _buzhash_table()


def _delta_base_index(source):
    """Stream the base once, indexing every complete 32 KiB block.

    Returns ``(by_hash, digest_by_block, block_count)`` where ``by_hash``
    maps a block's rolling hash to its candidate block numbers and
    ``digest_by_block`` holds the SHA-256 of each complete block. The
    shorter tail block is not cacheable and is not indexed.
    """
    end = source.seek(0, 2)
    block_count = end // DELTA_BLOCK_SIZE
    source.seek(0)
    by_hash = {}
    digest_by_block = []
    buz = _DELTA_BUZ
    h = 0
    window_mask = _DELTA_WINDOW - 1
    ring = bytearray(_DELTA_WINDOW)
    ring_pos = 0
    loaded = 0
    block = 0
    block_buffer = bytearray()
    remaining = block_count * DELTA_BLOCK_SIZE
    while remaining:
        chunk = source.read(min(_DELTA_SCAN_CHUNK, remaining))
        if not chunk:
            raise ArchiveError('truncated base archive')
        remaining -= len(chunk)
        for byte in chunk:
            if loaded < _DELTA_WINDOW:
                h = (((h << 1) & _DELTA_HASH_MASK) | (h >> 63)) ^ buz[byte]
                ring[ring_pos] = byte
                ring_pos = (ring_pos + 1) & window_mask
                loaded += 1
            else:
                leaving = ring[ring_pos]
                h = ((((h << 1) & _DELTA_HASH_MASK) | (h >> 63))
                     ^ buz[byte] ^ buz[leaving])
                ring[ring_pos] = byte
                ring_pos = (ring_pos + 1) & window_mask
            block_buffer.append(byte)
            if len(block_buffer) == DELTA_BLOCK_SIZE:
                by_hash.setdefault(h, []).append(block)
                digest_by_block.append(
                    hashlib.sha256(bytes(block_buffer)).digest())
                block_buffer = bytearray()
                block += 1
    return by_hash, digest_by_block, block_count


def _delta_scan_updated(source, by_hash, base_source):
    """Greedy rolling scan of the updated archive.

    Returns ``(descriptors, referenced)``; descriptors alternate
    ``(tag, payload)`` where payload is literal bytes or a block number.
    Every emitted block match is confirmed against the actual base bytes,
    so a rolling-hash collision can never reach the packet.
    """
    end = source.seek(0, 2)
    source.seek(0)
    base_source.seek(0)
    buz = _DELTA_BUZ
    h = 0
    window_mask = _DELTA_WINDOW - 1
    ring = bytearray(_DELTA_WINDOW)
    ring_pos = 0
    loaded = 0
    literal = bytearray()
    descriptors = []
    referenced = set()
    pos = 0
    while pos < end:
        chunk = source.read(min(_DELTA_SCAN_CHUNK, end - pos))
        if not chunk:
            raise ArchiveError('truncated updated archive')
        for byte in chunk:
            pos += 1
            if loaded < _DELTA_WINDOW:
                h = (((h << 1) & _DELTA_HASH_MASK) | (h >> 63)) ^ buz[byte]
                ring[ring_pos] = byte
                ring_pos = (ring_pos + 1) & window_mask
                loaded += 1
            else:
                leaving = ring[ring_pos]
                h = ((((h << 1) & _DELTA_HASH_MASK) | (h >> 63))
                     ^ buz[byte] ^ buz[leaving])
                ring[ring_pos] = byte
                ring_pos = (ring_pos + 1) & window_mask
            literal.append(byte)
            if loaded < _DELTA_WINDOW:
                continue
            candidates = by_hash.get(h)
            if not candidates:
                continue
            window = bytes(literal[-_DELTA_WINDOW:])
            confirmed = None
            for candidate in candidates:
                base_source.seek(candidate * DELTA_BLOCK_SIZE)
                block_bytes = base_source.read(DELTA_BLOCK_SIZE)
                if len(block_bytes) == DELTA_BLOCK_SIZE \
                        and block_bytes == window:
                    confirmed = candidate
                    break
            if confirmed is None:
                continue
            del literal[-_DELTA_WINDOW:]
            if literal:
                descriptors.append((_DELTA_TAG_LITERAL, bytes(literal)))
                literal.clear()
            descriptors.append((_DELTA_TAG_BLOCK, confirmed))
            referenced.add(confirmed)
            # Re-arm the rolling window after the emitted match.
            h = 0
            ring = bytearray(_DELTA_WINDOW)
            ring_pos = 0
            loaded = 0
    if literal:
        descriptors.append((_DELTA_TAG_LITERAL, bytes(literal)))
    return descriptors, referenced


def _delta_hash_updated(source):
    """One streaming pass for the complete updated archive's SHA-256."""
    end = source.seek(0, 2)
    source.seek(0)
    hasher = hashlib.sha256()
    remaining = end
    while remaining:
        chunk = source.read(min(_DELTA_IO_CHUNK, remaining))
        if not chunk:
            raise ArchiveError('truncated updated archive')
        hasher.update(chunk)
        remaining -= len(chunk)
    return end, hasher.digest()


def _delta_forward_read(packet, size):
    """Read exactly ``size`` bytes from a short-read-capable forward stream."""
    chunks = []
    remaining = size
    while remaining:
        chunk = packet.read(min(remaining, _DELTA_IO_CHUNK))
        if not chunk:
            raise ArchiveError('premature end of delta packet')
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise ArchiveError('invalid delta packet stream')
        if len(chunk) > remaining:
            raise ArchiveError('delta packet stream overrun')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _delta_pwrite_all(fd, payload, offset):
    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = os.pwrite(fd, view[written:], offset + written)
        if count <= 0:
            raise OSError('short write to delta output')
        written += count


def write_archive_delta(base, updated, sink):
    """Emit a forward-only delta packet rebuilding ``updated`` from base blocks.

    The base and updated sources are seekable binary archives held unchanged
    for the call. The sink only receives ``write(bytes)`` calls and either
    takes every byte or raises ``OSError``. Non-conforming archives raise
    :class:`ArchiveError`; on success returns ``None``.
    """
    if not (hasattr(base, 'seek') and hasattr(base, 'tell')
            and hasattr(base, 'read')):
        raise ArchiveError('base must be a seekable binary source')
    if not (hasattr(updated, 'seek') and hasattr(updated, 'tell')
            and hasattr(updated, 'read')):
        raise ArchiveError('updated must be a seekable binary source')
    if not hasattr(sink, 'write') or not callable(sink.write):
        raise ArchiveError('sink must support write(bytes)')

    # Both inputs must be conforming ordinary GNU ar archives in this profile.
    Archive(base)
    Archive(updated)

    by_hash, digest_by_block, _block_count = _delta_base_index(base)
    descriptors, referenced = _delta_scan_updated(
        updated, by_hash, base)
    output_size, output_digest = _delta_hash_updated(updated)

    table = [(number, digest_by_block[number]) for number in sorted(referenced)]
    header = (_DELTA_MAGIC
              + pack('>Q', output_size)
              + output_digest
              + pack('>I', len(table)))
    sink.write(header)
    for number, digest in table:
        sink.write(pack('>I', number) + digest)
    for tag, payload in descriptors:
        if tag == _DELTA_TAG_LITERAL:
            sink.write(pack('>BQ', _DELTA_TAG_LITERAL, len(payload)))
            if payload:
                sink.write(payload)
        else:
            sink.write(pack('>BQI', _DELTA_TAG_BLOCK, DELTA_BLOCK_SIZE,
                            payload))
    sink.write(pack('>BQ', _DELTA_TAG_END, 0))
    return None


def apply_archive_delta(packet, get_block, target):
    """Rebuild the updated archive from the packet plus cached base blocks.

    ``packet`` is a forward-only, possibly short-reading binary stream whose
    empty read means EOF. ``get_block(number)`` is called at most once per
    referenced block number and returns the complete 32 KiB block or
    ``None``. Every referenced block and the whole rebuilt archive are
    checked before the target is touched; any failure raises
    :class:`ArchiveError` and leaves an existing target byte-for-byte
    intact. Underlying I/O failures propagate as :class:`OSError`.
    """
    if not hasattr(packet, 'read') or not callable(packet.read):
        raise ArchiveError('packet must be a forward binary read stream')
    if not callable(get_block):
        raise ArchiveError('get_block must be callable')
    try:
        target_path = os.fspath(target)
    except TypeError:
        raise ArchiveError('target must be a filesystem path')

    header = _delta_forward_read(packet, 48)
    if header[:4] != _DELTA_MAGIC:
        raise ArchiveError('bad delta packet magic')
    output_size, = unpack_from('>Q', header, 4)
    expected_digest = header[12:44]
    table_count, = unpack_from('>I', header, 44)
    if (not output_size or output_size > MAX_ARCHIVE
            or table_count > _DELTA_TABLE_LIMIT):
        raise ArchiveError('delta packet exceeds archive limits')

    digest_by_block = {}
    for _ in range(table_count):
        entry = _delta_forward_read(packet, 36)
        number, = unpack_from('>I', entry, 0)
        digest = entry[4:36]
        if number in digest_by_block:
            raise ArchiveError('duplicate block entry in delta packet')
        digest_by_block[number] = digest

    directory = os.path.dirname(os.path.abspath(target_path)) or '.'
    spool_fd, spool_path = tempfile.mkstemp(prefix='.ardelta-blk-',
                                            dir=directory)
    out_fd = None
    out_path = None
    spool = {}
    rebuilt = 0
    try:
        out_fd, out_path = tempfile.mkstemp(prefix='.ardelta-out-',
                                            dir=directory)
        while True:
            tag_byte = _delta_forward_read(packet, 1)[0]
            length, = unpack_from('>Q', _delta_forward_read(packet, 8), 0)
            if tag_byte == _DELTA_TAG_END:
                if length != 0:
                    raise ArchiveError('invalid delta end marker')
                break
            if tag_byte == _DELTA_TAG_LITERAL:
                if length == 0 or rebuilt + length > output_size:
                    raise ArchiveError('invalid literal segment in delta packet')
                remaining = length
                while remaining:
                    chunk = _delta_forward_read(
                        packet, min(remaining, _DELTA_IO_CHUNK))
                    _delta_pwrite_all(out_fd, chunk, rebuilt)
                    rebuilt += len(chunk)
                    remaining -= len(chunk)
            elif tag_byte == _DELTA_TAG_BLOCK:
                if length != DELTA_BLOCK_SIZE:
                    raise ArchiveError('invalid block segment length')
                number_packed = _delta_forward_read(packet, 4)
                number, = unpack_from('>I', number_packed, 0)
                expected = digest_by_block.get(number)
                if expected is None:
                    raise ArchiveError('delta packet references unlisted block')
                if rebuilt + DELTA_BLOCK_SIZE > output_size:
                    raise ArchiveError('block segment exceeds output length')
                if number in spool:
                    spool_offset = spool[number]
                else:
                    data = get_block(number)
                    if data is None or not isinstance(
                            data, (bytes, bytearray, memoryview)):
                        raise ArchiveError('required cached block is missing')
                    data = bytes(data)
                    if (len(data) != DELTA_BLOCK_SIZE
                            or hashlib.sha256(data).digest() != expected):
                        raise ArchiveError('cached block content does not match')
                    # Lay spooled blocks out in first-reference order.
                    spool_offset = os.fstat(spool_fd).st_size
                    _delta_pwrite_all(spool_fd, data, spool_offset)
                    spool[number] = spool_offset
                remaining = DELTA_BLOCK_SIZE
                while remaining:
                    take = min(remaining, _DELTA_IO_CHUNK)
                    chunk = os.pread(
                        spool_fd, take,
                        spool_offset + DELTA_BLOCK_SIZE - remaining)
                    if len(chunk) != take:
                        raise OSError('short read from block spool')
                    _delta_pwrite_all(out_fd, chunk, rebuilt)
                    rebuilt += take
                    remaining -= take
            else:
                raise ArchiveError('unknown delta segment tag')

        if packet.read(1):
            raise ArchiveError('trailing bytes after delta packet')
        if rebuilt != output_size:
            raise ArchiveError('rebuilt archive length does not match packet')

        hasher = hashlib.sha256()
        remaining = rebuilt
        while remaining:
            chunk = os.pread(out_fd, min(remaining, _DELTA_IO_CHUNK),
                             rebuilt - remaining)
            if not chunk:
                raise OSError('short read from rebuilt archive')
            hasher.update(chunk)
            remaining -= len(chunk)
        if hasher.digest() != expected_digest:
            raise ArchiveError('rebuilt archive digest does not match packet')

        # The rebuilt bytes must themselves be a conforming ordinary archive.
        with os.fdopen(os.dup(out_fd), 'rb') as check_source:
            Archive(check_source)

        try:
            os.fsync(out_fd)
        except OSError as exc:
            if exc.errno not in (getattr(os, 'EINVAL', 22),):
                raise
        os.close(out_fd)
        out_fd = None
        os.replace(out_path, target_path)
        out_path = None
    finally:
        if out_fd is not None:
            try:
                os.close(out_fd)
            except OSError:
                pass
        if out_path is not None:
            try:
                os.unlink(out_path)
            except OSError:
                pass
        try:
            os.unlink(spool_path)
        except OSError:
            pass
        if spool_fd is not None:
            try:
                os.close(spool_fd)
            except OSError:
                pass
    return None


# ---------------------------------------------------------------------------
# Deduplicated, crash-safe depot for multiple GNU ar revisions.
# ---------------------------------------------------------------------------

import fcntl
import struct
from bisect import bisect_right
from contextlib import contextmanager

DEPOT_FORMAT = "archive-depot-catalog-1"
PLAN_MAGIC = b"DPLN1"
MAX_CAPACITY = 10 << 20
MAX_LIBRARIES = 8
MAX_VERSIONS = 16
MAX_MEMBERS = 128
DEPOT_MAX_BODY = 4 << 20
DEPOT_MAX_METADATA = 8 << 10
CLAIM_LIMIT = 8
_IO = 1 << 16


def validate_capacity(capacity):
    if (isinstance(capacity, bool) or not isinstance(capacity, int)
            or not 1 <= capacity <= MAX_CAPACITY):
        raise ArchiveError("capacity must be an integer from 1 to 10 MiB")
    return capacity


def validate_name(name):
    if (not isinstance(name, str) or not 1 <= len(name) <= 32
            or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                   "abcdefghijklmnopqrstuvwxyz0123456789-_"
                   for ch in name)):
        raise ArchiveError("library name must be 1-32 ASCII letters, digits, '-' or '_'")
    return name


def validate_revision(revision):
    if (isinstance(revision, bool) or not isinstance(revision, int)
            or not 0 <= revision <= 2147483647):
        raise ArchiveError("revision must be an integer from 0 to 2147483647")
    return revision


def validate_cost(cost):
    if (isinstance(cost, bool) or not isinstance(cost, int)
            or not 1 <= cost <= 10000):
        raise ArchiveError("cost must be an integer from 1 to 10000")
    return cost


def fsync_directory(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_all_fd(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write to depot file")
        view = view[written:]


def write_bytes(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        write_all_fd(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, value):
    tmp = path + ".tmp"
    write_bytes(tmp, json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    os.replace(tmp, path)
    fsync_directory(os.path.dirname(os.path.abspath(path)))


def read_json(path, missing=None):
    try:
        with open(path, "rb") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return missing
    except (OSError, ValueError, TypeError) as exc:
        if isinstance(exc, OSError):
            raise
        raise ArchiveError("corrupt depot JSON file") from exc


@contextmanager
def file_lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def safe_join(root, relative):
    path = os.path.abspath(os.path.join(root, relative))
    if path != os.path.abspath(root) and not path.startswith(os.path.abspath(root) + os.sep):
        raise ArchiveError("invalid depot path")
    return path


def encode_plan(skeleton, ops, body_ids):
    ids = sorted(body_ids)
    index = {body_id: i for i, body_id in enumerate(ids)}
    out = bytearray(PLAN_MAGIC)
    out += struct.pack("<I", len(skeleton))
    out += skeleton
    out += struct.pack("<H", len(ops))
    for op in ops:
        if op[0] == 0:
            out += struct.pack("<BI", 0, op[1])
        else:
            _tag, body_id, size = op
            out += struct.pack("<BHI", 1, index[body_id], size)
    out += struct.pack("<H", len(ids))
    for body_id in ids:
        out += bytes.fromhex(body_id)
    return bytes(out)


def decode_plan(blob):
    if len(blob) < 5 or blob[:5] != PLAN_MAGIC:
        raise ArchiveError("corrupt depot version plan")
    pos = 5
    (skeleton_len,) = struct.unpack_from("<I", blob, pos)
    pos += 4
    if skeleton_len > 64 << 10 or pos + skeleton_len > len(blob):
        raise ArchiveError("corrupt depot skeleton")
    skeleton = blob[pos:pos + skeleton_len]
    pos += skeleton_len
    (op_count,) = struct.unpack_from("<H", blob, pos)
    pos += 2
    ops = []
    for _ in range(op_count):
        tag = blob[pos]
        pos += 1
        if tag == 0:
            (length,) = struct.unpack_from("<I", blob, pos)
            pos += 4
            ops.append((0, length))
        elif tag == 1:
            body_index, size = struct.unpack_from("<HI", blob, pos)
            pos += 6
            ops.append((1, body_index, size))
        else:
            raise ArchiveError("corrupt depot operation")
    (id_count,) = struct.unpack_from("<H", blob, pos)
    pos += 2
    body_ids = []
    for _ in range(id_count):
        if pos + 32 > len(blob):
            raise ArchiveError("corrupt depot body identity")
        body_ids.append(blob[pos:pos + 32].hex())
        pos += 32
    if pos != len(blob):
        raise ArchiveError("trailing bytes in depot plan")
    fixed = []
    skeleton_pos = 0
    for op in ops:
        if op[0] == 0:
            length = op[1]
            fixed.append((0, length, skeleton[skeleton_pos:skeleton_pos + length]))
            skeleton_pos += length
        else:
            body_id = body_ids[op[1]]
            fixed.append((1, body_id, op[2]))
    if skeleton_pos != len(skeleton):
        raise ArchiveError("corrupt depot skeleton layout")
    return skeleton, fixed


def build_plan(source):
    """Validate one source archive and capture its exact non-body layout."""
    if not hasattr(source, "seek") or not hasattr(source, "read"):
        raise ArchiveError("source must be a seekable binary GNU ar archive")
    Archive(source)  # Full existing profile validation.
    end = source.seek(0, 2)
    source.seek(0)

    skeleton = bytearray(MAGIC)
    ops = [(0, len(MAGIC))]
    body_sizes = {}
    body_ranges = {}
    metadata_total = 0
    ordinary_count = 0
    pos = 8

    while pos < end:
        header = _read_exact(source, pos, 60)
        if header[58:] != b"`\n":
            raise ArchiveError("invalid member header")
        size_field = header[48:58].strip()
        if not size_field.isdigit():
            raise ArchiveError("invalid member header size")
        size = int(size_field)
        body = pos + 60
        following = body + size + size % 2
        if following > end:
            raise ArchiveError("truncated ar member")
        name_field = header[:16].rstrip(b" ")

        skeleton.extend(header)
        ops.append((0, 60))

        if name_field in (b"/", b"//"):
            data = _read_exact(source, body, size)
            metadata_total += size
            if metadata_total > DEPOT_MAX_METADATA:
                raise ArchiveError("index and long-name tables exceed 8 KiB")
            skeleton.extend(data)
            ops.append((0, size))
        else:
            ordinary_count += 1
            if ordinary_count > MAX_MEMBERS:
                raise ArchiveError("more than 128 body members")
            if size > DEPOT_MAX_BODY:
                raise ArchiveError("body member exceeds 4 MiB")
            hasher = hashlib.sha256()
            remaining = size
            at = body
            while remaining:
                chunk = _read_exact(source, at, min(remaining, _IO_CHUNK))
                hasher.update(chunk)
                at += len(chunk)
                remaining -= len(chunk)
            body_id = hasher.hexdigest()
            body_sizes[body_id] = size
            body_ranges[body_id] = (body, size)
            ops.append((1, body_id, size))

        if size % 2:
            alignment = _read_exact(source, body + size, 1)
            skeleton.extend(alignment)
            ops.append((0, 1))
        pos = following

    if pos != end:
        raise ArchiveError("invalid ar archive layout")
    if metadata_total == 0:
        raise ArchiveError("missing symbol index")

    return {
        "plan": encode_plan(bytes(skeleton), ops, body_sizes),
        "body_sizes": body_sizes,
        "body_ranges": body_ranges,
        "body_ids": tuple(sorted(body_sizes)),
    }


class SegmentSource:
    """Seekable logical view of an original archive using packed bodies."""

    def __init__(self, plan_blob, body_map, pack_fd):
        _skeleton, ops = decode_plan(plan_blob)
        self._ops = ops
        self._body_map = body_map
        self._fd = pack_fd
        self.segments = []
        logical = 0
        for op in ops:
            if op[0] == 0:
                _tag, length, data = op
                self.segments.append((logical, logical + length, 0, data, 0))
                logical += length
            else:
                _tag, body_id, size = op
                try:
                    offset, mapped_size = body_map[body_id]
                except KeyError as exc:
                    raise ArchiveError("missing deduplicated body") from exc
                if mapped_size != size:
                    raise ArchiveError("deduplicated body length mismatch")
                self.segments.append((logical, logical + size, 1, body_id, offset))
                logical += size
        self.length = logical
        self._pos = 0
        self._starts = [item[0] for item in self.segments]

    def seek(self, offset, whence=0):
        if whence == 0:
            new_pos = offset
        elif whence == 1:
            new_pos = self._pos + offset
        elif whence == 2:
            new_pos = self.length + offset
        else:
            raise OSError("invalid seek whence")
        if new_pos < 0:
            raise OSError("negative seek position")
        self._pos = new_pos
        return new_pos

    def tell(self):
        return self._pos

    def read(self, size=-1):
        if size is None or size < 0:
            count = self.length - self._pos
        else:
            count = min(size, self.length - self._pos)
        if count <= 0:
            return b""
        data = self._read_range(self._pos, count)
        self._pos += count
        return data

    def _read_range(self, start, count):
        end = start + count
        result = bytearray()
        index = bisect_right(self._starts, start) - 1
        while len(result) < count:
            seg_start, seg_end, kind, payload, offset = self.segments[index]
            if start >= seg_end:
                index += 1
                continue
            low = max(start, seg_start)
            high = min(end, seg_end)
            take = high - low
            if kind == 0:
                result.extend(payload[low - seg_start:high - seg_start])
            else:
                chunk = os.pread(self._fd, take, offset + (low - seg_start))
                if len(chunk) != take:
                    raise OSError("short read from depot body store")
                result.extend(chunk)
            start = high
            index += 1
        return bytes(result)


class DepotView:
    def __init__(self, depot, identity, claim_path, claim_fd, pack_fd, archive):
        self._depot = depot
        self.identity = identity
        self._claim_path = claim_path
        self._claim_fd = claim_fd
        self._pack_fd = pack_fd
        self._archive = archive
        self._closed = False

    def __enter__(self):
        if self._closed:
            raise ArchiveError("depot checkout is closed")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False

    def _require_open(self):
        if self._closed:
            raise ArchiveError("depot checkout is closed")

    def symbol(self, name):
        self._require_open()
        return self._archive.symbol(name)

    def content(self, member):
        self._require_open()
        return self._archive.content(member)

    def export(self, sink):
        self._require_open()
        if not hasattr(sink, "write") or not callable(getattr(sink, "write")):
            raise ArchiveError("export sink must support write(bytes)")
        source = self._archive.source
        source.seek(0)
        remaining = self._archive.end
        while remaining:
            chunk = source.read(min(_IO, remaining))
            if not chunk:
                raise ArchiveError("truncated depot archive image")
            sink.write(chunk)
            remaining -= len(chunk)
        return None

    def close(self):
        if self._closed:
            return
        self._closed = True
        for fd in (self._pack_fd, self._claim_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(self._claim_path)
        except FileNotFoundError:
            pass

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class ArchiveDepot:
    """A capacity-bounded, content-deduplicated collection of GNU ar versions."""

    def __init__(self, root, capacity):
        validate_capacity(capacity)
        try:
            root_value = os.fspath(root)
        except TypeError as exc:
            raise ArchiveError("root must be a filesystem path") from exc
        if isinstance(root_value, bytes):
            root_value = os.fsdecode(root_value)
        self.root = os.path.abspath(root_value)
        self.capacity = capacity

        self.catalog_path = os.path.join(self.root, "catalog.json")
        self.catalog_tmp = self.catalog_path + ".tmp"
        self.txn_path = os.path.join(self.root, "txn.json")
        self.catalog_lock_path = os.path.join(self.root, ".catalog.lock")
        self.publish_lock_path = os.path.join(self.root, ".publish.lock")
        self.claim_dir = os.path.join(self.root, "claims")
        self.plan_dir = os.path.join(self.root, "plans")
        self.pack_dir = os.path.join(self.root, "packs")
        self._closed = False

        os.makedirs(self.root, exist_ok=True)
        os.makedirs(self.claim_dir, exist_ok=True)
        os.makedirs(self.plan_dir, exist_ok=True)
        os.makedirs(self.pack_dir, exist_ok=True)
        with file_lock(self.catalog_lock_path):
            self._recover_locked()

    def __enter__(self):
        self._require_open()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False

    def close(self):
        self._closed = True

    def _require_open(self):
        if self._closed:
            raise ArchiveError("archive depot is closed")

    def _default_catalog(self):
        return {
            "format": DEPOT_FORMAT,
            "capacity": self.capacity,
            "next_seq": 0,
            "pack": None,
            "txn_id": None,
            "current": {},
            "versions": {},
            "bodies": {},
        }

    def _read_catalog_locked(self):
        catalog = read_json(self.catalog_path, missing=None)
        if catalog is None:
            return None
        if (not isinstance(catalog, dict)
                or catalog.get("format") != DEPOT_FORMAT
                or catalog.get("capacity") != self.capacity
                or not isinstance(catalog.get("current"), dict)
                or not isinstance(catalog.get("versions"), dict)
                or not isinstance(catalog.get("bodies"), dict)):
            raise ArchiveError("corrupt archive depot catalog")
        return catalog

    def _cleanup_temps_locked(self):
        for directory in (self.root, self.plan_dir, self.pack_dir):
            try:
                names = os.listdir(directory)
            except FileNotFoundError:
                continue
            for name in names:
                if not name.endswith(".tmp"):
                    continue
                path = os.path.join(directory, name)
                try:
                    if os.path.isfile(path) or os.path.islink(path):
                        os.unlink(path)
                except FileNotFoundError:
                    pass
        fsync_directory(self.root)
        fsync_directory(self.plan_dir)
        fsync_directory(self.pack_dir)

    def _gc_locked(self, catalog):
        referenced_plans = {
            record.get("plan")
            for record in catalog.get("versions", {}).values()
            if isinstance(record, dict) and isinstance(record.get("plan"), str)
        }
        for name in os.listdir(self.plan_dir):
            relative = "plans/" + name
            path = os.path.join(self.plan_dir, name)
            try:
                if name.endswith(".tmp"):
                    os.unlink(path)
                elif os.path.isfile(path) and relative not in referenced_plans:
                    os.unlink(path)
            except FileNotFoundError:
                pass

        current_pack = catalog.get("pack")
        for name in os.listdir(self.pack_dir):
            relative = "packs/" + name
            path = os.path.join(self.pack_dir, name)
            try:
                if name.endswith(".tmp"):
                    os.unlink(path)
                elif os.path.isfile(path) and relative != current_pack:
                    os.unlink(path)
            except FileNotFoundError:
                pass

        for name in os.listdir(self.root):
            if not name.endswith(".tmp"):
                continue
            path = os.path.join(self.root, name)
            try:
                if os.path.isfile(path) or os.path.islink(path):
                    os.unlink(path)
            except FileNotFoundError:
                pass
        fsync_directory(self.root)
        fsync_directory(self.plan_dir)
        fsync_directory(self.pack_dir)

    def _rollback_txn_locked(self, txn):
        for key in ("pack", "plan"):
            relative = txn.get(key)
            if isinstance(relative, str):
                try:
                    os.unlink(safe_join(self.root, relative))
                except FileNotFoundError:
                    pass
        for name in (os.path.basename(self.catalog_tmp), "txn.json.tmp"):
            try:
                os.unlink(os.path.join(self.root, name))
            except FileNotFoundError:
                pass
        try:
            os.unlink(self.txn_path)
        except FileNotFoundError:
            pass
        self._cleanup_temps_locked()

    def _recover_locked(self):
        self._sweep_claims_locked()
        txn = read_json(self.txn_path, missing=None)
        catalog = self._read_catalog_locked()
        if txn is not None:
            if not isinstance(txn, dict) or not isinstance(txn.get("txn_id"), str):
                raise ArchiveError("corrupt depot transaction journal")
            if catalog is not None and catalog.get("txn_id") == txn["txn_id"]:
                self._gc_locked(catalog)
                try:
                    os.unlink(self.txn_path)
                except FileNotFoundError:
                    pass
                fsync_directory(self.root)
            else:
                self._rollback_txn_locked(txn)

        catalog = self._read_catalog_locked()
        if catalog is None:
            catalog = self._default_catalog()
            atomic_json(self.catalog_path, catalog)
        else:
            self._gc_locked(catalog)
        self._sweep_claims_locked()

    def _sweep_claims_locked(self):
        try:
            names = os.listdir(self.claim_dir)
        except FileNotFoundError:
            return
        for name in names:
            path = os.path.join(self.claim_dir, name)
            if not os.path.isfile(path):
                continue
            fd = os.open(path, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        fsync_directory(self.claim_dir)

    def _active_claims_locked(self):
        self._sweep_claims_locked()
        claims = set()
        for name in os.listdir(self.claim_dir):
            if not name.endswith(".claim"):
                continue
            with open(os.path.join(self.claim_dir, name), "rb") as handle:
                claim = json.load(handle)
            claims.add((validate_name(claim["name"]),
                        validate_revision(claim["revision"])))
        return claims

    def current(self, name):
        self._require_open()
        validate_name(name)
        with file_lock(self.catalog_lock_path):
            catalog = self._read_catalog_locked()
            if catalog is None:
                return None
            return catalog["current"].get(name)

    def checkout(self, name, revision):
        self._require_open()
        validate_name(name)
        validate_revision(revision)

        claim_fd = None
        pack_fd = None
        with file_lock(self.catalog_lock_path):
            catalog = self._read_catalog_locked()
            if catalog is None:
                raise ArchiveError("depot catalog is missing")
            self._sweep_claims_locked()

            key = name + "/" + str(revision)
            record = catalog["versions"].get(key)
            if record is None:
                raise ArchiveError("depot version does not exist")

            claim_count = sum(
                1 for item in os.listdir(self.claim_dir)
                if item.endswith(".claim")
            )
            if claim_count >= CLAIM_LIMIT:
                raise ArchiveBusy("at most eight version views may be checked out")

            token = os.urandom(12).hex()
            claim_path = os.path.join(
                self.claim_dir, f"{os.getpid()}-{token}.claim")
            claim_fd = os.open(
                claim_path,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            try:
                payload = json.dumps(
                    {"name": name, "revision": revision},
                    separators=(",", ":"),
                ).encode("ascii")
                write_all_fd(claim_fd, payload)
                os.fsync(claim_fd)
                fcntl.flock(claim_fd, fcntl.LOCK_EX)
            except BaseException:
                os.close(claim_fd)
                claim_fd = None
                try:
                    os.unlink(claim_path)
                except FileNotFoundError:
                    pass
                raise

            try:
                plan_path = safe_join(self.root, record["plan"])
                with open(plan_path, "rb") as handle:
                    plan_blob = handle.read()
                pack_relative = catalog.get("pack")
                if not pack_relative:
                    raise ArchiveError("depot body store is missing")
                pack_path = safe_join(self.root, pack_relative)
                pack_fd = os.open(pack_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                source = SegmentSource(plan_blob, catalog["bodies"], pack_fd)
                archive = Archive(source)
                view = DepotView(
                    self, (name, revision), claim_path, claim_fd, pack_fd, archive)
                claim_fd = None
                pack_fd = None
                return view
            except BaseException:
                if pack_fd is not None:
                    os.close(pack_fd)
                if claim_fd is not None:
                    os.close(claim_fd)
                try:
                    os.unlink(claim_path)
                except FileNotFoundError:
                    pass
                raise

    def publish(self, name, revision, cost, source):
        self._require_open()
        validate_name(name)
        validate_revision(revision)
        validate_cost(cost)

        opened_source = None
        if isinstance(source, (str, bytes, os.PathLike)):
            source_path = os.fspath(source)
            if isinstance(source_path, bytes):
                source_path = os.fsdecode(source_path)
            opened_source = open(source_path, "rb")
            source = opened_source

        try:
            # One publisher at a time, including across processes and instances.
            with file_lock(self.publish_lock_path):
                # Validate and hash the source before taking the catalog lock.
                # A stalled supplier therefore cannot block checkout registration.
                plan = build_plan(source)

                with file_lock(self.catalog_lock_path):
                    catalog = self._read_catalog_locked()
                    if catalog is None:
                        raise ArchiveError("depot catalog is missing")
                    current = catalog["current"]
                    if name in current and revision <= current[name]:
                        raise ArchiveError(
                            "revision must be greater than the current revision")
                    if name not in current and len(current) >= MAX_LIBRARIES:
                        raise ArchiveBusy("at most eight libraries are retained")
                    claims = self._active_claims_locked()
                    chosen, identities, evicted_keys = self._choose(
                        catalog, name, plan, claims)
                    return self._commit_locked(
                        catalog, plan, name, revision, cost,
                        chosen, identities, evicted_keys, source)
        finally:
            if opened_source is not None:
                opened_source.close()

    def _choose(self, catalog, new_name, plan, claims):
        candidates = []
        for key, record in catalog["versions"].items():
            identity = (record["name"], record["revision"])
            if record["revision"] == catalog["current"].get(record["name"]):
                continue
            if identity in claims:
                continue
            candidates.append((key, record))

        size_by_id = {
            body_id: body_info[1]
            for body_id, body_info in catalog["bodies"].items()
        }
        size_by_id.update(plan["body_sizes"])

        best_rank = None
        best_payload = None
        candidate_count = len(candidates)

        for mask in range(1 << candidate_count):
            chosen = []
            chosen_keys = set()
            cost_sum = 0
            for index, (key, record) in enumerate(candidates):
                if mask & (1 << index):
                    chosen.append((key, record))
                    chosen_keys.add(key)
                    cost_sum += record["cost"]

            version_count = len(catalog["versions"]) - len(chosen) + 1
            if version_count > MAX_VERSIONS:
                continue
            library_count = len(catalog["current"])
            if new_name not in catalog["current"]:
                library_count += 1
            if library_count > MAX_LIBRARIES:
                continue

            live_ids = set(plan["body_sizes"])
            for key, record in catalog["versions"].items():
                if key not in chosen_keys:
                    live_ids.update(record.get("body_ids", ()))

            used_bytes = 0
            for body_id in live_ids:
                size = size_by_id.get(body_id)
                if size is None:
                    raise ArchiveError("depot body index is missing")
                used_bytes += size
            if used_bytes > self.capacity:
                continue

            identities = tuple(sorted(
                (record["name"], record["revision"]) for _key, record in chosen
            ))
            rank = (cost_sum, len(chosen), identities)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_payload = (chosen, identities, chosen_keys)

        if best_payload is None:
            raise ArchiveBusy("no legal eviction set fits the depot limits")
        return best_payload

    def _commit_locked(self, catalog, plan, name, revision, cost,
                       chosen, identities, evicted_keys, source):
        txn_id = os.urandom(12).hex()
        sequence = int(catalog.get("next_seq") or 0) + 1
        plan_name = f"{sequence:06d}-{name}-{revision}-{txn_id}.plan"
        plan_relative = "plans/" + plan_name
        pack_name = f"pack-{sequence:06d}-{txn_id}.bin"
        pack_relative = "packs/" + pack_name
        plan_absolute = safe_join(self.root, plan_relative)
        pack_absolute = safe_join(self.root, pack_relative)

        transaction = {
            "txn_id": txn_id,
            "status": "prepared",
            "plan": plan_relative,
            "pack": pack_relative,
            "evicted": [list(identity) for identity in identities],
            "new": [name, revision],
        }
        atomic_json(self.txn_path, transaction)
        committed = False

        try:
            plan_tmp = plan_absolute + ".tmp"
            write_bytes(plan_tmp, plan["plan"])
            os.replace(plan_tmp, plan_absolute)
            fsync_directory(self.plan_dir)

            final_ids = set(plan["body_sizes"])
            for key, record in catalog["versions"].items():
                if key not in evicted_keys:
                    final_ids.update(record.get("body_ids", ()))
            final_ids = sorted(final_ids)

            new_bodies = {}
            pack_fd = os.open(
                pack_absolute,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            old_pack_fd = None
            try:
                old_pack_relative = catalog.get("pack")
                if old_pack_relative and catalog["bodies"]:
                    old_pack_fd = os.open(
                        safe_join(self.root, old_pack_relative),
                        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
                    )

                for body_id in final_ids:
                    offset = os.fstat(pack_fd).st_size
                    if body_id in catalog["bodies"]:
                        old_offset, size = catalog["bodies"][body_id]
                        if (body_id in plan["body_sizes"]
                                and plan["body_sizes"][body_id] != size):
                            raise ArchiveError("duplicate body identity has different length")
                        if old_pack_fd is None:
                            raise ArchiveError("current depot body store is missing")
                        copy_fd_range(old_pack_fd, pack_fd, old_offset, size)
                    else:
                        size = plan["body_sizes"][body_id]
                        body_offset, _size = plan["body_ranges"][body_id]
                        copy_source_range(source, pack_fd, body_offset, size)
                    new_bodies[body_id] = [offset, size]

                os.fsync(pack_fd)
            finally:
                os.close(pack_fd)
                if old_pack_fd is not None:
                    os.close(old_pack_fd)
            fsync_directory(self.pack_dir)

            new_versions = dict(catalog["versions"])
            for key in evicted_keys:
                del new_versions[key]
            new_key = name + "/" + str(revision)
            new_versions[new_key] = {
                "name": name,
                "revision": revision,
                "cost": cost,
                "plan": plan_relative,
                "body_ids": list(plan["body_ids"]),
            }
            new_current = dict(catalog["current"])
            new_current[name] = revision
            new_catalog = {
                "format": DEPOT_FORMAT,
                "capacity": self.capacity,
                "next_seq": sequence,
                "pack": pack_relative,
                "txn_id": txn_id,
                "current": new_current,
                "versions": new_versions,
                "bodies": new_bodies,
            }
            write_bytes(
                self.catalog_tmp,
                json.dumps(new_catalog, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            )
            transaction["status"] = "ready"
            atomic_json(self.txn_path, transaction)

            # The catalog rename is the single atomic commit point.
            os.replace(self.catalog_tmp, self.catalog_path)
            fsync_directory(self.root)
            committed = True

            self._gc_locked(new_catalog)
            try:
                os.unlink(self.txn_path)
            except FileNotFoundError:
                pass
            fsync_directory(self.root)
            return identities
        except BaseException:
            if not committed:
                self._rollback_txn_locked(transaction)
            raise


def copy_fd_range(source_fd, destination_fd, start, length):
    remaining = length
    position = start
    while remaining:
        chunk = os.pread(source_fd, min(_IO, remaining), position)
        if not chunk:
            raise OSError("short read from depot body pack")
        write_all_fd(destination_fd, chunk)
        position += len(chunk)
        remaining -= len(chunk)


def copy_source_range(source, destination_fd, start, length):
    remaining = length
    position = start
    while remaining:
        chunk = _read_exact(source, position, min(_IO, remaining))
        write_all_fd(destination_fd, chunk)
        position += len(chunk)
        remaining -= len(chunk)
