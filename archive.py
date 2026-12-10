"""Resolve symbol members in the 32-bit GNU ar index format."""

import hashlib
import os
import tempfile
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
        if index[pos:] not in (b'', b'\0'):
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
    if blob[pos:] not in (b'', b'\0'):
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
