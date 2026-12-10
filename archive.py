"""Resolve symbol members in the 32-bit GNU ar index format."""

from dataclasses import dataclass
from struct import iter_unpack, unpack_from

MAGIC = b'!<arch>\n'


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
        if self.end > 64 << 20 or self.read(0, 8) != MAGIC:
            raise ArchiveError('expected bounded regular ar archive')
        titles = None
        index = None
        entries = {}
        pos = 8
        for _ in range(8192):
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
                if size > 1 << 20 or (name == b'/' and index is not None) or (name == b'//' and titles is not None):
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
        count, = unpack_from('>I', index)
        start = 4 + count * 4
        if count > 65536 or start > len(index):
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
        if member.size > 4 << 20 or member not in self.members.values():
            raise ArchiveError('unknown or excessive member')
        return self.read(member.offset, member.size)
