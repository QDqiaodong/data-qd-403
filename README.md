# GNU ar symbol member reader

`Archive()` reads a seekable regular GNU ar archive with a 32-bit symbol index. It validates each symbol's header offset and resolves GNU long member names. `symbol(b'name')` returns members in index order, including multiple definitions. `content()` reads the selected member's exact bytes. Payloads remain opaque. Thin archives, BSD name encodings and 64-bit symbol tables are outside this profile.

`build_archive(sources, manifests, roots, target)` publishes a self-contained archive from 1–4 priority-ordered binary sources. It only admits manifest objects whose streamed SHA-256 matches, resolves each root and every selected import to a unique in-set definition, rejects sets whose other exports collide, and minimizes total body bytes (then object count, then the lexicographically smallest sorted identity tuple). Members are streamed in fixed chunks (a body larger than 4 MiB never lands fully in memory), unregistered ordinary member bodies are never read, and each registered body byte is read from its source at most twice. The target is written to a sibling temp file and atomically replaced, so an existing target keeps its bytes on any failure. Returns the selected `(source index, body offset)` identities in ascending order, which is also the target member order.

Python 3.11 standard library. The fixture is a synthetic GNU-format archive with opaque test payloads. The demo finds both definitions of `probe`, checks their bytes and rejects a corrupt index offset.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```
