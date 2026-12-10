# GNU ar symbol member reader

`Archive()` reads a seekable regular GNU ar archive with a 32-bit symbol index. It validates each symbol's header offset and resolves GNU long member names. `symbol(b'name')` returns members in index order, including multiple definitions. `content()` reads the selected member's exact bytes. Payloads remain opaque. Thin archives, BSD name encodings and 64-bit symbol tables are outside this profile.

Python 3.11 standard library. The fixture is a synthetic GNU-format archive with opaque test payloads. The demo finds both definitions of `probe`, checks their bytes and rejects a corrupt index offset.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```
