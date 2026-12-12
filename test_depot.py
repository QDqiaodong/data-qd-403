import os
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from io import BytesIO

from archive import Archive, ArchiveBusy, ArchiveError, ArchiveDepot
from sample import member

BIG = 200_000
SHARED_BIG = b"S" * BIG
EXCLUSIVE_BIG = b"E" * BIG
NEW_BIG = b"N" * BIG
SHARED_SMALL = b"DUP-DEF"


def build_archive(members, symbols):
    """Build a GNU ar archive with correctly patched 32-bit symbol offsets."""
    symbol_blob = b"".join(symbol + b"\0" for symbol, _index in symbols)
    placeholder = member(
        "/", struct.pack(">I", len(symbols))
        + struct.pack(">I", 0) * len(symbols)
        + symbol_blob)
    offsets = []
    cursor = 8 + len(placeholder)
    for name, data in members:
        offsets.append(cursor)
        cursor += len(member(name + "/", data))
    index_blob = (
        struct.pack(">I", len(symbols))
        + b"".join(struct.pack(">I", offset) for offset in offsets)
        + symbol_blob)
    index_part = member("/", index_blob)
    assert len(index_part) == len(placeholder)
    parts = [b"!<arch>\n", index_part]
    parts.extend(member(name + "/", data) for name, data in members)
    return b"".join(parts)


def scenario_archives():
    alpha_old = build_archive(
        [("big.o", SHARED_BIG), ("dup.o", SHARED_SMALL)],
        [(b"dup", 0), (b"dup", 1)])
    alpha_current = build_archive(
        [("cur.o", b"ALPHA-CURRENT")], [(b"alpha_cur", 0)])
    beta_old = build_archive(
        [("high.o", EXCLUSIVE_BIG)], [(b"high", 0)])
    beta_current = build_archive(
        [("bcur.o", b"BETA-CURRENT")], [(b"beta_cur", 0)])
    alpha_new = build_archive(
        [("new.o", NEW_BIG), ("newdup.o", SHARED_SMALL)],
        [(b"new", 0), (b"dup", 1)])
    return {
        "alpha_old": alpha_old,
        "alpha_current": alpha_current,
        "beta_old": beta_old,
        "beta_current": beta_current,
        "alpha_new": alpha_new,
    }


def populate(depot, archives):
    depot.publish("alpha", 1, 1, BytesIO(archives["alpha_old"]))
    depot.publish("alpha", 2, 1, BytesIO(archives["alpha_old"]))
    depot.publish("alpha", 3, 100, BytesIO(archives["alpha_current"]))
    depot.publish("beta", 1, 10000, BytesIO(archives["beta_old"]))
    depot.publish("beta", 2, 1, BytesIO(archives["beta_current"]))


def depot_disk_usage(root):
    total = 0
    inodes = set()
    count = 0
    for directory, _dirs, files in os.walk(root):
        for filename in files:
            path = os.path.join(directory, filename)
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                continue
            count += 1
            if info.st_ino not in inodes:
                inodes.add(info.st_ino)
                total += info.st_size
    return total, count


class RecordingSink:
    def __init__(self):
        self.chunks = []

    def write(self, data):
        self.chunks.append(bytes(data))
        return len(data)

    def bytes(self):
        return b"".join(self.chunks)


class SlowSource:
    def __init__(self, data, entered, release):
        self._source = BytesIO(data)
        self.entered = entered
        self.release = release

    def seek(self, offset, whence=0):
        return self._source.seek(offset, whence)

    def tell(self):
        return self._source.tell()

    def read(self, size=-1):
        if not self.entered.is_set():
            self.entered.set()
            self.release.wait(10)
        return self._source.read(size)


class DepotSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.temp.name, "depot")
        self.capacity = 2 * BIG + 4096
        self.archives = scenario_archives()
        self.depot = ArchiveDepot(self.root, self.capacity)
        populate(self.depot, self.archives)

    def tearDown(self):
        self.depot.close()
        self.temp.cleanup()

    def test_shared_body_pair_is_cheapest_feasible_eviction(self):
        before_total, before_count = depot_disk_usage(self.root)
        self.assertLessEqual(before_total, self.capacity + 1 << 20)
        self.assertLessEqual(before_count, 96)

        result = self.depot.publish(
            "alpha", 4, 1, BytesIO(self.archives["alpha_new"]))
        self.assertEqual(result, (("alpha", 1), ("alpha", 2)))
        self.assertEqual(self.depot.current("alpha"), 4)
        self.assertEqual(self.depot.current("beta"), 2)

        total, count = depot_disk_usage(self.root)
        self.assertLessEqual(total, self.capacity + (1 << 20))
        self.assertLessEqual(count, 96)
        self.assertEqual([name for name in os.listdir(os.path.join(self.root, "txn.json"))]
                         if os.path.exists(os.path.join(self.root, "txn.json")) else [], [])

        # Reopen in a new instance and verify committed state.
        depot2 = ArchiveDepot(self.root, self.capacity)
        self.assertEqual(depot2.current("alpha"), 4)
        self.assertEqual(depot2.current("beta"), 2)

        with depot2.checkout("beta", 1) as view:
            members = view.symbol(b"high")
            self.assertEqual(len(members), 1)
            self.assertEqual(view.content(members[0]), EXCLUSIVE_BIG)
            sink = RecordingSink()
            self.assertIsNone(view.export(sink))
            self.assertEqual(sink.bytes(), self.archives["beta_old"])
            Archive(BytesIO(sink.bytes()))

        with depot2.checkout("alpha", 3) as view:
            self.assertEqual(view.content(view.symbol(b"alpha_cur")[0]),
                             b"ALPHA-CURRENT")
            sink = RecordingSink()
            view.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_current"])

        with depot2.checkout("alpha", 4) as view:
            self.assertEqual(view.content(view.symbol(b"new")[0]), NEW_BIG)
            duplicates = view.symbol(b"dup")
            self.assertEqual(len(duplicates), 1)
            self.assertEqual(view.content(duplicates[0]), SHARED_SMALL)
            sink = RecordingSink()
            view.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_new"])

        for identity in (("alpha", 1), ("alpha", 2)):
            with self.assertRaises(ArchiveError):
                depot2.checkout(*identity)
        depot2.close()

    def test_claimed_pair_member_forces_high_cost_exclusive_version(self):
        with self.depot.checkout("alpha", 1) as reader:
            duplicates = reader.symbol(b"dup")
            self.assertEqual(
                [reader.content(member) for member in duplicates],
                [SHARED_BIG, SHARED_SMALL])
            sink = RecordingSink()
            reader.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_old"])

            result = self.depot.publish(
                "alpha", 4, 1, BytesIO(self.archives["alpha_new"]))
            self.assertEqual(result, (("beta", 1),))

            # The old claimed view remains byte-exact after compaction/GC.
            self.assertEqual(
                [reader.content(member) for member in duplicates],
                [SHARED_BIG, SHARED_SMALL])
            sink = RecordingSink()
            reader.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_old"])

        with self.assertRaises(ArchiveError):
            self.depot.checkout("beta", 1)
        with self.depot.checkout("alpha", 2) as view:
            self.assertEqual(view.content(view.symbol(b"dup")[0]), SHARED_BIG)

        total, count = depot_disk_usage(self.root)
        self.assertLessEqual(total, self.capacity + (1 << 20))
        self.assertLessEqual(count, 96)

    def test_paused_source_still_serves_claimed_reader_within_two_seconds(self):
        entered = threading.Event()
        release = threading.Event()
        outcome = {}

        with self.depot.checkout("alpha", 1) as reader:
            members = reader.symbol(b"dup")
            self.assertEqual(len(members), 2)

            def publish():
                try:
                    outcome["value"] = self.depot.publish(
                        "alpha", 4, 1,
                        SlowSource(self.archives["alpha_new"], entered, release))
                except BaseException as exc:  # pragma: no cover - reported below
                    outcome["error"] = exc

            thread = threading.Thread(target=publish, daemon=True)
            thread.start()
            self.assertTrue(entered.wait(10))
            time.sleep(0.05)

            started = time.perf_counter()
            first = reader.content(members[0])
            elapsed = time.perf_counter() - started
            self.assertEqual(first, SHARED_BIG)
            self.assertLess(elapsed, 2.0)
            self.assertEqual(reader.content(members[1]), SHARED_SMALL)

            total, count = depot_disk_usage(self.root)
            self.assertLessEqual(total, self.capacity + (1 << 20))
            self.assertLessEqual(count, 96)

            release.set()
            thread.join(15)
            self.assertFalse(thread.is_alive())
            if "error" in outcome:
                raise outcome["error"]
            # The held alpha/1 claim makes the shared pair impossible to remove.
            self.assertEqual(outcome["value"], (("beta", 1),))

            self.assertEqual(reader.content(members[0]), SHARED_BIG)
            sink = RecordingSink()
            reader.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_old"])

    def test_sigkill_during_source_read_reopens_old_state_and_completes(self):
        new_path = os.path.join(self.temp.name, "alpha-new.a")
        with open(new_path, "wb") as handle:
            handle.write(self.archives["alpha_new"])
        runner = tempfile.mkdtemp(dir=self.temp.name, prefix="runner-")
        marker = os.path.join(runner, "entered")
        script_path = os.path.join(runner, "kill_depot.py")
        project = os.path.dirname(os.path.abspath(__file__))
        script = r'''
import os
import sys
import time

sys.path.insert(0, sys.argv[1])
from archive import ArchiveDepot

root, capacity, source_path, marker = sys.argv[2:6]

class SlowSource:
    def __init__(self, path):
        self._file = open(path, "rb")

    def seek(self, offset, whence=0):
        return self._file.seek(offset, whence)

    def tell(self):
        return self._file.tell()

    def read(self, size=-1):
        with open(marker, "wb") as handle:
            handle.write(b"entered")
        time.sleep(120)
        return self._file.read(size)

depot = ArchiveDepot(root, int(capacity))
depot.publish("alpha", 4, 1, SlowSource(source_path))
'''
        with open(script_path, "w", encoding="ascii") as handle:
            handle.write(script)

        process = subprocess.Popen(
            [sys.executable, "-B", script_path, project, self.root,
             str(self.capacity), new_path, marker],
            cwd=runner, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 10
            while not os.path.exists(marker) and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(os.path.exists(marker))
            time.sleep(0.2)
            os.kill(process.pid, signal.SIGKILL)
            return_code = process.wait(timeout=10)
            self.assertEqual(return_code, -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

        reopened = ArchiveDepot(self.root, self.capacity)
        self.assertEqual(reopened.current("alpha"), 3)
        self.assertEqual(reopened.current("beta"), 2)

        with reopened.checkout("alpha", 3) as view:
            sink = RecordingSink()
            view.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_current"])
        with reopened.checkout("alpha", 1) as view:
            duplicates = view.symbol(b"dup")
            self.assertEqual(
                [view.content(member) for member in duplicates],
                [SHARED_BIG, SHARED_SMALL])
            sink = RecordingSink()
            view.export(sink)
            self.assertEqual(sink.bytes(), self.archives["alpha_old"])
        with reopened.checkout("beta", 1) as view:
            self.assertEqual(view.content(view.symbol(b"high")[0]),
                             EXCLUSIVE_BIG)

        result = reopened.publish(
            "alpha", 4, 1, BytesIO(self.archives["alpha_new"]))
        self.assertEqual(result, (("alpha", 1), ("alpha", 2)))
        self.assertEqual(reopened.current("alpha"), 4)
        reopened.close()


class ClaimProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.temp.name, "depot")
        self.capacity = 2 * BIG + 4096
        self.archives = scenario_archives()
        depot = ArchiveDepot(self.root, self.capacity)
        populate(depot, self.archives)
        depot.close()
        self.project = os.path.dirname(os.path.abspath(__file__))
        self.runner = tempfile.mkdtemp(dir=self.temp.name, prefix="claim-runner-")
        self.script = os.path.join(self.runner, "holder.py")
        with open(self.script, "w", encoding="ascii") as handle:
            handle.write(r'''
import os
import sys
import time

sys.path.insert(0, sys.argv[1])
from archive import ArchiveDepot

project, root, capacity, name, revision, ready, release = sys.argv[1:8]
depot = ArchiveDepot(root, int(capacity))
with depot.checkout(name, int(revision)) as view:
    members = view.symbol(b"dup")
    assert len(members) == 2
    assert len(view.content(members[0])) == 200000
    assert view.content(members[1]) == b"DUP-DEF"
    with open(ready, "wb") as handle:
        handle.write(b"ready")
    while not os.path.exists(release):
        time.sleep(0.02)
''')

    def tearDown(self):
        self.temp.cleanup()

    def test_eight_cross_process_claims_then_killed_reader_releases(self):
        release = os.path.join(self.runner, "release")
        ready_dir = os.path.join(self.runner, "ready")
        os.makedirs(ready_dir)
        processes = []
        ready_paths = []
        for index in range(8):
            ready = os.path.join(ready_dir, f"{index}.ready")
            ready_paths.append(ready)
            process = subprocess.Popen(
                [sys.executable, "-B", self.script, self.project, self.root,
                 str(self.capacity), "alpha", "1", ready, release],
                cwd=self.runner, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            processes.append(process)

        try:
            for ready in ready_paths:
                deadline = time.time() + 15
                while not os.path.exists(ready) and time.time() < deadline:
                    time.sleep(0.02)
                self.assertTrue(os.path.exists(ready))

            depot = ArchiveDepot(self.root, self.capacity)
            with self.assertRaises(ArchiveBusy):
                depot.checkout("alpha", 1)

            os.kill(processes[0].pid, signal.SIGKILL)
            self.assertEqual(processes[0].wait(timeout=10), -signal.SIGKILL)

            # Reopening/checkout sweeps the dead holder's flock-protected file.
            with depot.checkout("alpha", 1) as view:
                self.assertEqual(
                    view.content(view.symbol(b"dup")[0]), SHARED_BIG)

            with open(release, "wb"):
                pass
            for process in processes[1:]:
                return_code = process.wait(timeout=20)
                self.assertEqual(return_code, 0)
            depot.close()
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass


class DepotValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.temp.name, "depot")

    def tearDown(self):
        self.temp.cleanup()

    def test_constructor_and_arguments(self):
        for capacity in (0, -1, 11 << 20, 1.0, True, "1", None):
            with self.assertRaises(ArchiveError):
                ArchiveDepot(self.root, capacity)

        depot = ArchiveDepot(self.root, 1 << 20)
        for name in ("", "a" * 33, "bad/name", "bad name", "名前"):
            with self.assertRaises(ArchiveError):
                depot.publish(name, 0, 1, BytesIO(b""))
        for revision in (-1, 2147483648, 1.0, True, "1"):
            with self.assertRaises(ArchiveError):
                depot.publish("lib", revision, 1, BytesIO(b""))
        for cost in (0, 10001, 1.0, True, "1"):
            with self.assertRaises(ArchiveError):
                depot.publish("lib", 0, cost, BytesIO(b""))
        depot.close()

    def test_invalid_archive_and_busy_leave_state_unchanged(self):
        depot = ArchiveDepot(self.root, 1)
        with self.assertRaises(ArchiveError):
            depot.publish("lib", 0, 1, BytesIO(b"not an ar archive"))
        self.assertIsNone(depot.current("lib"))

        tiny_archive = build_archive(
            [("x.o", b"x" * 100)], [(b"x", 0)])
        with self.assertRaises(ArchiveBusy):
            depot.publish("lib", 0, 1, BytesIO(tiny_archive))
        self.assertIsNone(depot.current("lib"))
        self.assertEqual(os.listdir(os.path.join(self.root, "plans")), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "packs")), [])
        depot.close()

    def test_revision_must_advance(self):
        depot = ArchiveDepot(self.root, 1 << 20)
        raw = build_archive([("x.o", b"x")], [(b"x", 0)])
        self.assertEqual(depot.publish("lib", 5, 2, BytesIO(raw)), ())
        self.assertEqual(depot.current("lib"), 5)
        with self.assertRaises(ArchiveError):
            depot.publish("lib", 5, 2, BytesIO(raw))
        with self.assertRaises(ArchiveError):
            depot.publish("lib", 4, 2, BytesIO(raw))
        self.assertEqual(depot.current("lib"), 5)
        depot.close()


if __name__ == "__main__":
    unittest.main()
