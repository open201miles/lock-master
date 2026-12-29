"""Fault injection for the write paths that carry lock data (T-20261208-625953701).

A write that breaks half way must not lose the target, must not report success, must not
leave a temporary file and must not leave a half-written or ownerless LOCK behind.
Paths: lock_create (exclusive create, --force overwrite), lock_scan._atomic_write_text
(cache, twin index) and the Team-Lock replace (_lock_master_team._atomic_write).

Already covered elsewhere and not repeated here: replace failure of the cache, rooms and
profile writers (test_watcher_hardening_followup) and of the Team-Lock
(test_team_lock). Left out on purpose: plugin/lock_guard._save (best effort by design,
losing the state only means "trust on first use"), bulk_lock (no atomic contract yet).
"""
from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

import pytest

import team_lock  # noqa: F401  # first: it puts team-lock/ on the import path
import _lock_master_team as team_impl
import lock_create
import lock_scan
from team_lock import TEAM_SECTIONS, acquire_os_lock, release_os_lock, update_team_lock

ENOSPC = OSError(errno.ENOSPC, "No space left on device")
EIO = OSError(errno.EIO, "Input/output error")
DENIED = PermissionError(errno.EACCES, "Permission denied")


class _FailingWrite:
    """Proxy for a file object: the first `after` characters go through, then write() raises."""

    def __init__(self, real, error: OSError, after: int = 0, on_fail=None):
        self._real, self._error, self._after, self._on_fail = real, error, after, on_fail

    def write(self, data):
        if self._after:
            self._real.write(data[: self._after])
            self._real.flush()
        if self._on_fail:
            self._on_fail()
        raise self._error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _fail_exclusive_create(monkeypatch, error, after=0, on_fail=None, modes=("x",)):
    """Path.open() in a write mode hands out a file whose write breaks; reads stay real."""
    real_open = Path.open

    def fake(self, mode="r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        return _FailingWrite(handle, error, after, on_fail) if mode in modes else handle

    monkeypatch.setattr(Path, "open", fake)


def _fail_temp_write(monkeypatch, module, error, after=0):
    real = module.tempfile.NamedTemporaryFile

    def fake(*args, **kwargs):
        return _FailingWrite(real(*args, **kwargs), error, after)

    monkeypatch.setattr(module.tempfile, "NamedTemporaryFile", fake)


def _create(project: Path, *extra: str) -> int:
    return lock_create.main([str(project), "--owner", "fault-test", "--no-contest", *extra])


def _leftovers(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.endswith(".tmp"))


# --- lock_create: exclusive create, then write ---------------------------------------------

@pytest.mark.parametrize("after", [0, 25], ids=["nothing-written", "half-written"])
def test_create_write_failure_leaves_no_lock(tmp_path, monkeypatch, after):
    _fail_exclusive_create(monkeypatch, ENOSPC, after=after)
    with pytest.raises(OSError) as failure:
        _create(tmp_path)
    assert failure.value.errno == errno.ENOSPC
    assert not (tmp_path / "LOCK.txt").exists(), "an empty or half-written LOCK blocks the area for nobody"
    assert _leftovers(tmp_path) == []


def test_create_failure_keeps_a_lock_that_is_not_provably_ours(tmp_path, monkeypatch):
    target = tmp_path / "LOCK.txt"
    foreign = "owner: someone-else\nhost: OTHER\nfence: 1\n"
    _fail_exclusive_create(
        monkeypatch, ENOSPC, on_fail=lambda: target.write_text(foreign, encoding="utf-8"))
    with pytest.raises(OSError):
        _create(tmp_path)
    assert target.read_text(encoding="utf-8") == foreign


@pytest.mark.parametrize("error", [KeyboardInterrupt(), MemoryError()], ids=["ctrl-c", "memory"])
def test_create_interrupted_write_leaves_no_lock(tmp_path, monkeypatch, error):
    _fail_exclusive_create(monkeypatch, error, after=25)
    with pytest.raises(type(error)):
        _create(tmp_path)
    assert not (tmp_path / "LOCK.txt").exists()


def test_create_unencodable_purpose_leaves_no_lock(tmp_path):
    with pytest.raises(SystemExit) as error:
        _create(tmp_path, "--purpose", "broken " + chr(0xD800))
    assert error.value.code
    assert not (tmp_path / "LOCK.txt").exists()


def test_create_failure_cleans_up_although_a_reader_blocks_the_delete(tmp_path, monkeypatch):
    real_unlink, refused = Path.unlink, []

    def busy_unlink(self, *args, **kwargs):
        if self.name == "LOCK.txt" and len(refused) < 3:
            refused.append(1)
            raise DENIED  # WinError 32: another process has the file open
        return real_unlink(self, *args, **kwargs)

    _fail_exclusive_create(monkeypatch, ENOSPC, after=25)
    monkeypatch.setattr(Path, "unlink", busy_unlink)
    monkeypatch.setattr(lock_create.time, "sleep", lambda _seconds: None)
    with pytest.raises(OSError) as failure:
        _create(tmp_path)
    assert failure.value.errno == errno.ENOSPC and len(refused) == 3
    assert not (tmp_path / "LOCK.txt").exists()


# --- lock_create --force: overwrite of an existing lock ------------------------------------

def _existing_lock(project: Path) -> bytes:
    assert _create(project, "--purpose", "first") == 0
    return (project / "LOCK.txt").read_bytes()


@pytest.mark.parametrize("fault", ["write-enospc", "replace-denied"])
def test_force_overwrite_failure_keeps_old_lock(tmp_path, monkeypatch, fault):
    before = _existing_lock(tmp_path)
    if fault == "write-enospc":
        # whichever way --force writes (Path.write_text in place or a temporary file), the write breaks half way
        _fail_exclusive_create(monkeypatch, ENOSPC, after=10, modes=("x", "w"))
        _fail_temp_write(monkeypatch, lock_scan, ENOSPC, after=10)
    else:
        monkeypatch.setattr(os, "replace", lambda s, d: (_ for _ in ()).throw(DENIED))
    with pytest.raises(OSError):
        _create(tmp_path, "--force", "--purpose", "second")
    assert (tmp_path / "LOCK.txt").read_bytes() == before
    assert _leftovers(tmp_path) == []


@pytest.fixture
def read_only():
    """Write-protect a file for the test; give the bit back so that the folder can be removed."""
    paths = []

    def protect(path: Path) -> Path:
        path.chmod(stat.S_IREAD)
        paths.append(path)
        if os.access(path, os.W_OK):
            pytest.skip("this account ignores write protection")
        return path

    yield protect
    for path in paths:
        path.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_force_does_not_replace_a_write_protected_lock(tmp_path, read_only):
    before = _existing_lock(tmp_path)
    read_only(tmp_path / "LOCK.txt")
    with pytest.raises(SystemExit, match="write-protected"):
        _create(tmp_path, "--force", "--purpose", "second")
    assert (tmp_path / "LOCK.txt").read_bytes() == before
    assert _leftovers(tmp_path) == []


# --- lock_scan._atomic_write_text (cache, twin index) --------------------------------------

def test_atomic_write_text_read_only_target_leaves_no_temporary_file(tmp_path, monkeypatch, read_only):
    target = tmp_path / "LOCK-CACHE.TEST.md"
    target.write_bytes(b"# old cache\n")
    read_only(target)
    monkeypatch.setattr(os, "replace", lambda s, d: (_ for _ in ()).throw(DENIED))  # what Windows does by itself
    with pytest.raises(OSError):
        lock_scan._atomic_write_text(target, "# new cache\n")
    assert target.read_bytes() == b"# old cache\n"
    assert _leftovers(tmp_path) == []



@pytest.mark.parametrize("fault", ["write-enospc", "replace-denied"])
def test_atomic_write_text_failure_keeps_target(tmp_path, monkeypatch, fault):
    target = tmp_path / "LOCK-CACHE.TEST.md"
    target.write_bytes(b"# old cache\n")
    if fault == "write-enospc":
        _fail_temp_write(monkeypatch, lock_scan, ENOSPC, after=4)
    else:
        monkeypatch.setattr(os, "replace", lambda s, d: (_ for _ in ()).throw(DENIED))
    with pytest.raises(OSError):
        lock_scan._atomic_write_text(target, "# new cache\n")
    assert target.read_bytes() == b"# old cache\n"
    assert _leftovers(tmp_path) == []


# --- Team-Lock replace -----------------------------------------------------------------------

@pytest.mark.parametrize("fault", ["write-enospc", "fsync-eio", "replace-denied"])
def test_team_lock_update_failure_keeps_lock(tmp_path, monkeypatch, fault):
    lock = tmp_path / "LOCK.team.LAPTOP.txt"
    lock.write_text("owner: tester\nhost: LAPTOP\n\n" + TEAM_SECTIONS, encoding="utf-8")
    fd, guard = acquire_os_lock(lock)  # create the guard first: its own fsync must not trip the fault
    release_os_lock(fd, guard)
    before = lock.read_bytes()
    if fault == "write-enospc":
        _fail_temp_write(monkeypatch, team_impl, ENOSPC, after=8)
    elif fault == "fsync-eio":
        monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(EIO))
    else:
        monkeypatch.setattr(os, "replace", lambda s, d: (_ for _ in ()).throw(DENIED))
    with pytest.raises(OSError):
        update_team_lock(lock, "file_claims", "claim", "agent-1", ["src"], project_dir=tmp_path)
    assert lock.read_bytes() == before
    assert _leftovers(tmp_path) == []
