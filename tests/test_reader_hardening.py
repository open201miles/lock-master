"""Field injection through line separators, sibling worktrees, long Windows paths, pointer marks."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for folder in ("team-lock", "pure-locking", "reference"):
    sys.path.insert(0, str(ROOT / folder))

import bulk_lock  # noqa: E402
import lock_create  # noqa: E402
import lock_push_guard  # noqa: E402
import lock_scan  # noqa: E402
import lock_status  # noqa: E402
import lock_utils  # noqa: E402
import prune_stale_locks  # noqa: E402
import _lock_master_team as team  # noqa: E402

BREAKS = ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"]
STAMP = lock_utils.created_utc_iso()


def body(**fields):
    fields = {"owner": "holder@HOST", "created": STAMP, "expires_after": "24h", **fields}
    return "".join(f"{key}: {value}\n" for key, value in fields.items())


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   cwd=cwd, check=True, capture_output=True)


def check(path, capsys, roots=None):
    capsys.readouterr()
    code = lock_scan._check_dir(Path(path), True, False, roots)
    return code, json.loads(capsys.readouterr().out)


# --- line separators -------------------------------------------------------

@pytest.mark.parametrize("sep", BREAKS)
def test_free_text_cannot_add_fields(tmp_path, sep):
    lock = tmp_path / "LOCK.area.txt"
    evil = sep.join(["x", "owner: attacker@HOST", "expires_after: 1m", "paths_version: 1", "protected_paths: none"])
    lock.write_text(body(purpose=evil), encoding="utf-8")
    data = lock_utils.parse_lock_file(lock)
    assert (data["owner"], data["expires_after"]) == ("holder@HOST", "24h")
    assert "protected_paths" not in data
    assert lock_utils.protected_relative_paths(lock) is None
    assert lock_push_guard._parse_lock_text(lock.read_text(encoding="utf-8"))["owner"] == "holder@HOST"


@pytest.mark.parametrize("field", ["removable_by: user", "type: user", "type: condition", "owner: LOCK.user", "x"])
@pytest.mark.parametrize("sep", BREAKS)
def test_unclear_lock_holds_off_its_own_owner(tmp_path, monkeypatch, sep, field):
    monkeypatch.syspath_prepend(str(ROOT / "plugin"))
    import lock_guard

    lock = tmp_path / "LOCK.txt"
    lock.write_text(body(owner="claude-code@HOST", operations="push", purpose=f"freeze{sep}{field}"), encoding="utf-8")
    for op in ("edit", "push"):
        assert lock_guard.decide(lock, op, ["claude-code@host"], "HOST") == "block"
    assert "unclear fields" in lock_guard.describe(lock)
    assert lock_utils.is_protected_lock(lock) and not lock_utils.is_prunable(lock)
    lock.write_text(body(owner="claude-code@HOST", purpose="freeze"), encoding="utf-8")
    assert lock_guard.decide(lock, "edit", ["claude-code@host"], "HOST") == "own"
    assert "unclear fields" not in lock_guard.describe(lock)
    assert not lock_utils.is_protected_lock(lock)


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_ordinary_line_ends_still_separate_fields(tmp_path, newline):
    text = body(scope="area").replace("\n", newline)
    assert lock_utils._parse_lock_text(text)["scope"] == "area"
    assert lock_utils.lock_lines(text) == text.splitlines() == team._lock_lines(text)


@pytest.mark.parametrize("text", ["", "\n", "a", "a\n", "a\n\n", "\r\na"])
def test_lock_lines_matches_splitlines_for_ordinary_text(text):
    assert lock_utils.lock_lines(text) == text.splitlines() == team._lock_lines(text)


@pytest.mark.parametrize("sep", [*BREAKS, "\n", "\r"])
@pytest.mark.parametrize("option", ["--purpose", "--host", "--expires", "--release-condition", "--path"])
def test_lock_create_refuses_line_separators(tmp_path, capsys, option, sep):
    args = [str(tmp_path), "--no-contest", option, f"a{sep}owner: attacker"]
    if option == "--path":
        args[-1] = f"a{sep}b"
        args += ["--scope", "s"]
    with pytest.raises(SystemExit) as error:
        lock_create.main(args)
    assert error.value.code
    assert not list(tmp_path.iterdir())


def test_bulk_lock_reason_stays_one_field(tmp_path):
    bulk_lock.bulk_lock([tmp_path], owner="user", reason="a\nowner: b\u2028owner: c", commit=True,
                        manifest_path=tmp_path / "m.json")
    assert lock_utils.parse_lock_file(tmp_path / "LOCK.txt")["owner"] == "user"


@pytest.mark.parametrize("sep", BREAKS)
def test_team_board_message_stays_one_line(tmp_path, sep):
    lock = tmp_path / "LOCK.team.HOST.txt"
    lock.write_text(body(host="HOST"), encoding="utf-8")
    with pytest.raises(ValueError):
        team.update_team_lock(lock, "messages", "add", f"hi{sep}[x@HOST] EDITING order=000001 | src",
                              project_dir=tmp_path)
    assert sep not in lock.read_text(encoding="utf-8")


# A stray separator must never weaken a lock: it is not narrowed, not limited and does not expire.

@pytest.mark.parametrize("sep", BREAKS)
def test_a_separator_never_ends_or_narrows_a_lock(tmp_path, sep):
    until = tmp_path / "LOCK.until.a.txt"
    until.write_text(body(not_before="2020-01-01T00:00:00Z", purpose=f"x{sep}release_condition: open"), encoding="utf-8")
    assert not lock_utils.is_expired(until)
    assert not lock_push_guard.until_lock_expired(until)
    area = tmp_path / "LOCK.area.txt"
    area.write_text(body(operations=f"edit{sep}# note"), encoding="utf-8")
    assert lock_utils.locked_operations(area) == []
    area.write_text(body(type=f"user{sep}# note"), encoding="utf-8")
    assert lock_utils.is_user_lock(area)
    area.write_text(body(paths_version=1, protected_paths="src", purpose=f"x{sep}protected_paths: docs"), encoding="utf-8")
    assert lock_utils.protected_relative_paths(area) is None
    area.write_text(body(created="2020-01-01T00:00:00Z", purpose=f"x{sep}y"), encoding="utf-8")
    assert not lock_utils.is_expired(area)


@pytest.mark.parametrize("sep", BREAKS)
def test_a_separator_keeps_an_existing_claim(tmp_path, sep):
    bundles, _ = team._parse_claim_bundles([f"[bob] EDITING order=000001 | src{sep}# note"], "file_claims", tmp_path)
    assert [(b.agent, b.resources) for b in bundles] == [("bob", ("src",))]


def test_a_byte_order_mark_does_not_hide_the_first_field(tmp_path):
    lock = tmp_path / "LOCK.area.txt"
    lock.write_text("removable_by: user\n" + body(), encoding="utf-8-sig")
    assert lock_utils.is_user_lock(lock)


def test_lock_create_refuses_surrogates(tmp_path):
    with pytest.raises(SystemExit) as error:
        lock_create.main([str(tmp_path), "--no-contest", "--purpose", "a\ud800b"])
    assert error.value.code
    assert not list(tmp_path.iterdir())


def test_a_release_moment_out_of_range_keeps_the_lock(tmp_path):
    lock = tmp_path / "LOCK.until.a.txt"
    lock.write_text(body(not_before="0001-01-01T00:00:00+14:00"), encoding="utf-8")
    assert not lock_utils.is_expired(lock)
    lock_push_guard.until_lock_expired(lock)  # must not raise


# --- sibling worktrees -----------------------------------------------------

@pytest.fixture
def clone(tmp_path):
    main = tmp_path / "repo"
    main.mkdir()
    git(main, "init", "-q")
    (main / "src").mkdir()
    (main / "src" / "a.txt").write_text("a", encoding="utf-8")
    git(main, "add", "-A")
    git(main, "commit", "-qm", "init")
    git(main, "worktree", "add", "-q", "--detach", str(main / ".worktrees" / "other"))
    git(main, "worktree", "add", "-q", "--detach", str(tmp_path / "mine"))
    return main.resolve(), (tmp_path / "mine").resolve()


def states(path, capsys):
    return (check(path, capsys)[0], bool(lock_utils.active_locks_for_path(path)),
            bool(lock_status.check_project_status(path)))


@pytest.mark.parametrize("paths", [".worktrees/other", ".worktrees/other/src", ".worktrees/other|.worktrees/other/src"])
def test_lock_on_another_worktree_leaves_its_siblings_free(clone, capsys, paths):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=paths), encoding="utf-8")
    assert states(mine, capsys) == (0, False, False)
    assert states(mine / "src", capsys) == (0, False, False)
    assert states(main / ".worktrees" / "other", capsys) == (1, True, True)
    assert check(main, capsys)[0] == 1


@pytest.mark.parametrize("fields", [
    {},
    {"paths_version": 1, "protected_paths": "src"},
    {"paths_version": 1, "protected_paths": ".worktrees/other|src"},
    {"paths_version": 1, "protected_paths": ".worktrees"},
    {"paths_version": 1, "protected_paths": ".worktrees/unknown"},
    {"paths_version": 1, "protected_paths": ".worktrees/other2"},
    {"paths_version": 2, "protected_paths": ".worktrees/other"},
    {"paths_version": 1, "protected_paths": ".worktrees/other/../../src"},
])
def test_any_other_lock_in_the_main_clone_still_binds(clone, capsys, fields):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(**fields), encoding="utf-8")
    assert states(mine, capsys) == (1, True, True)


@pytest.mark.parametrize("name", ["LOCK.user.o.txt", "LOCK.condition.o.txt", "LOCK.until.o.txt", "LOCK.txt"])
def test_protected_and_whole_locks_never_shrink(clone, capsys, name):
    main, mine = clone
    paths = {} if name == "LOCK.txt" else {"paths_version": 1, "protected_paths": ".worktrees/other"}
    (main / name).write_text(body(**paths), encoding="utf-8")
    assert states(mine, capsys) == (1, True, True)


def test_a_folder_that_only_looks_like_a_worktree_still_binds(clone, capsys):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/fake"), encoding="utf-8")
    fake = main / ".worktrees" / "fake"
    fake.mkdir()
    shutil.copy(main / ".worktrees" / "other" / ".git", fake / ".git")
    assert states(mine, capsys) == (1, True, True)


def test_a_removed_worktree_still_binds(clone, capsys):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/other"), encoding="utf-8")
    shutil.rmtree(main / ".worktrees" / "other")
    assert states(mine, capsys) == (1, True, True)


def test_unreadable_worktree_list_keeps_the_lock(clone, monkeypatch):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/other"), encoding="utf-8")
    monkeypatch.setattr(lock_utils, "_read_git", lambda *a: (_ for _ in ()).throw(OSError("no git")))
    assert lock_utils.main_clone_locks(main, mine.parent / "repo", mine)


def test_a_worktree_with_a_folder_of_the_same_name_stays_bound(clone, capsys):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/other/src"), encoding="utf-8")
    (mine / ".worktrees" / "other" / "src").mkdir(parents=True)
    assert states(mine, capsys) == (1, True, True)


def test_an_ordinary_clone_in_place_of_a_worktree_still_binds(clone, capsys):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/other"), encoding="utf-8")
    foreign = mine.parent / "foreign.git"
    git(mine.parent, "init", "-q", "--bare", str(foreign))
    (main / ".worktrees" / "other" / ".git").unlink()  # hidden on Windows: cannot be overwritten
    (main / ".worktrees" / "other" / ".git").write_text(f"gitdir: {foreign}\n", encoding="utf-8")
    assert lock_utils._linked_worktrees_below(main) == []
    assert lock_utils.main_clone_locks(main, main, mine)


def test_a_failing_second_lookup_keeps_the_lock(clone, monkeypatch):
    main, mine = clone
    (main / "LOCK.o.txt").write_text(body(paths_version=1, protected_paths=".worktrees/other"), encoding="utf-8")
    others = lock_utils._linked_worktrees_below(main)
    monkeypatch.setattr(lock_utils, "_linked_worktrees_below", lambda *_: others)
    monkeypatch.setattr(lock_utils.os.path, "lexists", lambda *_: (_ for _ in ()).throw(PermissionError("denied")))
    assert lock_utils.main_clone_locks(main, main, mine)


# --- long Windows paths ----------------------------------------------------

@pytest.fixture
def deep(tmp_path):
    prefix = "\\\\?\\" if os.name == "nt" else ""
    path = prefix + str(tmp_path.resolve() / "deep")
    os.mkdir(path)
    levels = []
    for _ in range(8):
        path = os.path.join(path, "n" * 45)
        os.mkdir(path)
        levels.append(path)
    yield tmp_path.resolve() / "deep", levels
    shutil.rmtree(prefix + str(tmp_path.resolve() / "deep"))


@pytest.mark.parametrize("name", ["LOCK.txt", "LOCK.user.txt", "LOCK." + "s" * 80 + ".txt"])
@pytest.mark.parametrize("level", range(8))
def test_locks_in_long_paths_are_found(deep, capsys, level, name):
    root, levels = deep
    assert check(root, capsys)[1]["descendants_complete"] is True
    assert check(root, capsys)[0] == 0
    lock = os.path.join(levels[level], name)
    with open(lock, "w", encoding="utf-8") as handle:
        handle.write(body())
    code, result = check(root, capsys)
    assert code == 1
    assert [row["path"] for row in result["locks"]] == [lock.removeprefix("\\\\?\\")]


@pytest.mark.skipif(os.name != "nt", reason="only Windows limits the path length")
def test_a_long_target_is_undetermined_instead_of_missing(deep, capsys):
    root, levels = deep
    target = Path(levels[-1].removeprefix("\\\\?\\"))
    if target.exists():
        pytest.skip("this Windows has long paths enabled")
    code, result = check(target, capsys)
    assert (code, result["error"], result["descendants_complete"]) == (1, "target-path-too-long", False)
    code, result = check(target / "missing", capsys)
    assert (code, result["error"]) == (2, "target-not-found")


def test_expired_lock_in_a_long_path_is_not_active(deep, capsys):
    root, levels = deep
    with open(os.path.join(levels[-1], "LOCK.txt"), "w", encoding="utf-8") as handle:
        handle.write(body(created="2020-01-01T00:00:00Z"))
    assert check(root, capsys)[0] == 0


def test_prune_handles_locks_in_long_paths(deep):
    """Only the expired agent lock goes; active, user-owned and mtime-dated locks stay."""
    root, levels = deep
    old = {"created": "2020-01-01T00:00:00Z"}
    bodies = {"LOCK.old.txt": body(**old), "LOCK.live.txt": body(), "LOCK.user.txt": body(**old),
              "LOCK.theirs.txt": body(removable_by="user", **old), "LOCK.empty.txt": ""}
    for name, text in bodies.items():
        with open(os.path.join(levels[-1], name), "w", encoding="utf-8") as handle:
            handle.write(text)
    config = {"roots": [{"path": str(root), "max_depth": 12}], "skip_dirs": []}
    assert prune_stale_locks.prune(config, dry_run=True) == 1
    assert set(os.listdir(levels[-1])) == set(bodies)
    assert prune_stale_locks.prune(config) == 1
    assert set(os.listdir(levels[-1])) == set(bodies) - {"LOCK.old.txt"}


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows feature")
def test_junction_in_a_long_path_stays_undetermined(deep, tmp_path, capsys):
    import _winapi
    root, levels = deep
    outside = tmp_path / "outside"
    outside.mkdir()
    link = levels[-1] + "\\link"
    _winapi.CreateJunction(str(outside), link)
    try:
        code, result = check(root, capsys)
        assert code == 1 and result["descendants_complete"] is False
    finally:
        os.rmdir(link)


@pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
def test_extended_path_forms():
    long = "x" * 250
    assert str(lock_utils.extended_path(Path("C:/" + long))) == "\\\\?\\C:\\" + long
    assert str(lock_utils.extended_path(Path("//srv/share/" + long))) == "\\\\?\\UNC\\srv\\share\\" + long
    for same in (Path("C:/short"), Path("rel/" + long), Path("\\\\?\\C:\\" + long)):
        assert lock_utils.extended_path(same) is same


@pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
def test_extended_path_keeps_what_windows_would_resolve():
    long = "x" * 250
    assert str(lock_utils.extended_path(Path(f"C:/a/../{long}"))) == "\\\\?\\C:\\" + long
    assert str(lock_utils.extended_path(Path(f"C:/a./{long}"))) == "\\\\?\\C:\\a\\" + long
    device = Path("\\\\.\\C:\\" + long)
    assert lock_utils.extended_path(device) is device
    assert str(lock_utils.extended_path(Path("C:/" + "\U0001f512" * 130))).startswith("\\\\?\\")


# --- no_mirror in a pointer ------------------------------------------------

ORIGIN = "https://github.com/acme/tool.git"


def pointer_status(tmp_path, pointer, origin=ORIGIN, folder="tool"):
    repos = tmp_path / "repos"
    clone = repos / folder
    clone.mkdir(parents=True)
    git(clone, "init", "-q")
    if origin:
        git(clone, "remote", "add", "origin", origin)
    mirror = tmp_path / "drive" / "tool"
    mirror.mkdir(parents=True)
    (mirror / lock_utils.REPO_POINTER_NAME).write_text(json.dumps({"no_mirror": True, **pointer}), encoding="utf-8")
    config = {"clone_roots": [str(repos)], "index_path": str(tmp_path / "index.json")}
    index = lock_utils.build_twin_index([mirror], config)
    Path(config["index_path"]).write_text(json.dumps(index), encoding="utf-8")
    return lock_utils.twin_dirs_for_path(clone.resolve(), config)


@pytest.mark.parametrize("pointer", [
    {"repo_id": "acme/tool"}, {"remote": ORIGIN}, {"repo_id": "acme/tool", "remote": ORIGIN},
    {"remote": "git@github.com:acme/tool.git"},
])
def test_pointer_mark_frees_its_own_repository(tmp_path, pointer):
    assert pointer_status(tmp_path, {"repo_name": "tool", **pointer}) == ([], "ok")


@pytest.mark.parametrize("pointer,origin", [
    ({"repo_id": "acme/tool"}, "https://github.com/other/tool.git"),
    ({"repo_id": "acme/tool"}, "https://gitlab.example/acme/tool.git"),
    ({"remote": ORIGIN}, None),
    ({}, ORIGIN),
    ({"remote": "somewhere"}, ORIGIN),
    ({"repo_id": "acme/tool", "remote": "https://github.com/other/tool.git"}, ORIGIN),
])
def test_pointer_mark_does_not_free_anything_else(tmp_path, pointer, origin):
    twins, status = pointer_status(tmp_path, {"repo_name": "tool", **pointer}, origin)
    assert twins == [] and status in ("index-unmapped", "index-unresolved")


def test_pointer_path_alone_does_not_free_another_repository(tmp_path):
    clone = tmp_path / "repos" / "renamed"
    twins, status = pointer_status(tmp_path, {"repo_id": "acme/tool", "clone_path": str(clone)},
                                   "https://github.com/other/thing.git", "renamed")
    assert status in ("index-unmapped", "index-unresolved")


def test_a_name_cached_by_an_older_version_does_not_free_a_clone(tmp_path):
    clone = tmp_path / "repos" / "tool"
    clone.mkdir(parents=True)
    git(clone, "init", "-q")
    config = {"clone_roots": [str(tmp_path / "repos")], "index_path": str(tmp_path / "index.json")}
    index = lock_utils.build_twin_index([], config)
    Path(config["index_path"]).write_text(json.dumps({**index, "no_mirror": ["tool"]}), encoding="utf-8")
    assert lock_utils.twin_dirs_for_path(clone.resolve(), config)[1] == "index-unmapped"
    assert lock_utils.twin_dirs_for_path(clone.resolve(), {**config, "no_mirror": ["tool"]}) == ([], "ok")
