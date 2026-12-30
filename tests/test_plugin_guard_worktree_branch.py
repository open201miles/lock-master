"""T-20261229-221887041 (2): a lock on one worktree must also stop a push of that worktree's work from a sibling."""
import subprocess
import time

import pytest

from tests.test_plugin_lock_guard import bash, denied, lock_guard, project, write_lock  # noqa: F401
from tests.test_plugin_lock_guard_push_scope import FOREIGN, commit, git


@pytest.fixture
def trees(project):  # noqa: F811
    """A clone with `main` published and two linked worktrees inside it: `other` (its lock) and `sib` (asks)."""
    origin, clone = project / "origin.git", project / "clone"
    origin.mkdir()
    git(origin, "init", "-q", "--bare")
    clone.mkdir()
    git(clone, "init", "-q", "-b", "main")
    git(clone, "remote", "add", "origin", str(origin))
    commit(clone, "a.py")
    git(clone, "push", "-q", "origin", "main")
    other, sib = clone / ".worktrees" / "other", clone / ".worktrees" / "sib"
    git(clone, "worktree", "add", "-q", "-b", "other", str(other))
    git(clone, "worktree", "add", "-q", "-b", "sib", str(sib))
    commit(other, "o.py")
    commit(other, "o2.py")
    commit(sib, "s.py")
    return clone, other, sib


def lock_other(clone, **fields):
    write_lock(clone, "LOCK.w.txt", **{**FOREIGN, "paths_version": "1", "protected_paths": ".worktrees/other", **fields})


THEIRS = ["git push origin other", "git push -u origin other:other", "git push origin HEAD:other",
          "git push origin HEAD:refs/heads/other", "git push origin sib:heads/other", "git push origin other:new",
          "git push origin other~1:new", "git push origin :other", "git push origin --delete other",
          "git push origin --all", "git push origin --mirror", "git push origin sib other",
          "git commit -q --allow-empty -m x && git push origin sib"]
OWN = ["git push", "git push origin sib", "git push -u origin sib", "git push origin HEAD", "git push origin HEAD:new",
       "git push origin --tags", "git push origin HEAD:refs/heads/other-2"]


@pytest.mark.parametrize("cmd", THEIRS)
def test_a_sibling_cannot_push_the_work_of_a_locked_worktree(trees, cmd):
    clone, _other, sib = trees
    lock_other(clone)
    assert denied(bash(cmd, sib))


@pytest.mark.parametrize("cmd", OWN)
def test_a_sibling_still_pushes_its_own_work(trees, cmd):
    clone, _other, sib = trees
    lock_other(clone)
    assert not denied(bash(cmd, sib))


@pytest.mark.parametrize("cmd", ["git push origin other", "git push origin HEAD:other", "git push origin --all"])
def test_without_a_foreign_lock_nothing_changes(trees, cmd):
    clone, _other, sib = trees
    assert not denied(bash(cmd, sib))
    lock_other(clone, created="2020-01-01T00:00:00Z", expires_after="1h")
    assert not denied(bash(cmd, sib))


def test_a_lock_in_the_folder_of_the_worktree_counts_too(trees):
    clone, other, sib = trees
    write_lock(other, "LOCK.txt", **FOREIGN)
    for asking in (clone, sib):
        assert denied(bash("git push origin other", asking))
        assert not denied(bash("git push origin HEAD", asking))


def test_an_upstream_of_that_name_counts(trees):
    clone, _other, sib = trees
    lock_other(clone)
    git(sib, "config", "push.default", "upstream")
    git(sib, "config", "branch.sib.remote", "origin")
    git(sib, "config", "branch.sib.merge", "refs/heads/other")
    assert denied(bash("git push", sib))


def test_work_stacked_on_the_locked_branch_is_held_back_until_that_is_published(trees):
    clone, other, sib = trees
    git(sib, "merge", "-q", "--no-edit", "other")
    lock_other(clone)
    assert denied(bash("git push origin sib", sib))
    git(other, "push", "-q", "origin", "other")
    assert not denied(bash("git push origin sib", sib))


def test_commits_shared_through_the_main_clone_are_nobodys_work(trees):
    clone, other, sib = trees
    commit(clone, "shared.py")
    for tree in (other, sib):
        git(tree, "merge", "-q", "--no-edit", "main")
    lock_other(clone)
    assert not denied(bash("git push origin sib", sib))


def test_out_of_time_is_not_free(trees):
    _clone, _other, sib = trees
    for rest in (None, ["origin", "sib"]):
        assert "in time" in lock_guard.other_worktree_denial(sib, rest, lock_guard.Session({}), time.monotonic() - 1)


@pytest.mark.parametrize("cmd", ["git push", "git push origin sib", "git commit -q --allow-empty -m x && git push"])
def test_an_unborn_branch_elsewhere_blocks_nobody(trees, cmd):
    clone, other, sib = trees
    git(other, "checkout", "-q", "--orphan", "unborn")
    assert not denied(bash(cmd, sib))
    lock_other(clone)
    assert denied(bash("git push origin HEAD:unborn", sib))
    assert not denied(bash("git push origin sib", sib))


def test_git_without_z_for_the_worktree_list(trees, monkeypatch):
    clone, _other, sib = trees
    real = lock_guard._git
    monkeypatch.setattr(lock_guard, "_git", lambda top, *a, until=None: (
        (129, "") if a[:2] == ("worktree", "list") and "-z" in a else real(top, *a, until=until)))
    assert not denied(bash("git push origin other", sib))
    lock_other(clone)
    assert not denied(bash("git push origin sib", sib))
    assert denied(bash("git push origin other", sib))


def test_a_second_remote_changes_nothing(trees):
    clone, other, sib = trees
    git(clone, "remote", "add", "fork", str(clone.parent / "fork.git"))
    lock_other(clone)
    for cmd in ("git push", "git push origin sib", "git push fork sib"):
        assert not denied(bash(cmd, sib)), cmd
    for cmd in ("git push origin other", "git push fork HEAD:other", "git push https://example.com/x.git sib"):
        assert denied(bash(cmd, sib)), cmd
    git(sib, "merge", "-q", "--no-edit", "other")
    git(other, "push", "-q", "origin", "other")
    assert not denied(bash("git push origin sib", sib))
    assert denied(bash("git push fork sib", sib))  # published on origin only


@pytest.mark.parametrize("cmd", ["git push origin other", "git push origin --all", "git push origin HEAD:other"])
def test_a_rebase_in_the_locked_worktree_hides_nothing(trees, cmd):
    clone, other, sib = trees
    commit(clone, "o.py", "conflict")
    with pytest.raises(subprocess.CalledProcessError):
        git(other, "rebase", "-q", "main")
    assert "branch" not in git(other, "worktree", "list", "--porcelain").split(str(other.name), 1)[1].split("\n\n")[0]
    lock_other(clone)
    assert denied(bash(cmd, sib))
    assert not denied(bash("git push origin sib", sib))


def test_config_that_maps_a_branch_to_another_name(trees):
    clone, _other, sib = trees
    lock_other(clone)
    git(sib, "config", "push.default", "upstream")
    git(sib, "config", "branch.sib.remote", "origin")
    git(sib, "config", "branch.sib.merge", "refs/heads/other")
    assert denied(bash("git push origin sib", sib))
    git(sib, "config", "push.default", "simple")
    assert not denied(bash("git push origin sib", sib))
    git(sib, "config", "remote.origin.push", "refs/heads/sib:refs/heads/other")
    assert denied(bash("git push origin sib", sib))


# A push can update a branch without naming it (--all, --branches, push.default=matching). The commit rule says
# nothing when that branch holds no commit of its own, so its name has to count.


@pytest.fixture
def level(trees):
    """Like `trees`, but the locked worktree's branch holds nothing beyond the main clone's HEAD."""
    clone, other, sib = trees
    git(other, "reset", "-q", "--hard", "main")
    lock_other(clone)
    return clone, other, sib


EVERY = ["git push --all", "git push origin --all", "git push --all origin", "git push --branches origin",
         "git push origin --branches", "git push --all --force", "git push --all --force-with-lease origin"]


@pytest.mark.parametrize("cmd", EVERY)
def test_a_push_of_every_branch_updates_the_locked_one(level, cmd):
    _clone, _other, sib = level
    assert denied(bash(cmd, sib))


@pytest.mark.parametrize("cmd", ["git push", "git push origin", "git push -f", "git -c push.default=matching push"])
def test_a_matching_push_updates_the_locked_branch(level, cmd):
    clone, _other, sib = level
    git(clone, "config", "push.default", "matching")
    git(clone, "push", "-q", "origin", "other")  # matching only updates what the remote has
    assert denied(bash(cmd, sib))


@pytest.mark.parametrize("cmd", ["git push origin :", "git push origin +:", "git push origin refs/heads/*:refs/heads/*",
                                 "git push --mirror origin", "git -c push.default=matching push"])
def test_other_ways_to_push_every_branch_stay_denied(level, cmd):
    _clone, _other, sib = level
    assert denied(bash(cmd, sib))


@pytest.mark.parametrize("value", [":", "+:", "refs/heads/*:refs/heads/*", "refs/heads/sib:refs/heads/other"])
def test_configured_refspecs_that_reach_the_locked_branch(level, value):
    clone, _other, sib = level
    git(clone, "config", "remote.origin.push", value)
    assert denied(bash("git push", sib))


def test_unpublished_work_under_a_detached_main_clone(level):
    clone, other, sib = level
    git(clone, "checkout", "-q", "--detach")
    commit(clone, "secret.py")
    git(other, "merge", "-q", "--ff-only", subprocess.check_output(
        ["git", "-C", str(clone), "rev-parse", "HEAD"], text=True).strip())
    assert denied(bash("git push origin --all", sib))


def test_unpublished_work_under_a_local_branch_and_matching(level):
    clone, other, sib = level
    git(clone, "config", "push.default", "matching")
    git(clone, "push", "-q", "origin", "other")
    git(clone, "checkout", "-q", "-b", "local-only")
    commit(clone, "secret.py")
    git(other, "merge", "-q", "--ff-only", "local-only")
    assert denied(bash("git push", sib))


@pytest.mark.parametrize("default", [None, "simple", "current", "matching"])
@pytest.mark.parametrize("cmd", ["git push origin sib", "git push -u origin sib", "git push origin HEAD",
                                 "git push origin --tags", "git push --tags"])
def test_a_sibling_still_pushes_its_own_branch_by_name(level, default, cmd):
    clone, _other, sib = level
    if default:
        git(clone, "config", "push.default", default)
    assert not denied(bash(cmd, sib))


@pytest.mark.parametrize("default", [None, "simple", "current"])
def test_a_sibling_still_pushes_without_words(level, default):
    clone, _other, sib = level
    git(sib, "push", "-q", "-u", "origin", "sib")
    if default:
        git(clone, "config", "push.default", default)
    assert not denied(bash("git push", sib))


def test_the_last_push_default_wins(level):
    clone, _other, sib = level
    git(clone, "config", "--add", "push.default", "matching")
    git(clone, "config", "--add", "push.default", "current")
    assert not denied(bash("git push", sib))


@pytest.mark.parametrize("cmd", ["git push --all origin", "git push"])
def test_every_branch_without_a_foreign_lock_stays_allowed(trees, cmd):
    clone, other, sib = trees
    git(other, "reset", "-q", "--hard", "main")
    git(clone, "config", "push.default", "matching")
    assert not denied(bash(cmd, sib))
    lock_other(clone, created="2020-01-01T00:00:00Z", expires_after="1h")
    assert not denied(bash(cmd, sib))


@pytest.mark.parametrize("key", ["push.autoSetupRemote", "push.followTags"])
def test_an_unrelated_push_setting_does_not_make_the_branch_matching(level, key):
    clone, _other, sib = level
    git(sib, "push", "-q", "-u", "origin", "sib")
    git(clone, "config", key, "true")
    assert not denied(bash("git push", sib))
