"""T-20261229-221887041 (2): a lock on one worktree must also stop a push of that worktree's work from a sibling."""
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
