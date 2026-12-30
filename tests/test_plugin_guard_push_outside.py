"""Pushes against a locked worktree outside the main clone, and push settings that must not widen a plain push."""
import pytest

from tests.test_plugin_guard_worktree_branch import trees  # noqa: F401
from tests.test_plugin_lock_guard import bash, denied, project, write_lock  # noqa: F401
from tests.test_plugin_lock_guard_push_scope import FOREIGN, git


@pytest.fixture
def outside(trees):  # noqa: F811
    """`other` sits next to the main clone and carries its lock file itself."""
    clone, other, sib = trees
    moved = clone.parent / "outside"
    git(clone, "worktree", "move", str(other), str(moved))
    write_lock(moved, "LOCK.txt", **FOREIGN)
    return clone, moved, sib


@pytest.mark.parametrize("cmd", ["git push --all --force origin", "git push origin --all --force-with-lease",
                                 "git push --mirror origin", "git push origin :other", "git push origin --delete other"])
def test_an_unreadable_push_asks_worktrees_outside_the_main_clone(outside, cmd):
    _clone, _other, sib = outside
    assert denied(bash(cmd, sib))


def test_a_forced_matching_push_asks_worktrees_outside_too(outside):
    clone, _other, sib = outside
    git(clone, "config", "push.default", "matching")
    assert denied(bash("git push -f", sib))


@pytest.mark.parametrize("cmd", ["git push origin sib", "git push --all origin --force", "git push --mirror origin"])
def test_an_outside_worktree_without_a_foreign_lock_stops_nothing(outside, cmd):
    _clone, other, sib = outside
    (other / "LOCK.txt").unlink()
    assert not denied(bash(cmd, sib))


@pytest.mark.parametrize("key", ["push.autoSetupRemote", "push.followTags"])
def test_a_setting_that_adds_no_branch_keeps_a_plain_push_plain(trees, key):  # noqa: F811
    clone, other, sib = trees
    git(sib, "push", "-q", "-u", "origin", "sib")
    write_lock(other, "LOCK.txt", **FOREIGN)
    git(clone, "config", key, "true")
    assert not denied(bash("git push", sib))


@pytest.fixture(params=["own commits", "level with main"])
def matching(request, trees):  # noqa: F811
    clone, other, sib = trees
    if request.param == "level with main":
        git(other, "reset", "-q", "--hard", "main")
    git(clone, "config", "push.default", "matching")
    write_lock(other, "LOCK.txt", **FOREIGN)  # in the worktree: a lock in the main clone would cover `main`, which goes
    return clone, other, sib


def test_matching_leaves_a_branch_the_remote_does_not_have(matching):
    _clone, _other, sib = matching
    assert not denied(bash("git push", sib))


def test_matching_reaches_a_branch_the_remote_has_without_a_tracking_ref(matching):
    clone, _other, sib = matching
    git(clone, "push", "-q", str(clone.parent / "origin.git"), "main:other")  # by URL: no tracking ref appears
    assert denied(bash("git push", sib))


def test_matching_with_a_remote_that_does_not_answer_is_denied(matching):
    clone, _other, sib = matching
    git(clone, "config", "remote.origin.url", str(clone.parent / "gone.git"))
    assert denied(bash("git push", sib))


def test_matching_asks_the_push_url(matching):
    clone, _other, sib = matching
    fork = clone.parent / "fork.git"
    git(clone.parent, "init", "-q", "--bare", str(fork))
    git(clone, "push", "-q", str(fork), "main:other")
    git(clone, "config", "remote.origin.pushurl", str(fork))
    assert denied(bash("git push", sib))
