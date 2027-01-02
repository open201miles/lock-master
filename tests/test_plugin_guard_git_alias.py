"""A git alias that expands to a push is checked as that push (from the config, `-c` and GIT_CONFIG_* alike)."""
import pytest

from tests.test_plugin_guard_worktree_branch import lock_other, trees  # noqa: F401
from tests.test_plugin_lock_guard import bash, denied, lock_guard, project, write_lock  # noqa: F401
from tests.test_plugin_lock_guard_push_scope import FOREIGN, git


def test_an_alias_for_push_all_is_a_push(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    assert not denied(bash("git pa", sib))
    lock_other(clone)
    assert denied(bash("git pa", sib))
    assert denied(bash("git pa origin", sib))


def test_an_alias_for_a_plain_push_of_the_own_branch_stays_allowed(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.ps", "push origin sib")
    lock_other(clone)
    assert not denied(bash("git ps", sib))


def test_an_alias_for_another_command_is_no_push(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.st", "status")
    git(sib, "config", "alias.lg", "log --oneline -1")
    write_lock(clone, "LOCK.txt", **FOREIGN)
    for cmd in ("git st", "git lg", "git status", "git log -1"):
        assert not denied(bash(cmd, sib)), cmd


def test_an_alias_shadowed_by_a_builtin_is_ignored_as_git_does(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.status", "push --all")
    git(sib, "config", "alias.gc", "push --all")
    lock_other(clone)
    assert not denied(bash("git status", sib))
    assert not denied(bash("git gc --auto", sib))
    assert denied(bash("git STATUS", sib))  # git's own commands are case-sensitive, alias names are not


def test_an_alias_given_with_c_on_the_line(trees):  # noqa: F811
    clone, _other, sib = trees
    lock_other(clone)
    assert denied(bash('git -c alias.pa="push --all" pa', sib))
    assert not denied(bash('git -c alias.st=status st', sib))
    git(sib, "config", "alias.pa", "push --all")
    assert denied(bash("git -c alias.zz=pa zz", sib))


def test_an_alias_from_the_git_config_environment(trees, monkeypatch):  # noqa: F811
    clone, _other, sib = trees
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "alias.pa")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "push --all")
    lock_other(clone)
    assert denied(bash("git pa", sib))
    monkeypatch.delenv("GIT_CONFIG_COUNT")
    assert denied(bash("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.pa 'GIT_CONFIG_VALUE_0=push --all' git pa", sib))


def test_an_alias_chain_and_c_inside_the_alias(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    git(sib, "config", "alias.up", "pa")
    git(sib, "config", "alias.up2", "up")
    git(sib, "config", "alias.cp", "-c alias.zz=pa zz")
    assert not denied(bash("git up2", sib))
    lock_other(clone)
    for cmd in ("git up", "git up2", "git cp"):
        assert denied(bash(cmd, sib)), cmd


def test_a_shell_alias_is_a_push_of_unknown_repository(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.sp", "!git push --all")
    git(sib, "config", "alias.ss", "!git status")
    for cmd in ("git sp", "git ss"):  # what a shell alias runs, and where, is not read: as `bash -c "git push"`
        assert denied(bash(cmd, sib)), cmd
    assert denied(bash('bash -c "git push --all"', sib))


def test_a_shell_alias_reaching_another_locked_repository(project):  # noqa: F811
    free, locked = project / "free", project / "locked"
    for repo in (free, locked):
        repo.mkdir()
        git(repo, "init", "-q")
    write_lock(locked, "LOCK.txt", **FOREIGN)
    assert denied(bash(f"git -C {locked.as_posix()} push --all", free))
    git(free, "config", "alias.elsewhere", f"!git -C {locked.as_posix()} push --all")
    assert denied(bash("git elsewhere", free))


WRAPPED = ["{ git %s; }", "if true; then git %s; fi", "for i in 1; do git %s; done", "! git %s", "env git %s",
           "command git %s", "time git %s", "nohup git %s", "bash -c 'git %s'"]


@pytest.mark.parametrize("form", WRAPPED)
def test_an_alias_is_read_wherever_a_push_is(trees, form):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    git(sib, "config", "alias.st", "status")
    lock_other(clone)
    assert denied(bash(form % "push --all", sib))  # the same form, spelled out
    assert denied(bash(form % "pa", sib))
    assert not denied(bash(form % "st", sib))


def test_an_alias_that_cannot_be_read_counts_as_a_push(trees, monkeypatch):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")

    monkeypatch.setattr(lock_guard, "_alias_value", lambda *a, **k: (-1, ""))  # timeout or error
    assert denied(bash("git pa", sib))  # it may be a shell alias: as one, its repository is unknown
    assert denied(bash("env git pa", sib))
    assert not denied(bash("git status", sib))  # a builtin needs no lookup


def test_an_alias_is_read_in_powershell_too(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    lock_other(clone)
    payload = {"tool_name": "PowerShell", "cwd": str(sib), "tool_input": {"command": "git pa"},
               "session_id": "testsession1"}
    assert denied(payload)
    for cmd in ("cmd /c git pa", "cmd /c git push --all"):
        assert denied({**payload, "tool_input": {"command": cmd}}), cmd
    assert not denied({**payload, "tool_input": {"command": "cmd /c git status"}})


@pytest.mark.parametrize("sub", ["status", "log -1", "diff"])
def test_a_folder_with_blanks_after_c_is_no_alias(project, sub):  # noqa: F811
    spaced = project / "with blank"
    spaced.mkdir()
    git(spaced, "init", "-q")
    git(spaced, "commit", "-q", "--allow-empty", "-m", "x")
    assert not denied(bash(f'git -C "{spaced.as_posix()}" {sub}', project))
    payload = {"tool_name": "PowerShell", "cwd": str(project), "session_id": "testsession1",
               "tool_input": {"command": f'git -C "{spaced}" {sub}'}}
    assert not denied(payload)
    write_lock(project, "LOCK.txt", **FOREIGN)
    assert not denied(bash(f'git -C "{spaced.as_posix()}" {sub}', project))


@pytest.mark.parametrize("cmd", ["x=`git pa`", "echo `git pa`", "echo pa | xargs git", "printf 'pa\\n' | xargs -n1 git"])
def test_an_alias_in_backticks_or_from_the_input(trees, cmd):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    lock_other(clone)
    spelled = cmd.replace("pa", "push --all") if "xargs" not in cmd else cmd.replace("pa", "push")
    assert denied(bash(spelled, sib)), spelled  # the same place, spelled out
    assert denied(bash(cmd, sib))


def test_quoted_values_do_not_hide_an_alias(trees):  # noqa: F811
    clone, _other, sib = trees
    git(sib, "config", "alias.pa", "push --all")
    lock_other(clone)
    for cmd in ('git -c user.name="A B" pa', 'env git -c user.name="A B" pa', '{ git -c user.name="A B" pa; }'):
        assert denied(bash(cmd, sib)), cmd
    assert not denied(bash('git -c user.name="A B" status', sib))


def test_the_folder_of_a_wrapped_alias_follows_the_cd_chain(project):  # noqa: F811
    base, spaced, ext = project / "base", project / "a b", project / "ext"
    for repo in (base, spaced, ext):
        repo.mkdir()
        git(repo, "init", "-q")
    git(spaced, "config", "alias.spa", "push --all")
    git(ext, "config", "alias.ea", "push --all")
    write_lock(spaced, "LOCK.txt", **FOREIGN)
    write_lock(ext, "LOCK.txt", **FOREIGN)
    assert denied(bash(f"cd '{spaced.as_posix()}' && env git spa", base))
    assert denied(bash("cd .. && cd ext && env git ea", base))
    assert denied(bash("cd .. && cd ext && { git ea; }", base))
    assert not denied(bash("cd .. && cd ext && env git status", base))
