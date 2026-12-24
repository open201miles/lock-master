"""T-20261224-306521412: reading is no push. Every line that passes has a sibling that can upload and stays denied."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "plugin"))

import lock_guard  # noqa: E402
from tests.test_plugin_lock_guard import bash, denied, project  # noqa: E402,F401

UNRESOLVED = lock_guard.UNRESOLVED

READS = [
    "gh repo list open201miles --limit 100 --json name,pushedAt,isArchived",  # reported line 1
    "grep -n push plugin/lock_guard.py | head; sed -n '/push/,$p' plugin/lock_guard.py; ls plugin 2>&1",  # line 2
    "python report.py --sort pushed_at", "npm run test -- pushover", 'node -e "console.log(repo.pushedAt)"',
    "gh repo view a/b --json pushedAt,url", "gh run list --branch fix/push-words", "gh run view 1 --log | grep push",
    "gh search prs push --owner a", "gh release list | grep push", "ls push-tools", "ls -la hooks/pre-push",
    'find . -name "*push*" -type f', 'find . -name "*push*" | sort | head -5', "rg push plugin", "rg -n push -g '*.py' .",
    "sed -n 's/push/PUSH/gp' a.txt", "sed -E 's#git (push|pull)#x#; /push/d' a.txt | head", "sed -ne '/push/p' -e 1q a.txt",
    "git log --oneline | sed 's/push/x/'", r"sed -n '/\[push/p; s/a/[push]/p' a.txt",
]
MAY_UPLOAD = [
    "git pushall", "gpush", "npm run push-all", "make autopush", "git push`echo`ed", "x='git push'ed; ${x%ed}",
    "gh repo create a/b --source=. --push", "gh repo sync push-mirror", "gh $x push", "gh run rerun push",
    "find . -name x -exec git push \\;", "find push -delete", "find . -name push -fprint x.sh", "find . -okdir push {} +",
    "rg --pre push x", "rg --pre=./push x", "sed -i s/pull/push/ run.sh", "sed -n -i s/pull/push/p run.sh",
    "sed -f push.sed a", "sed 's/x/git push/e' a", "sed '1e git push' a", "sed 's/x/push/w run.sh' a", "sed -n '/push/w a.sh' b",
    "sed '1p;s/x/push/e' a", "sed --in-place s/a/push/ run.sh", 'sed "$push" a', "sed s/a/push/ x -i",
    "sed 's/pull/push/' a.sh | sh", "sed 's/pull/push/' a.sh > b.sh; sh b.sh", "ls push | sh", "ls push | xargs sh",
    # inside [...] the delimiter is a plain character: sed runs or writes what looks like a replacement here
    "sed '/[/p;s/]/e git push/' f", "sed '/[]/p;s/]/e git push/' f", "sed '/[^/p;s/]/e git push/' f",
    "sed '/[[:alpha:]/p;s/]/e git push/' f", "echo 'git push ]' | sed '/[/p;s/]/w d/p'; sh d/p",
    "echo 'git push /' | sed 's/[/]/g;s/w d//p'; sh d/p", "sed 's|[|]|x|;s|e git push||' f",
    # an option behind the first operand: the sed of macOS takes that operand as the script
    "sed 's/.*/git push/w d/p' -e p f; sh d/p", "sed 's/x/git push/e' -ne p f", "sed 's/x/git push/w d' -n -e p f",
    "(cd x; git push)", "g=git; $g push", "s=push; git $s", "bash <<'E'\ngit push\nE", "ls $(git push)",
    "RIPGREP_CONFIG_PATH=x rg push a", "./sed -n /push/p a", "ls() { sh; }; echo git push | ls",
]


@pytest.mark.parametrize("cmd", READS)
def test_reading_is_no_push(project, cmd):
    assert lock_guard.push_dirs(cmd, project) == [], cmd
    assert not denied(bash(cmd, project)), cmd


@pytest.mark.parametrize("cmd", MAY_UPLOAD)
def test_what_may_upload_stays_unresolved(project, cmd):
    assert lock_guard.push_dirs(cmd, project) == [UNRESOLVED], cmd
    assert denied(bash(cmd, project)), cmd


def test_a_plain_push_after_a_reader_is_still_resolved(project):
    assert lock_guard.push_dirs("sed -n 1p a.txt; ls; git push", project) == [project.resolve()]


def test_powershell_reads_the_same_words(project):
    def push(cmd):
        call = {"tool_name": "PowerShell", "cwd": str(project), "tool_input": {"command": cmd}}
        return [path for op, path, _ in lock_guard.calls(call) if op == "push"]
    assert push("gh repo list a --json pushedAt | Out-String") == []
    assert push("git pushall") == [UNRESOLVED]
    assert push('iex "git push`ed"') == [UNRESOLVED]


def test_the_denial_names_the_spot(project):
    text = str(lock_guard.pretooluse(bash("make autopush && echo pushedAt", project)))
    assert "could not resolve the repository" in text and "make autopush" in text
    assert "only known when it runs" in str(lock_guard.pretooluse(bash("s=pu; git ${s}sh", project)))
