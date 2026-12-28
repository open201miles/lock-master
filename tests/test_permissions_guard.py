# -*- coding: utf-8 -*-
"""TDD tests for B3.3 (T-20261122-370920224): mechanical PreToolUse enforcement for LOCK.permissions.json."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD_SCRIPT = ROOT / "permission-control" / "permissions_guard.py"
PERM_MODULE = ROOT / "permission-control" / "permissions.py"


def _write_perm(directory: Path, data: dict) -> Path:
    path = directory / "LOCK.permissions.json"
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _run_guard(*args: str, stdin_payload: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GUARD_SCRIPT), *args],
        input=json.dumps(stdin_payload) if stdin_payload is not None else None,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )


def test_pretooluse_blocks_deny_rules_with_exit_2(tmp_path: Path) -> None:
    _write_perm(
        tmp_path,
        {
            "format": "lock-permissions-v1",
            "default": "allow",
            "rules": {
                "allow": ["Read(**)", "Bash(python:*)"],
                "deny": ["Bash(rm:*)", "Write(**/CREDENTIALS/**)", "mcp__*__delete*"],
                "ask": ["Write(**)"],
            },
            "applies_to_agents": ["claude", "codex", "gemini", "kimi", "*"],
        },
    )

    # 1. Bash(rm -rf foo) -> Exit 2
    res_rm = _run_guard(
        "--agent",
        "claude",
        stdin_payload={
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf important.txt"},
            "cwd": str(tmp_path),
        },
    )
    assert res_rm.returncode == 2
    assert "deny" in res_rm.stderr.lower() or "LOCK.permissions.json" in res_rm.stderr

    # 2. Write(**/CREDENTIALS/**) -> Exit 2 (deny beats ask!)
    cred_file = tmp_path / "sub" / "CREDENTIALS" / "secret.json"
    res_cred = _run_guard(
        "--agent",
        "gemini",
        stdin_payload={
            "tool_name": "Write",
            "tool_input": {"file_path": str(cred_file)},
            "cwd": str(tmp_path),
        },
    )
    assert res_cred.returncode == 2

    # 3. MCP delete tool -> Exit 2
    res_mcp = _run_guard(
        "--agent",
        "codex",
        stdin_payload={
            "tool_name": "mcp__filecommander__delete_file",
            "tool_input": {"path": str(tmp_path / "a.txt")},
            "cwd": str(tmp_path),
        },
    )
    assert res_mcp.returncode == 2


def test_pretooluse_reports_ask_and_allows_permitted_actions(tmp_path: Path) -> None:
    _write_perm(
        tmp_path,
        {
            "format": "lock-permissions-v1",
            "default": "allow",
            "rules": {
                "allow": ["Read(**)", "Bash(python:*)"],
                "deny": ["Bash(rm:*)"],
                "ask": ["Write(**)"],
            },
            "applies_to_agents": ["*"],
        },
    )

    # Write -> ask (structured hookSpecificOutput JSON with permissionDecision="ask")
    res_ask = _run_guard(
        "--agent",
        "claude",
        stdin_payload={
            "tool_name": "Write",
            "tool_input": {"file_path": str(tmp_path / "notes.md")},
            "cwd": str(tmp_path),
        },
    )
    assert res_ask.returncode == 0
    out = json.loads(res_ask.stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"

    # Strict-ask mode exits non-zero (3) for non-interactive callers
    res_strict = _run_guard(
        "--agent",
        "claude",
        "--strict-ask",
        stdin_payload={
            "tool_name": "Write",
            "tool_input": {"file_path": str(tmp_path / "notes.md")},
            "cwd": str(tmp_path),
        },
    )
    assert res_strict.returncode == 3

    # Read -> allow (Exit 0, no block)
    res_allow = _run_guard(
        "--agent",
        "claude",
        stdin_payload={
            "tool_name": "Read",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
            "cwd": str(tmp_path),
        },
    )
    assert res_allow.returncode == 0


def test_ancestor_deny_cannot_be_bypassed_and_corrupt_file_fails_closed(tmp_path: Path) -> None:
    child = tmp_path / "sub" / "nested"
    child.mkdir(parents=True)
    _write_perm(
        tmp_path,
        {
            "format": "lock-permissions-v1",
            "default": "allow",
            "rules": {"deny": ["Bash(rm:*)"]},
            "applies_to_agents": ["*"],
        },
    )
    _write_perm(
        child,
        {
            "format": "lock-permissions-v1",
            "default": "allow",
            "rules": {"allow": ["Bash(rm:*)"]},
            "applies_to_agents": ["*"],
        },
    )
    res = _run_guard(
        "--check",
        "--agent",
        "claude",
        "--action",
        "Bash(rm -rf x)",
        "--path",
        str(child),
        "--json",
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["decision"] == "deny"

    # Corrupt LOCK.permissions.json -> fail-closed deny (Exit 2)
    corrupt_dir = tmp_path / "corrupt"
    corrupt_dir.mkdir()
    (corrupt_dir / "LOCK.permissions.json").write_text("{not valid json", encoding="utf-8")
    res_corrupt = _run_guard(
        "--check",
        "--agent",
        "claude",
        "--action",
        "Read(a.txt)",
        "--path",
        str(corrupt_dir),
        "--json",
    )
    assert res_corrupt.returncode == 2
    assert json.loads(res_corrupt.stdout)["decision"] == "deny"


def test_hook_mode_invalid_or_non_dict_stdin_fails_closed() -> None:
    for raw_stdin in ("{not valid json", '["list", "not", "dict"]', "42", "   "):
        res = subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--agent", "claude", "--json"],
            input=raw_stdin,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert res.returncode == 2, f"Expected exit 2 for stdin={raw_stdin!r}, got {res.returncode}"
        parsed = json.loads(res.stdout)
        assert parsed["decision"] == "deny"
        assert "fail_closed_" in parsed["reason"]


def test_permissions_docstring_documents_mechanical_guard() -> None:
    doc = PERM_MODULE.read_text(encoding="utf-8")
    assert "permissions_guard.py" in doc
    assert "kein Agent wird hierdurch technisch gezwungen" not in doc


# --- Bash: path arguments are checked at their target (T-20261214-688781084) ---

DENY_WRITES = {
    "format": "lock-permissions-v1",
    "default": "allow",
    "rules": {"deny": ["Bash(*)"]},
    "applies_to_agents": ["*"],
}


@pytest.fixture
def guard():
    spec = importlib.util.spec_from_file_location("_guard_under_test", GUARD_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def layout(tmp_path: Path) -> tuple[Path, Path]:
    """A free working directory next to a folder that denies every Bash command."""
    work = tmp_path / "work"
    protected = tmp_path / "protected dir"
    (work / "sub" / "one").mkdir(parents=True)
    (protected / "deep").mkdir(parents=True)
    _write_perm(protected, DENY_WRITES)
    return work, protected


def _decide(guard, command: str, cwd: Path) -> str:
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    return guard.evaluate_pretooluse_payload(payload)["decision"]


@pytest.mark.parametrize(
    "command",
    [
        'rm -rf "{abs}/deep"',
        'rm "{abs}/a.txt"',
        'rm "{abs}"/*',
        'cp a.txt "{abs}/"',
        "mv a.txt '{abs}/b.txt'",
        'rm "../protected dir/a.txt"',
        "rm ../protected\\ dir/a.txt",
        'cd sub && rm "../../protected dir/a.txt"',
        'cd sub; cd ..; rm "../protected dir/a.txt"',
        'cd -P "../protected dir" && rm deep/a.txt',
        'cd -L -- "../protected dir" && rm deep/a.txt',
        'cd "../protected dir"/deep && rm a.txt',
        "cd ../protected\\ dir&&rm deep/a.txt",
        'cd sub/deeper; rm "../../../protected dir/a.txt"',
        'cd -P sub && rm "../../protected dir/a.txt"',
        'cd sub&& rm "../../protected dir/a.txt"',
        'pushd sub && rm "../../protected dir/a.txt"',
        'git -c core.pager=cat -C sub rm "../../protected dir/a.txt"',
        'git --no-pager -C sub rm "../../protected dir/a.txt"',
        'git -P --git-dir x/.git -C sub rm "../../protected dir/a.txt"',
        'git -C sub -c user.name="a b" -C one rm "../../../protected dir/a.txt"',
        'git \\\n -C sub rm "../../protected dir/a.txt"',
        'cd \\\n sub && rm "../../protected dir/a.txt"',
        'echo x > "{abs}/a.txt"',
        'echo x >"{abs}/a.txt"',
        'true;rm "{abs}/a.txt"',
        'tool --output="{abs}/a.txt"',
        'dd if=a.txt of="{abs}/a.txt"',
        'tar xf a.tar -C"{abs}"',
        "bash -c 'rm \"{abs}/a.txt\"'",
        'echo $(rm "{abs}/a.txt")',
        'echo `rm "{abs}/a.txt"`',
        'rm "{abs}/a.txt" "unbalanced',
    ],
)
def test_bash_target_in_a_denied_folder_is_blocked(guard, layout, command: str) -> None:
    work, protected = layout
    if "unbalanced" in command:  # without quoting the space would split the path
        protected = protected.rename(protected.with_name("protected"))
    assert _decide(guard, command.replace("{abs}", protected.as_posix()), work) == "deny"


@pytest.mark.parametrize(
    "command",
    [
        'echo "../protected dir/a.txt" | xargs rm',
        'echo x > "../protected dir/a.txt"',
        'echo "../protected dir/a.txt" > list; xargs rm < list',
        'printf -v t %s "../protected dir/a.txt"; rm "$t"',
        'echo a & rm "../protected dir/a.txt"',
        'echo a || rm "../protected dir/a.txt"',
        'echo a\nrm "../protected dir/a.txt"',
        'echo \\; rm "../protected dir/a.txt" ; rm "../protected dir/a.txt"',
        'true # note\nrm "../protected dir/a.txt"',
        'rm x#y "../protected dir/a.txt"',
        'rm "x # y" "../protected dir/a.txt"',
        "rm 'x' # y\nrm '../protected dir/a.txt'",
        'rm \\# "../protected dir/a.txt"',
        'rm "$(echo "a # b")" "../protected dir/a.txt"',
        "rm $'it\\'s # b' '../protected dir/a.txt'",
        'echo "$(rm "../protected dir/a.txt")"',
        'echo "../protected dir/a.txt" &> list; xargs rm < list',
        'echo "../protected dir/a.txt" >&2',
        'exec > list; echo "../protected dir/a.txt"; xargs rm < list',
        '{ true; echo "../protected dir/a.txt"; } | xargs rm',
        '(true; echo "../protected dir/a.txt"; true) | xargs rm',
        'for i in 1; do true; echo "../protected dir/a.txt"; done | xargs rm',
        'echo "../protected dir/a.txt" |\nxargs rm',
        'echo "../protected dir/a.txt" |& xargs rm',
        'echo "../protected dir"; rm -rf $_',
        'echo "../protected dir"; eval \'rm -rf $\'_',
        'echo "../protected dir"; x=_; eval "rm -rf \\$$x"',
        'echo "../protected dir"; bash -c "$BASH_EXECUTION_STRING"',
        'printf "-v" t %s "../protected dir/a.txt"; rm "$t"',
        'printf \'\'-v t %s "../protected dir/a.txt"; rm "$t"',
        'printf \\-v t %s "../protected dir/a.txt"; rm "$t"',
        'o=-v; printf $o t %s "../protected dir/a.txt"; rm "$t"',
        'o=-v; printf "$o" t %s "../protected dir/a.txt"; rm "$t"',
        'printf {-v,t} %s "../protected dir/a.txt"; rm "$t"',
        'printf %s "../protected dir/a.txt"; rm "$_"',
        'printf %s "../protected dir/a.txt"; rm "${_}"',
        'echo "../protected dir/a.txt"; rm ${BASH_COMMAND#echo }',
        'echo "../protected dir/a.txt"; n=BASH_COMMAND; rm "${!n}"',
        'printf ${o} t %s "../protected dir/a.txt"; rm "${t}"',
        'echo "../protected dir"; rm -rf $_""x',
        'echo "../protected dir"; rm -rf $\\\n_',
        'echo "../protected dir"; decl"are" -n n=BASH_COMMAND; rm -rf ${n#echo }',
        'echo "../protected dir"; declare -n n=_; rm -rf $n',
        'echo "../protected dir"; declare -n n; n=_; rm -rf $n',
        'echo "../protected dir"; declare -gn n; n=BASH_COMMAND; rm -rf ${n#echo }',
        'o=-n; echo "../protected dir"; declare $o n; n=_; rm -rf $n',
        'echo "../protected dir"; PS4=\'$(rm -rf $_)\'; set -x; true',
        'd=declare; echo "../protected dir"; $d -n n; n=_; rm -rf $n',
        'declare d=declare; echo "../protected dir"; $d -n n; n=_; rm -rf $n',
        'echo "../protected dir"; builtin declare -n n; n=_; rm -rf $n',
        'echo "../protected dir"; declare \\\n-n n; n=_; rm -rf $n',
        'echo "../protected dir"; declare -\\\nn n; n=_; rm -rf $n',
        'echo "../protected dir"; decl\\\nare -n n; n=_; rm -rf $n',
        'echo "../protected dir"; x=1; ev\\\nal "rm -rf \\$_"',
        'echo "../protected dir" "$\\\n(rm -rf "../protected dir")"',
        'th\\\nen echo "../protected dir" | xargs rm',
        'echo "../protected dir"; PS4=\'$_\'; set -x; true',
        'echo \'a\'"$_" "../protected dir"',
        'echo "it\'s"; echo "../protected dir"; rm -rf $_ "it\'s"',
        'echo "it\'s" "../protected dir" "$_ isn\'t"',
        'echo "../protected dir"; trap \'rm -rf $x\' EXIT',
        'echo "${x#a # b}" ; rm "../protected dir/a.txt"',
        'cat <<X\na # b\nX\nrm "../protected dir/a.txt"',
        "awk '{print $1}' x # y\nrm '../protected dir/a.txt'",
        'ls @(#a|b) "../protected dir"',
    ],
)
def test_comments_and_printed_text_hide_no_target(guard, layout, command: str) -> None:
    assert _decide(guard, command, layout[0]) == "deny"


@pytest.mark.parametrize(
    "command",
    [
        'cd "O\'Brien" && rm -rf deep',
        "cd O\\'Brien && rm -rf deep",
        "cd 'O'\\''Brien' && rm -rf deep",
        'cd "O\'Br"ien && rm -rf deep',
        'cd "O\'Br\\\nien" && rm -rf deep',
        'git -C "O\'Brien" rm -r deep',
        'git -C O\\\'Brien rm -r deep',
    ],
)
def test_quotes_inside_a_folder_name_belong_to_it(guard, layout, command: str) -> None:
    folder = layout[0] / "O'Brien" / "deep"
    folder.mkdir(parents=True)
    _write_perm(folder, DENY_WRITES)
    assert _decide(guard, command, layout[0]) == "deny"


@pytest.mark.parametrize(
    ("word", "name"),
    [
        ('"C:\\a b\\"', "C:\\a b\\"),
        ('"a b"/c', "a b/c"),
        ("a\\ b", "a b"),
        ("'a\"b'", 'a"b'),
        ('"a\\"b"', 'a"b'),
    ],
)
def test_folder_name_without_its_quotes(guard, word: str, name: str) -> None:
    assert guard._entered_directories(f"cd {word}") == [name]


def test_long_printed_text_is_checked_quickly(guard) -> None:
    """Under a second here; copying the text for every character took half a minute."""
    command = f'echo "{"x" * 1024 * 1024}"; true'
    start = time.perf_counter()
    assert guard._without_text(command) == "echo; true"
    assert time.perf_counter() - start < 10


@pytest.mark.parametrize("command", ["rm -- -locked/a.txt", "rm -rf ./-locked", "rm -rf -- -locked"])
def test_folder_name_with_a_leading_dash_is_a_target(guard, layout, command: str) -> None:
    locked = layout[0] / "-locked"
    locked.mkdir()
    _write_perm(locked, DENY_WRITES)
    assert _decide(guard, command, layout[0]) == "deny"


def test_other_shells_keep_every_word(guard, layout) -> None:
    """In cmd and PowerShell ``#`` and quotes follow other rules."""
    payload = {
        "tool_name": "run_command",
        "tool_input": {"command": 'del # "../protected dir/a.txt"'},
        "cwd": str(layout[0]),
    }
    assert guard.evaluate_pretooluse_payload(payload)["decision"] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf build a.txt",
        "cp a.txt sub/b.txt",
        "git commit -m 'remove the protected dir'",
        "curl https://example.org/protected/a.txt",
        "",
        'printf %s "../protected dir"',
        'printf "%s kostet %s\\n" "../protected dir" \'$5\'',
        'printf \'$5 fuer %s\' "../protected dir"',
        'printf %s "../protected dir"; printf %s "$HOME"',
        'printf -- "- %s" "../protected dir"; echo "$HOME"',
        'printf "%s %s" "../protected dir" ${USER}',
        'printf "%s %s" "../protected dir" "${USER}"',
        'printf "%s %s" "../protected dir" $BASH_VERSION',
        'printf "%s %s" "../protected dir" $BASH_ARGV0 ${BASH_ARGV0}',
        'printf "%s %s" "../protected dir" "$_name"',
        'printf %s "$HOME"; printf %s "BASH_COMMAND"; echo "../protected dir"',
        'echo "$HOME" "eval and trap" "../protected dir"',
        'declare -i n=1; echo "$n" "../protected dir"',
        'declare -i n=1; echo "$n" "../protected dir"; grep _ a.txt',
        'declare x=1; y=_; echo "$x$y" "../protected dir"',
        'echo \'$BASH_COMMAND\' "../protected dir"',
        'printf %s \'run $_ again\'; echo "../protected dir"',
        'git -c a.b=c status; echo "../protected dir"',
        'echo "../protected dir" "${HOME}" # ../protected dir',
        'echo "$HOME" "../protected dir"',
        'echo "$HOME" \\\n "../protected dir"',
        'declare \\\n -i n=1; echo "$n" "../protected dir"',
        'echo "../protected dir" && rm a.txt',
        'rm a.txt; echo "../protected dir"',
        'true # "../protected dir"',
        "# it's about ../protected\\ dir\nrm a.txt",
        'rm a.txt;# cd "../protected dir"',
        'rm a.txt # costs $5 in "../protected dir"',
        'rm a.txt # `x` $(y) "../protected dir"\necho "$HOME"',
        'printf %s "../protected dir"; rm a.txt > log.txt',
        'rm a.txt > log.txt 2>&1; echo "../protected dir" && cat b.txt | sort',
    ],
)
def test_bash_without_a_denied_target_stays_allowed(guard, layout, command: str) -> None:
    assert _decide(guard, command, layout[0]) == "allow"


def test_rule_of_the_target_folder_decides_about_the_command(guard, tmp_path: Path) -> None:
    target = tmp_path / "data"
    target.mkdir()
    _write_perm(target, {"default": "allow", "rules": {"deny": ["Bash(rm:*)"], "ask": ["Bash(mv:*)"]}})
    work = tmp_path / "work"
    work.mkdir()
    assert _decide(guard, "rm ../data/a", work) == "deny"
    assert _decide(guard, "mv a ../data/a", work) == "ask"
    assert _decide(guard, "cat ../data/a", work) == "allow"


def test_unreadable_rules_at_the_target_fail_closed(guard, tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "LOCK.permissions.json").write_text("{broken", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    assert _decide(guard, "rm ../data/a", work) == "deny"


def test_target_in_a_folder_without_permission_is_denied(guard, layout, monkeypatch) -> None:
    cwd = layout[0]
    real_stat = Path.stat

    def denied(path: Path, **options) -> os.stat_result:
        if "locked" in path.parts:
            raise PermissionError(13, "Permission denied", str(path))
        return real_stat(path, **options)

    monkeypatch.setattr(Path, "stat", denied)
    assert _decide(guard, "cat ../locked/x", cwd) == "deny"
    assert _decide(guard, "cat free.txt", cwd) == "allow"


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0, reason="needs POSIX permissions")
def test_hook_call_blocks_when_a_folder_cannot_be_read(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    locked.chmod(0)
    try:
        payload = {"tool_name": "Bash", "tool_input": {"command": "rm a.txt ../locked/x"}, "cwd": str(work)}
        assert _run_guard(stdin_payload=payload).returncode == 2
    finally:
        locked.chmod(0o700)


def test_unexpected_error_in_the_guard_blocks_the_call(guard, monkeypatch, capsys) -> None:
    def broken(*_args, **_options):
        raise RuntimeError("broken")

    monkeypatch.setattr(guard, "_read_stdin_payload", lambda: ({"tool_name": "Bash"}, None))
    monkeypatch.setattr(guard, "evaluate_pretooluse_payload", broken)
    assert guard.main([]) == 2
    assert "RuntimeError" in capsys.readouterr().err


def test_relative_file_path_is_resolved_against_cwd(guard, layout) -> None:
    work, protected = layout
    _write_perm(protected, {"default": "allow", "rules": {"deny": ["Write(**)"]}})
    payload = {"tool_name": "Write", "tool_input": {"file_path": "../protected dir/a"}, "cwd": str(work)}
    assert guard.evaluate_pretooluse_payload(payload)["decision"] == "deny"


@pytest.mark.skipif(os.name != "nt", reason="drive letters")
def test_windows_spellings_of_the_target(guard, layout) -> None:
    work, protected = layout
    protected = protected.rename(protected.with_name("protected"))
    posix = protected.as_posix()
    msys = f"/{posix[0].lower()}{posix[2:]}"
    for command in (f"rm {msys}/a.txt", f"del {protected}\\a.txt", f'del "{protected}\\a.txt"'):
        assert _decide(guard, command, work) == "deny", command


@pytest.mark.skipif(os.name != "nt", reason="Windows network paths")
def test_a_word_with_two_slashes_is_not_searched_in_the_network(guard, layout, monkeypatch) -> None:
    asked = []

    def spy(owner, name):
        real = getattr(owner, name)
        monkeypatch.setattr(owner, name, lambda path, *a, **o: asked.append(str(path)) or real(path, *a, **o))

    for owner, name in ((os, "stat"), (os, "lstat"), (os.path, "lexists"), (os.path, "realpath"), (Path, "resolve")):
        spy(owner, name)
    for command in ("sed -n '//p' a.txt", "grep // a.txt", "cd //p", "cat //p/"):
        assert _decide(guard, command, layout[0]) == "allow", command
    assert asked and not [path for path in asked if path.startswith(("\\\\", "//"))]


def test_odd_words_do_not_break_the_guard(guard, layout) -> None:
    for command in ("rm \x00", "rm " + "a" * 5000, "rm ~nobody-here/x", "rm $(", "((((", "'", "a=" * 300):
        assert _decide(guard, command, layout[0]) == "allow", command[:20]


def test_hook_call_blocks_a_target_outside_the_working_directory(layout) -> None:
    work, protected = layout
    result = _run_guard(
        stdin_payload={
            "tool_name": "Bash",
            "tool_input": {"command": f'rm "{protected.as_posix()}/a.txt"'},
            "cwd": str(work),
        }
    )
    assert result.returncode == 2
    assert "LOCK.permissions.json" in result.stderr
