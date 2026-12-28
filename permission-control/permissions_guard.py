#!/usr/bin/env python3
"""permissions_guard.py — Mechanical PreToolUse enforcement adapter for LOCK.permissions.json.

Evaluates agent tool calls against all applicable ``LOCK.permissions.json`` (or
``LOCK.permissions.txt``) files along the target path and its ancestor directories
using ``permissions.evaluate``.

For Bash the path arguments of the command are checked at their target as well,
not only the working directory. This reads words, it is no sandbox: a path that
the shell builds at run time (variables set in the command, globs over several
folders, scripts, programs called by the command) stays unseen.

Precedence across ancestors: ``deny > ask > allow`` (a child directory can never
weaken an ancestor ``deny``). Malformed or unreadable permission files fail closed
to ``deny`` (exit code 2), and so do folders whose rules cannot be checked.

Exit codes:
  - ``0``: allowed (or ``ask`` in interactive hook mode with JSON ``permissionDecision: "ask"``)
  - ``2``: mechanically blocked (``deny`` or fail-closed parse/IO error)
  - ``3``: ``ask`` when ``--strict-ask`` is enabled for non-interactive callers
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shlex
import stat
import sys
from pathlib import Path
from typing import Any

# Ensure sibling permissions.py is importable whether run as script or module.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import permissions as perm_mod  # noqa: E402

DECISION_SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
# One shell word; quotes may enclose parts of it, operators end it.
_WORD = r"""(?:"[^"]*"|'[^']*'|\\[\s\S]|[^\s"';&|<>()\\])+"""
_GAP = r"(?:[ \t]|\\\n)+"
_CD_RE = re.compile(rf"\b(?:cd|pushd)(?:\s|\\\n)+(?:-{_WORD}{_GAP})*({_WORD})")
# ``git`` with its options up to the subcommand; every ``-C`` among them counts.
_GIT_OPTIONS_RE = re.compile(
    rf"\bgit(?:\.exe)?((?:{_GAP}(?:-[Cc]{_GAP}{_WORD}"
    rf"|--(?:git-dir|work-tree|namespace|super-prefix|config-env|attr-source){_GAP}{_WORD}|-{_WORD}))+)"
)
_GIT_C_RE = re.compile(rf"(?:-c{_GAP}{_WORD}|-C{_GAP}({_WORD}))")


def _normalize_tool_name(tool_name: str) -> str:
    raw = str(tool_name or "").strip()
    lowered = raw.casefold()
    if lowered in {"bash", "run_command", "execute_command", "shell"}:
        return "Bash"
    if lowered in {"write", "write_file", "edit", "edit_file", "multiedit", "create_file"}:
        return "Write"
    if lowered in {"read", "read_file", "view_file"}:
        return "Read"
    return raw


_OPERATOR_CHARS = ";&|<>()"
_MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(?=/|$)")
_ATTACHED_OPTION_PATH_RE = re.compile(r"^-[A-Za-z]((?:[/~.]|[A-Za-z]:).*)$")
_PRINT_RE = re.compile(r"\s*(?:echo|printf)(?=\s|$)")
# Words that open, join or close a group whose output can be used as a whole.
_GROUP_RE = re.compile(
    r"\s*(?:[{}]|(?:if|then|else|elif|fi|for|while|until|do|done|case|esac|select|function|coproc)"
    r"(?=[\s<>]|$))"
)
_MAX_NESTING = 4
# ``printf -v name text`` stores its text; quoting or an expansion can hide the option.
_PRINTF_STORES_RE = re.compile(
    r"""\s*printf\s+(?:''|"")*(?!--\s)(?:['"]?-|"?\$|[\\{*?\[])"""
)
# ``$_`` repeats the last printed word, some ``$BASH_...`` repeat a whole command.
_REPEATS_TEXT_RE = re.compile(
    r"\$\{?(?:_|BASH_(?:COMMAND|ARGV|EXECUTION_STRING))(?!\w)"
)
_RUNS_TEXT_RE = re.compile(r"\b(?:eval|trap)\b")
# ``declare -n`` can give such a variable another name, also in a later command.
_DECLARE_RE = re.compile(r"\b(?:declare|typeset|local)\b")
_REPEATING_NAME_RE = re.compile(r"(?:\b_|BASH_(?:COMMAND|ARGV|EXECUTION_STRING))(?!\w)")
# A plain ``declare`` without ``-n`` and without anything that could hide it.
_NO_NAMEREF_RE = re.compile(
    r"\s*(?:declare|typeset|local)(?!\S)"
    r"(?![\s\S]*(?:\s[-+][A-Za-z]*n|[$`*?{\[]|\b(?:declare|typeset|local)\b))"
)
_PLAIN_VARIABLE_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def _split_command(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=_OPERATOR_CHARS)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:  # unbalanced quotes: rather too many candidates than none
        return re.split(r"[\s;&|<>()\"']+", command)


def _renames_repeating_variable(commands: list[str]) -> bool:
    """Can a ``declare`` make another name repeat text, e.g. ``declare -n x; x=_``?"""
    declared = [text for text in commands if _DECLARE_RE.search(text)]
    if not all(_NO_NAMEREF_RE.match(text) for text in declared):
        declared = commands
    return any(_REPEATING_NAME_RE.search(text) for text in declared)


def _without_text(command: str) -> str:
    """Drop Bash comments and the text that ``echo``/``printf`` only print.

    Comments go as long as the quoting is known for certain, i.e. up to the first
    ``$(``, ``$[``, ``$'``, backtick, here-document or ``${`` with more than a name.
    Printed text goes only if nothing can turn it into a target: no pipe behind it,
    no redirection of its own, no expansion that could repeat it (``$_``,
    ``printf -v``, ``eval``).
    """
    parts: list[list[str]] = [[]]  # simple commands and the separators between them
    literal: list[list[str]] = [[]]  # the same without the text in single quotes
    redirected: set[int] = set()  # parts with an unquoted < or >
    quote = ""
    word_start = True
    known = True
    grouped = False
    i = 0
    while i < len(command):
        char = command[i]
        after = i + 1
        if quote != "'":
            if command.startswith("\\\n", i):  # Bash joins such lines before anything else
                i += 2
                continue
            while char not in "\\'" and command.startswith("\\\n", after):
                after += 2
        following = command[after : after + 1]
        if char == "\\" and quote != "'":
            parts[-1].append(command[i : i + 2])
            literal[-1].append(command[i : i + 2])
            word_start = False
            i += 2
            continue
        variable = _PLAIN_VARIABLE_RE.match(command, i) if quote != "'" else None
        if variable:  # ${NAME} is $NAME; other ${...} forms can contain commands
            parts[-1].append(variable.group())
            literal[-1].append(variable.group())
            word_start = False
            i = variable.end()
            continue
        if quote != "'" and (
            char == "`"
            or (char == "$" and following and following in "({['")
            or (char == "<" and following == "<" and not quote)
        ):
            known = False
            parts[-1].append(command[i:])
            break
        if quote:
            if char == quote:
                quote = ""
        elif char == "#" and word_start:
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        elif char == "&" and (following == ">" or parts[-1][-1:] in (["<"], [">"])):
            redirected.add(len(parts) - 1)  # &>file, 2>&1
        elif char in ";&|\n":
            if char == "|" and following == "|":
                char = "||"
                after += 1
            parts += [[char], []]
            literal += [[char], []]
            word_start = True
            i = after
            continue
        elif char in "'\"":
            quote = char
        elif char in "<>":
            redirected.add(len(parts) - 1)
        elif char in "()":
            grouped = True
        parts[-1].append(char)
        if quote != "'" or literal[-1][-1:] != ["'"]:
            literal[-1].append(char)
        word_start = not quote and char in " \t"
        i = after
    texts = ["".join(part) for part in parts]
    if known and quote:
        return command
    grouped = grouped or any(_GROUP_RE.match(text) for text in texts)
    collected = "|" in texts or bool(redirected)  # the output goes somewhere
    bare = re.sub(r"[\"'\\]", "", "\n".join(texts))
    expands = "$" in bare
    printed = {
        index
        for index, text in enumerate(texts)
        if _PRINT_RE.match(text)
        and index not in redirected
        and not (expands and _PRINTF_STORES_RE.match(text))
        and texts[index + 1 : index + 2] != ["|"]
    }
    # Quotes end a name, so they stay here: ``$_"x"`` is ``$_`` and not ``$_x``.
    # Single quotes keep a variable from being replaced, but only text that is
    # just printed is certain not to be run later, unlike ``PS4='$(rm $_)'``.
    unfolded = "\n".join(
        "".join(literal[index]) if index in printed else text for index, text in enumerate(texts)
    ).replace("\\\n", "")
    run = [re.sub(r"[\"'\\]", "", text) for text in texts if not _PRINT_RE.match(text)]
    if (
        known
        and not _REPEATS_TEXT_RE.search(unfolded)
        and not (expands and (_RUNS_TEXT_RE.search("\n".join(run)) or _renames_repeating_variable(run)))
        and not (collected and (grouped or "exec" in bare))
    ):
        for index in printed:
            texts[index] = "echo"
    return "".join(texts)


def _path_arguments(command: str, depth: int = 0) -> set[str]:
    """Return every word of ``command`` that could name a path.

    Deliberately conservative: a word that is no path only leads to the
    permission files that apply to the working directory anyway. A text that
    names an existing folder counts as a target, e.g. a search pattern.
    """
    words: set[str] = set()
    # Bash drops unquoted backslashes, cmd and PowerShell use them as separators.
    for variant in {command, command.replace("\\", "/")}:
        words.update(_split_command(variant))

    found: set[str] = set()
    if depth == 0:  # nested quotes, "$(rm "a b")", split a path at its spaces
        for mark in "\"'":
            found.update(part for part in command.split(mark)[1:-1] if part.strip())
    for word in words:
        word = word.strip("`")
        if not word or not word.strip(_OPERATOR_CHARS):
            continue
        if depth < _MAX_NESTING and re.search(r"[\s;&|<>()`]", word):
            found |= _path_arguments(word.replace("`", " "), depth + 1)  # bash -c "...", $(...)
        candidates = [word]
        if "=" in word:  # --output=/path, NAME=/path, dd of=/path
            candidates.append(word.split("=", 1)[1])
        attached = _ATTACHED_OPTION_PATH_RE.match(word)
        if attached:  # -C/path
            candidates.append(attached.group(1))
        for candidate in candidates:
            if candidate and "://" not in candidate:  # an option may be a file: rm -- -a/b
                found.add(candidate)
    return found


def _to_path(raw: str) -> Path:
    text = os.path.expandvars(raw)
    if os.name == "nt":
        text = _MSYS_DRIVE_RE.sub(lambda m: f"{m.group(1)}:/", text)
    try:
        return Path(text).expanduser()
    except RuntimeError:  # unknown home directory
        return Path(text)


def _is_bare_server(path: Path) -> bool:
    """A word such as ``//p``: no file can be there, and Windows would search the network for it."""
    return os.name == "nt" and _SERVER_WITHOUT_SHARE.fullmatch(str(path)) is not None


def _nearest_existing(path: Path) -> Path:
    """Shorten ``path`` to its deepest existing part; a missing folder holds no rules.

    Keeps long commands (here-documents) fast: a hook that runs into its time
    limit no longer blocks. ``..`` is left to ``Path.resolve``.
    """
    if ".." in path.parts or _is_bare_server(path):
        return path
    while not os.path.lexists(path) and path.parent != path:
        path = path.parent
    return path


def _unquoted(word: str) -> str:
    """Remove the quotes around (parts of) a folder name, but not those inside it: "O'Brien"."""
    result: list[str] = []
    quote = ""
    i = 0
    while i < len(word):
        char = word[i]
        if quote != "'" and word.startswith("\\\n", i):  # joined lines
            i += 1
        elif char == "\\" and quote != "'" and i + 2 < len(word) and word[i + 1] in (quote or " \t\"'"):
            i += 1  # an escaped quote or space belongs to the name; other backslashes stay
            result.append(word[i])
        elif char == quote:
            quote = ""
        elif not quote and char in "\"'" and word.find(char, i + 1) >= 0:
            quote = char
        else:
            result.append(char)
        i += 1
    return "".join(result)


def _entered_directories(command: str) -> list[str]:
    """Folders named by ``cd``, ``pushd`` and ``git -C``, options before them included."""
    found: list[tuple[int, str]] = [(m.start(), m.group(1)) for m in _CD_RE.finditer(command)]
    for options in _GIT_OPTIONS_RE.finditer(command):
        found += [
            (options.start(1) + m.start(), m.group(1))
            for m in _GIT_C_RE.finditer(options.group(1))
            if m.group(1)
        ]
    return [_unquoted(word).strip() for _position, word in sorted(found)]


def _bash_target_paths(command: str, cwd: Path) -> list[Path]:
    """Resolve path arguments against ``cwd`` and every directory the command enters."""
    bases = [cwd]
    for candidate in _entered_directories(command):
        if candidate:
            entered = _to_path(candidate)
            for base in (cwd / entered, bases[-1] / entered):
                if base not in bases and not _is_bare_server(base):
                    bases.append(base)
    targets = dict.fromkeys(bases)
    for argument in sorted(_path_arguments(command)):
        path = _to_path(argument)
        for base in bases:
            targets[_nearest_existing(base / path)] = None
    return list(targets)


def _extract_action_and_paths(payload: dict[str, Any]) -> tuple[str, list[Path]]:
    tool_raw = str(payload.get("tool_name") or payload.get("tool") or "").strip()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    norm_tool = _normalize_tool_name(tool_raw)
    paths: list[Path] = []
    cwd_raw = payload.get("cwd") or tool_input.get("cwd")
    if isinstance(cwd_raw, str) and cwd_raw.strip():
        paths.append(_to_path(cwd_raw.strip()))
    cwd = paths[0] if paths else Path.cwd()

    if norm_tool == "Bash":
        command = str(
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or ""
        ).strip()
        # Other shells have other comment and quoting rules.
        is_bash = tool_raw.casefold() == "bash"
        paths.extend(_bash_target_paths(_without_text(command) if is_bash else command, cwd))
        action = f"Bash({command})" if command else "Bash"
    elif norm_tool in {"Write", "Read"}:
        file_path = str(
            tool_input.get("file_path")
            or tool_input.get("path")
            or tool_input.get("Path")
            or tool_input.get("TargetFile")
            or ""
        ).strip()
        if file_path:
            paths.append(cwd / _to_path(file_path))
            action = f"{norm_tool}({file_path.replace(chr(92), '/')})"
        else:
            action = norm_tool
    else:
        arg_path = str(
            tool_input.get("path")
            or tool_input.get("file_path")
            or tool_input.get("directory")
            or ""
        ).strip()
        if arg_path:
            paths.append(cwd / _to_path(arg_path))
            action = f"{norm_tool}({arg_path.replace(chr(92), '/')})"
        else:
            action = norm_tool

    if not paths:
        paths.append(Path.cwd())
    return action, paths


def _may_be_rules_file(path: Path) -> bool:
    """Whether ``path`` is a rules file; also true if that cannot be checked, so that reading it denies."""
    try:
        return stat.S_ISREG(path.stat().st_mode)  # is_file() hides a missing permission since Python 3.14
    except OSError as exc:
        return exc.errno not in _NO_SUCH_FILE and getattr(exc, "winerror", None) != 21  # drive not ready
    except ValueError:
        return False


_NO_SUCH_FILE = {
    errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP, errno.EINVAL, errno.ENAMETOOLONG}
_SERVER_WITHOUT_SHARE = re.compile(r"[\\/]{2}[^\\/]*[\\/]?")


def discover_permission_files(target_path: Path) -> list[Path]:
    """Return all LOCK.permissions.{json,txt} files from ``target_path`` up to filesystem root."""
    if _is_bare_server(target_path):
        return []
    try:
        resolved = target_path.expanduser().resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        resolved = target_path
    try:
        start = resolved if resolved.is_dir() else resolved.parent
    except (OSError, ValueError):  # e.g. a word that is too long for a file name
        start = resolved.parent
    found: list[Path] = []
    seen: set[Path] = set()
    for directory in (start, *start.parents):
        for filename in perm_mod.PERMISSIONS_FILENAMES:
            candidate = directory / filename
            if candidate not in seen and _may_be_rules_file(candidate):
                seen.add(candidate)
                found.append(candidate)
                break
    return found


def evaluate_path_permissions(
    agent: str,
    action: str,
    target_paths: list[Path],
) -> dict[str, Any]:
    """Evaluate ``action`` for ``agent`` across all discovered ancestor LOCK.permissions files.

    Most restrictive decision wins (``deny > ask > allow``). Any unreadable or
    corrupt permission file fails closed to ``deny``.
    """
    perm_files: list[Path] = []
    seen: set[Path] = set()
    for path in target_paths:
        for pf in discover_permission_files(path):
            if pf not in seen:
                seen.add(pf)
                perm_files.append(pf)

    if not perm_files:
        return {
            "decision": "allow",
            "agent": agent,
            "action": action,
            "matched_file": None,
            "reason": "no_lock_permissions_file",
            "checked_files": [],
        }

    worst_decision = "allow"
    matched_file: str | None = None
    reason = "allowed_by_lock_permissions"

    for pf in perm_files:
        try:
            raw_text = pf.read_text(encoding="utf-8")
            perm_obj = json.loads(raw_text)
            if not isinstance(perm_obj, dict):
                raise ValueError("LOCK.permissions root must be a JSON object")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            return {
                "decision": "deny",
                "agent": agent,
                "action": action,
                "matched_file": str(pf),
                "reason": f"fail_closed_invalid_permissions_file: {exc}",
                "checked_files": [str(p) for p in perm_files],
            }

        decision = perm_mod.evaluate(perm_obj, agent, action)
        if decision not in DECISION_SEVERITY:
            decision = "deny"
        if DECISION_SEVERITY[decision] > DECISION_SEVERITY[worst_decision]:
            worst_decision = decision
            matched_file = str(pf)
            reason = f"{decision}_by_{pf.name}"

    return {
        "decision": worst_decision,
        "agent": agent,
        "action": action,
        "matched_file": matched_file,
        "reason": reason,
        "checked_files": [str(p) for p in perm_files],
    }


def evaluate_pretooluse_payload(
    payload: dict[str, Any],
    *,
    default_agent: str = "claude",
) -> dict[str, Any]:
    """Evaluate a PreToolUse hook payload dict against LOCK.permissions.json."""
    agent = str(
        payload.get("agent")
        or os.environ.get("ELLMOS_AGENT_PROVIDER")
        or default_agent
    ).strip() or default_agent
    action, paths = _extract_action_and_paths(payload)
    return evaluate_path_permissions(agent, action, paths)


def _read_stdin_payload() -> tuple[dict[str, Any] | None, str | None]:
    raw = sys.stdin.read()
    if not raw.strip():
        return None, "fail_closed_empty_stdin_payload"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"fail_closed_invalid_stdin_json: {exc}"
    if not isinstance(data, dict):
        return None, f"fail_closed_stdin_payload_not_object: {type(data).__name__}"
    return data, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mechanical PreToolUse enforcement guard for LOCK.permissions.json",
    )
    parser.add_argument("--agent", default="claude", help="Agent identifier (claude|codex|gemini|kimi)")
    parser.add_argument("--check", action="store_true", help="Direct CLI check mode (instead of stdin hook payload)")
    parser.add_argument("--action", help="Action string in --check mode, e.g. 'Bash(rm -rf x)'")
    parser.add_argument("--path", type=Path, default=Path.cwd(), help="Target file or directory in --check mode")
    parser.add_argument("--strict-ask", action="store_true", help="Return exit code 3 on 'ask' decisions")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON on stdout")
    args = parser.parse_args(argv)

    if args.check:
        if not args.action:
            print("permissions_guard: --action is required with --check", file=sys.stderr)
            return 2
        result = evaluate_path_permissions(args.agent, args.action, [args.path])
    else:
        payload, stdin_err = _read_stdin_payload()
        if stdin_err is not None or payload is None:
            result = {
                "decision": "deny",
                "agent": args.agent,
                "action": "<invalid-stdin>",
                "matched_file": "<stdin>",
                "reason": stdin_err or "fail_closed_invalid_stdin_payload",
                "checked_files": [],
            }
        else:
            try:
                result = evaluate_pretooluse_payload(payload, default_agent=args.agent)
            except Exception as exc:  # any other exit code than 2 would let the command run
                result = {
                    "decision": "deny",
                    "agent": args.agent,
                    "action": "<unchecked>",
                    "matched_file": None,
                    "reason": f"fail_closed_guard_error: {type(exc).__name__}: {exc}",
                    "checked_files": [],
                }

    decision = result["decision"]
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False))
        if decision == "deny":
            return 2
        if decision == "ask" and args.strict_ask:
            return 3
        return 0

    if decision == "deny":
        print(
            f"BLOCKED by LOCK.permissions.json ({result['matched_file']}): "
            f"agent={result['agent']} action={result['action']} ({result['reason']})",
            file=sys.stderr,
        )
        return 2

    if decision == "ask":
        hook_response = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": (
                    f"LOCK.permissions.json ({result['matched_file']}) requires confirmation "
                    f"for {result['action']} (agent={result['agent']})"
                ),
            }
        }
        print(json.dumps(hook_response, ensure_ascii=False))
        return 3 if args.strict_ask else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
