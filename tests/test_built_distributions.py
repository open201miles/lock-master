"""Every py-module must load from an installed wheel and sdist, not only from a clone.

The root modules are shims onto hyphenated directories; a distribution that omits those
directories installs fine and fails on the first import. Needs network access once per
build (setuptools from the package index) and skips with that reason without it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import venv
import zipfile
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent
MODULES = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["py-modules"]
OFFLINE_MARKERS = ("NewConnectionError", "Failed to establish a new connection", "Could not find a version")
ENV = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
ENV["PYTHONUTF8"] = "1"


def _run(*command, cwd) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(c) for c in command], cwd=cwd, env=ENV, text=True, encoding="utf-8", errors="replace",
        capture_output=True, timeout=300,
    )


def _venv(path: Path) -> tuple[Path, Path]:
    venv.EnvBuilder(with_pip=True).create(path)
    scripts = path / ("Scripts" if os.name == "nt" else "bin")
    return scripts / ("python.exe" if os.name == "nt" else "python"), scripts


def _pip_install(python: Path, *args, cwd: Path) -> None:
    result = _run(python, "-m", "pip", "install", *args, cwd=cwd)
    if result.returncode:
        output = result.stdout + result.stderr
        if any(marker in output for marker in OFFLINE_MARKERS):
            pytest.skip("NOT CHECKED: package index unreachable, cannot fetch setuptools to build lock-master")
        pytest.fail(output)


@pytest.fixture(scope="module")
def distributions(tmp_path_factory) -> dict[str, Path]:
    tmp = tmp_path_factory.mktemp("dist")
    source = tmp / "source"  # a copy, so stale build/ or egg-info in the clone cannot leak into the artifacts
    shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns(
        ".git", ".pytest*", ".ruff_cache", "__pycache__", "build", "dist", "*.egg-info", "LOCK*.txt"))
    (source / "pure-locking" / "lock_roots.json").write_text("{}", encoding="utf-8")  # private, gitignored
    python, _ = _venv(tmp / "build-env")
    _pip_install(python, "setuptools>=77", "wheel", cwd=tmp)
    out = tmp / "out"
    out.mkdir()
    for hook in ("build_wheel", "build_sdist"):
        result = _run(python, "-c", f"import sys; from setuptools import build_meta as b; b.{hook}(sys.argv[1])",
                      out, cwd=source)
        assert result.returncode == 0, result.stdout + result.stderr
    return {"wheel": next(out.glob("*.whl")), "sdist": next(out.glob("*.tar.gz"))}


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_installed_distribution_loads_every_module(kind, distributions, tmp_path):
    python, scripts = _venv(tmp_path / "env")
    _pip_install(python, "--no-deps", distributions[kind], cwd=tmp_path)

    broken = {}
    for module in MODULES:  # one process each: a shim extends sys.path and would mask the next one
        result = _run(python, "-I", "-c", (
            "import importlib, sys; from pathlib import Path; "
            f"m = importlib.import_module({module!r}); "
            "assert Path(m.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()), m.__file__"
        ), cwd=tmp_path)
        if result.returncode:
            broken[module] = result.stderr.strip().splitlines()[-1]
    assert not broken

    cli = _run(scripts / ("lock-master-team.exe" if os.name == "nt" else "lock-master-team"), "--help", cwd=tmp_path)
    assert cli.returncode == 0 and "claim-file" in cli.stdout, cli.stderr

    # The installed scanner must still report a foreign lock.
    project = tmp_path / "project"
    project.mkdir()
    check = (python, "-I", "-m", "lock_scan", "--check-dir", project)
    free = _run(*check, cwd=tmp_path)
    assert free.returncode == 0, free.stdout + free.stderr
    created = _run(python, "-I", "-m", "lock_create", project, "--owner", "codex-cli@ELSEWHERE",
                   "--no-contest", cwd=tmp_path)
    assert created.returncode == 0, created.stdout + created.stderr
    locked = _run(*check, cwd=tmp_path)
    assert locked.returncode == 1, locked.stdout + locked.stderr


def test_wheel_carries_no_data_files_from_the_source_directories(distributions):
    with zipfile.ZipFile(distributions["wheel"]) as wheel:
        extra = [n for n in wheel.namelist() if ".dist-info/" not in n and not n.endswith(".py")]
    assert not extra
