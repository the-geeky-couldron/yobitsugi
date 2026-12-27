"""Isolated installation of scanner binaries into a yobitsugi-managed venv.

Why a separate venv:
    Scanners like semgrep pull in heavy dependency trees. If we `pip install` them into
    the user's main Python env we risk version conflicts; if we `pipx install` we add a
    pipx dependency and global state we don't fully control. Owning our own venv at
    ~/.yobitsugi/tools/venv/ keeps everything sandboxed and easy to wipe.

Only Python scanners (install.method == "pip") are auto-installed. For other runtimes
(npm/go/gem/cargo/system), we print the install hint and let the user (or the assistant
calling us) decide how to bootstrap them.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import venv
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

# Default (persistent) install location. The values are mutated by
# `ephemeral_tools_dir()` so a single run can use a throwaway venv. Other modules
# read these via `tools.TOOLS_DIR` / `tools.VENV_DIR` (never via `from ... import`)
# so the swap is visible everywhere.
TOOLS_DIR = Path.home() / ".yobitsugi" / "tools"
VENV_DIR = TOOLS_DIR / "venv"
MANIFEST_PATH = TOOLS_DIR / "installed.json"


@dataclass
class InstallPlan:
    """What `yobitsugi install-scanners` will do for one scanner."""

    name: str
    method: str  # "pip" | "npm" | "go" | "gem" | "cargo" | "system" | "manual"
    package: str | None  # package identifier for pip/npm/go/cargo
    hint: str | None  # human-readable install command for non-pip methods
    already_installed: bool = False


def tools_bin_path() -> Path:
    """Return the directory the venv's installed CLIs land in."""
    return VENV_DIR / ("Scripts" if os.name == "nt" else "bin")


def venv_python() -> Path:
    """Path to the Python interpreter inside the managed venv."""
    return tools_bin_path() / ("python.exe" if os.name == "nt" else "python")


def venv_exists() -> bool:
    return venv_python().is_file()


def ensure_venv() -> Path:
    """Create the managed venv if it doesn't exist. Returns its bin/Scripts path."""
    if not venv_exists():
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        builder = venv.EnvBuilder(with_pip=True, clear=False, symlinks=os.name != "nt")
        builder.create(str(VENV_DIR))
        # Newly created venvs ship with the bundled pip; bring it up to date so the
        # scanner installs themselves run against a known-good resolver.
        subprocess.run(
            [str(venv_python()), "-m", "pip", "install", "--quiet", "--upgrade", "pip"],
            check=False,
        )
    return tools_bin_path()


def load_manifest() -> dict[str, dict]:
    if not MANIFEST_PATH.is_file():
        return {}
    try:
        return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def save_manifest(manifest: dict[str, dict]) -> None:
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")


# Newer releases to force over a scanner's own exact pins, where those pins hold
# back a security fix. Safe only because the managed venv is private to us.
#   semgrep 1.190.0 pins mcp==1.29.0 and wcmatch~=8.3, both with published CVEs.
SECURITY_OVERRIDES: dict[str, list[str]] = {
    "semgrep": ["mcp>=1.30,<2", "wcmatch>=13"],
}


def _pip_install(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(venv_python()), "-m", "pip", "install", "--upgrade", *args],
        capture_output=True,
        text=True,
    )


def _apply_overrides(name: str, package: str) -> str:
    """Patch vulnerable transitive dependencies; back out if the tool breaks."""
    overrides = SECURITY_OVERRIDES.get(name)
    if not overrides:
        return ""
    if _pip_install(*overrides).returncode == 0:
        binary = tools_bin_path() / (f"{name}.exe" if os.name == "nt" else name)
        check = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
        if check.returncode == 0:
            return " (with patched dependencies)"
    # A working scanner matters more than patched, unused code paths.
    _pip_install("--force-reinstall", package)
    return " (WARNING: could not patch its vulnerable dependencies: " + ", ".join(overrides) + ")"


def install_python_tool(name: str, package: str) -> tuple[bool, str]:
    """`pip install` a single package into the managed venv.

    Returns (success, message). Updates the manifest on success.
    """
    ensure_venv()
    result = _pip_install(package)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout).strip()[-1000:]

    note = _apply_overrides(name, package)
    manifest = load_manifest()
    manifest[name] = {"package": package, "method": "pip"}
    save_manifest(manifest)
    return True, f"installed {package} into {VENV_DIR}{note}"


def uninstall_all() -> Path | None:
    """Wipe the managed venv entirely. Returns the path that was removed, or None."""
    if not TOOLS_DIR.exists():
        return None
    shutil.rmtree(TOOLS_DIR)
    return TOOLS_DIR


def build_install_plans(
    registry: dict, missing_binaries: Iterable[str] | None = None
) -> list[InstallPlan]:
    """Walk the scanners registry, return one InstallPlan per scanner.

    If `missing_binaries` is provided, the plan list is filtered to only those whose
    binary is in that set.
    """
    bin_dir = tools_bin_path() if venv_exists() else None
    seen: set[str] = set()
    plans: list[InstallPlan] = []
    for _lang, scanners in registry.items():
        for scanner in scanners:
            name = scanner["name"]
            if name in seen:
                continue
            seen.add(name)
            if missing_binaries is not None and scanner["binary"] not in missing_binaries:
                continue
            install = scanner.get("install") or {}
            method = install.get("method", "manual")
            already = False
            if method == "pip" and bin_dir is not None:
                candidate = bin_dir / scanner["binary"]
                if candidate.exists():
                    already = True
            plans.append(
                InstallPlan(
                    name=name,
                    method=method,
                    package=install.get("package"),
                    hint=install.get("hint"),
                    already_installed=already,
                )
            )
    return plans


@contextlib.contextmanager
def ephemeral_tools_dir(base: Path | None = None) -> Iterator[Path]:
    """Swap TOOLS_DIR / VENV_DIR / MANIFEST_PATH to a fresh temp directory for
    the duration of a single yobitsugi run, then delete it on exit.

    Used by `yobitsugi scan --ephemeral-tools`
    so a one-shot invocation can install scanners into an isolated venv that's
    automatically torn down once the scan is done. Cleanup
    runs in a finally block so it triggers on exceptions, SIGINT, and normal
    completion alike.

    `base` lets the caller pin the temp directory under a known parent (mainly
    useful for tests). Default is `tempfile.mkdtemp()` under the OS temp root.
    """
    global TOOLS_DIR, VENV_DIR, MANIFEST_PATH
    saved = (TOOLS_DIR, VENV_DIR, MANIFEST_PATH)

    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="venv-", dir=str(base)))
    else:
        tmp = Path(tempfile.mkdtemp(prefix="yobitsugi-tools-"))

    TOOLS_DIR = tmp
    VENV_DIR = tmp / "venv"
    MANIFEST_PATH = tmp / "installed.json"
    try:
        yield tmp
    finally:
        TOOLS_DIR, VENV_DIR, MANIFEST_PATH = saved
        # ignore_errors so cleanup never masks a real exception from the
        # body — if a file is locked on Windows we'd rather leak the temp dir
        # than swallow the underlying failure.
        shutil.rmtree(tmp, ignore_errors=True)


@dataclass(frozen=True)
class NativeTool:
    """A single-binary scanner published on GitHub Releases."""

    repo: str
    version: str
    # (system, arch) → (asset name, SHA-256 of the asset)
    assets: dict[tuple[str, str], tuple[str, str]]


# Pinned on purpose: "latest" would run whatever a compromised release contains.
# To update: change `version`, then the checksums from the project's release page.
NATIVE_TOOLS: dict[str, NativeTool] = {
    "trufflehog": NativeTool(
        "trufflesecurity/trufflehog",
        "3.101.0",
        {
            ("linux", "amd64"): (
                "trufflehog_3.101.0_linux_amd64.tar.gz",
                "6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67",
            ),
            ("linux", "arm64"): (
                "trufflehog_3.101.0_linux_arm64.tar.gz",
                "24238c8ce1fd697755db00a229378c629e1f99bef43649e26632e845c3dcf0ea",
            ),
            ("darwin", "amd64"): (
                "trufflehog_3.101.0_darwin_amd64.tar.gz",
                "029a4f24b93f0c5e4854ca47ca9ddbfb28f86d28647ab1e28d6ab4a230cbe5f0",
            ),
            ("darwin", "arm64"): (
                "trufflehog_3.101.0_darwin_arm64.tar.gz",
                "d6877745ab92dfec44e80b56c88e32c0605997e680daaf161c1c88200e6a5a8c",
            ),
            ("windows", "amd64"): (
                "trufflehog_3.101.0_windows_amd64.tar.gz",
                "e14480f3e45136492a464129217e9551bc656ae56fdca553b237b1cc6a09fbdd",
            ),
            ("windows", "arm64"): (
                "trufflehog_3.101.0_windows_arm64.tar.gz",
                "d5ea91fb2fc700ed76300b6c734de936418b0bbdbf1de70b89ac6b5205bd6484",
            ),
        },
    ),
    "osv-scanner": NativeTool(
        "google/osv-scanner",
        "2.8.1",
        {
            ("linux", "amd64"): (
                "osv-scanner_linux_amd64",
                "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
            ),
            ("linux", "arm64"): (
                "osv-scanner_linux_arm64",
                "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
            ),
            ("darwin", "amd64"): (
                "osv-scanner_darwin_amd64",
                "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
            ),
            ("darwin", "arm64"): (
                "osv-scanner_darwin_arm64",
                "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
            ),
            ("windows", "amd64"): (
                "osv-scanner_windows_amd64.exe",
                "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
            ),
            ("windows", "arm64"): (
                "osv-scanner_windows_arm64.exe",
                "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9",
            ),
        },
    ),
    "hadolint": NativeTool(
        "hadolint/hadolint",
        "2.17.0",
        {
            ("linux", "amd64"): (
                "hadolint-linux-x86_64",
                "f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3",
            ),
            ("linux", "arm64"): (
                "hadolint-linux-arm64",
                "10253e832d05a2a0abeae267260d2b046517b7e6249340f55672b6eb300f6ecf",
            ),
            ("darwin", "amd64"): (
                "hadolint-macos-x86_64",
                "e72f0589bdc81a19cc83e4f5ca2f8c74be812fc6c158aacc04a3b56cfe944dc4",
            ),
            ("darwin", "arm64"): (
                "hadolint-macos-arm64",
                "bb33421eb8104943f62039656aeb8396a2fbc129a3f83f658217c54ca10c04f2",
            ),
            ("windows", "amd64"): (
                "hadolint-windows-x86_64.exe",
                "c091485e4f0aff4756fb55162f47de3188e052f80dcc2faf01b456ab3bd0795a",
            ),
        },
    ),
}

_ARCHES = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 - fixed https URLs
        return resp.read()


def install_native_tool(name: str) -> tuple[bool, str]:
    """Download a pinned release binary into the managed tools dir.

    The archive's SHA-256 is checked before anything is written or executed.
    Returns (success, message); failures are non-fatal for a scan.
    """
    spec = NATIVE_TOOLS[name]
    target = tools_bin_path() / (f"{name}.exe" if os.name == "nt" else name)
    if target.exists():
        return True, f"{name} already at {target}"

    system, machine = platform.system().lower(), platform.machine().lower()
    asset = spec.assets.get((system, _ARCHES.get(machine, machine)))
    if asset is None:
        return False, (
            f"no {name} build for {system}/{machine}; see https://github.com/{spec.repo}#installation"
        )
    filename, expected = asset
    url = f"https://github.com/{spec.repo}/releases/download/v{spec.version}/{filename}"
    try:
        data = _download(url)
    except OSError as e:
        return False, f"could not download {url}: {e}"

    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        return (
            False,
            f"checksum mismatch for {filename}: expected {expected}, got {actual}. Not installed.",
        )

    if filename.endswith(".tar.gz"):
        try:
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                member = tf.extractfile(target.name)
                if member is None:
                    raise KeyError(target.name)
                data = member.read()
        except (KeyError, tarfile.TarError) as e:
            return False, f"{filename} has no usable {target.name}: {e}"

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(0o755)
    return True, f"installed {name} {spec.version} → {target}"


def install_missing_native_tools(names: Iterable[str]) -> list[tuple[str, bool, str]]:
    """Install each named tool that isn't available yet. Returns (name, ok, message)."""
    return [(n, *install_native_tool(n)) for n in names if n in NATIVE_TOOLS and which(n) is None]


def node_bin_path() -> Path:
    """Where eslint and other npm-installed scanner binaries end up.

    `npm install --prefix <tools_dir>/node <pkg>` creates
    ``<tools_dir>/node/node_modules/.bin/`` with one entry per installed
    package's executable. Same dir whether the tools dir is the persistent
    ``~/.yobitsugi/tools/`` or the ``tempfile.mkdtemp()`` from
    ``ephemeral_tools_dir()``.
    """
    return TOOLS_DIR / "node" / "node_modules" / ".bin"


ESLINT_PACKAGES = (
    "eslint@^10",
    "eslint-plugin-security@^4",
    "@typescript-eslint/parser@^8",
    "typescript@^5",
)


def eslint_ready() -> bool:
    """Is our own eslint, together with the plugins our config needs, installed?"""
    modules = TOOLS_DIR / "node" / "node_modules"
    return all(
        (modules / p).is_dir()
        for p in ("eslint", "eslint-plugin-security", "@typescript-eslint/parser")
    )


def install_eslint_into_tools_dir() -> tuple[bool, str]:
    """`npm install` eslint and its security plugin into the managed tools dir.

    Always our own copy: an eslint found on PATH lacks the plugins our config
    loads. Install scripts are disabled, since none of the packages need them.
    """
    if eslint_ready():
        return True, f"eslint already at {node_bin_path()}"
    npm = which("npm")
    if npm is None:
        return False, "npm not found on PATH. Install Node.js from https://nodejs.org/ and re-run."

    node_root = TOOLS_DIR / "node"
    node_root.mkdir(parents=True, exist_ok=True)
    cmd = [
        npm,
        "install",
        "--prefix",
        str(node_root),
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--silent",
        *ESLINT_PACKAGES,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "npm install timed out after 5 minutes"
    except OSError as e:
        return False, f"npm install failed: {e}"
    if result.returncode != 0:
        msg = (result.stderr or result.stdout).strip()[-800:]
        return False, f"npm install exited {result.returncode}: {msg}"
    if not eslint_ready():
        return False, f"npm install succeeded but eslint is missing under {node_root}"
    return True, f"installed eslint → {node_bin_path()}"


def install_missing_pip_scanners(
    registry: dict, languages: Iterable[str] | None = None
) -> tuple[list[str], list[str]]:
    """Install every pip-installable scanner whose binary is currently missing
    from PATH and from the managed venv. Returns (installed, failed) name lists.

    When `languages` is provided, only scanners registered under those languages
    (plus `_cross_language`) are considered — this avoids pulling semgrep into
    the ephemeral venv if the repo has no code semgrep would scan. When it's
    None, every pip scanner in the registry is considered.

    This is the programmatic equivalent of `yobitsugi install-scanners`, factored
    out so `--ephemeral-tools` can call it without spawning a subprocess.
    """
    # Figure out which scanners are in scope.
    if languages is not None:
        in_scope_names: set[str] = set()
        for lang in list(languages) + ["_cross_language"]:
            for s in registry.get(lang, []) or []:
                in_scope_names.add(s["name"])
    else:
        in_scope_names = {s["name"] for scanners in registry.values() for s in (scanners or [])}

    # Which binaries are missing?
    missing_binaries: set[str] = set()
    for scanners in registry.values():
        for s in scanners or []:
            if s["name"] not in in_scope_names:
                continue
            if which(s["binary"]) is None:
                missing_binaries.add(s["binary"])

    plans = [
        p
        for p in build_install_plans(registry, missing_binaries=missing_binaries)
        if p.name in in_scope_names and p.method == "pip" and not p.already_installed
    ]
    if not plans:
        return [], []

    ensure_venv()
    installed: list[str] = []
    failed: list[str] = []
    for plan in plans:
        ok, _msg = install_python_tool(plan.name, plan.package or plan.name)
        (installed if ok else failed).append(plan.name)
    return installed, failed


def _search_dirs() -> list[Path]:
    """Where scanners may live besides PATH, in order of preference.

    The third entry is the environment yobitsugi itself runs in: pipx and
    `uv tool` expose only the `yobitsugi` command, so its bundled scanners
    (bandit, zizmor, …) are not on the user's PATH.
    """
    return [
        node_bin_path(),
        tools_bin_path(),
        Path(sys.executable).parent,
        # Where `mix escript.install` puts sobelow. It isn't on PATH by default.
        Path.home() / ".mix" / "escripts",
    ]


def which(binary: str, env: dict[str, str] | None = None) -> str | None:
    """Locate a scanner in the managed dirs, on PATH, or next to our interpreter."""
    managed_node, managed_bin, *fallbacks = (str(d) for d in _search_dirs())
    if binary == "eslint":
        # A foreign eslint can't load our config's plugins.
        return shutil.which(binary, path=managed_node) if eslint_ready() else None
    path = os.environ.get("PATH", "") if env is None else env.get("PATH", "")
    return shutil.which(binary, path=os.pathsep.join([managed_node, managed_bin, path, *fallbacks]))


def scanner_env() -> dict[str, str]:
    """Environment for scanner subprocesses."""
    env = prepend_to_path()
    own_bin = str(Path(sys.executable).parent)
    if own_bin not in env["PATH"].split(os.pathsep):
        env["PATH"] = os.pathsep.join([env["PATH"], own_bin])
    env["YOBITSUGI_NODE_MODULES"] = str(TOOLS_DIR / "node")
    # Tools that decode with the locale's encoding break on non-ASCII source.
    env["PYTHONUTF8"] = "1"
    return env


def prepend_to_path(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of ``env`` (or ``os.environ``) with the managed venv bin
    AND the npm-installed node bin prepended to PATH.

    Two dirs to add (in order — Python scanners first, then node scanners):

    - ``tools_bin_path()``  → bandit / safety / pip-audit / semgrep /
      flawfinder / shellcheck / zizmor, plus the downloaded binaries.
      Go binary).
    - ``node_bin_path()``   → eslint (auto-installed via npm).

    Both dirs share the same ephemeral lifecycle when ``--ephemeral-tools``
    is in play — created inside the temp ``TOOLS_DIR``, removed by the
    ``ephemeral_tools_dir()`` ``finally`` clause.
    """
    base = dict(env if env is not None else os.environ)
    existing = base.get("PATH", "")
    parts = existing.split(os.pathsep) if existing else []

    candidates: list[Path] = []
    if tools_bin_path().is_dir():
        candidates.append(tools_bin_path())
    if node_bin_path().is_dir():
        candidates.append(node_bin_path())

    for path in candidates:
        s = str(path)
        if s not in parts:
            parts.insert(0, s)
    base["PATH"] = os.pathsep.join(parts)
    return base


def main(argv: list[str] | None = None) -> int:
    """`python -m yobitsugi.core.tools` — small CLI for debugging the venv state."""
    import argparse

    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("show", help="Print venv path and installed tools.")
    sub.add_parser("clean", help="Delete the managed venv and manifest.")
    args = p.parse_args(argv)

    if args.cmd == "clean":
        removed = uninstall_all()
        print(f"removed: {removed}" if removed else "nothing to remove")
        return 0

    # default: show
    print(f"venv:      {VENV_DIR}")
    print(f"exists:    {venv_exists()}")
    print(f"bin dir:   {tools_bin_path()}")
    print(f"manifest:  {MANIFEST_PATH}")
    print("installed:")
    for name, meta in load_manifest().items():
        print(f"  {name:<14}  {meta.get('package', '?')}  ({meta.get('method', '?')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
