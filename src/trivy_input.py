"""Bounded local text staging for the isolated Windows repository scanner."""
import ctypes as c
import msvcrt
import os
import re
import stat
import unicodedata
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as w
from pathlib import Path

MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_FILES = 50_000
MAX_ENTRIES = 200_000

_SKIP = frozenset("""
node_modules vendor pods venv third_party dist build target coverage out deriveddata
__pycache__ generated reports fixtures __fixtures__ test tests __tests__ __mocks__
e2e androidtest examples __snapshots__
""".split())
_TEXT = frozenset("""
js jsx cjs mjs ts tsx cts mts php phtml kt kts java swift py go rb rs cs sh bash
scala c html vue svelte dart h hpp cc cpp m mm csproj vbproj fsproj gradle
yaml yml tf hcl
""".split())
_MANIFESTS = frozenset("""
composer.json composer.lock package.json package-lock.json yarn.lock npm-shrinkwrap.json
pnpm-lock.yaml bun.lock go.mod go.sum go.work go.work.sum pyproject.toml pipfile
pipfile.lock poetry.lock uv.lock pdm.lock setup.cfg gemfile gemfile.lock cargo.lock
cargo.toml podfile podfile.lock package.resolved pom.xml gradle.lockfile
packages.lock.json packages.config project.assets.json pubspec.lock mix.lock
renv.lock conan.lock vcpkg.json dockerfile containerfile
""".split())
_SENSITIVE = re.compile(
    r"(?:^|[._-])(?:credentials?|secrets?|private[._-]?keys?|passwords?|tokens?|keystores?|"
    r"service[._-]?account|kubeconfig|api[._-]?keys?)(?:[._-]|$)")
_GENERATED = re.compile(
    r"(?:\.d\.[cm]?ts|\.(?:spec|test|generated|min|bundle)\.[^.]+|\.g\.cs|"
    r"(?:^|[._-])(?:api[-_]?docs?|swagger|redoc)(?:[._-][^.]*)?\.html)$")
_DEVICE = re.compile(r"^(?:con|aux|prn|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])(?:\.|$)", re.I)
# Reparse points, offline files and cloud placeholders with recall on open/data access.
_UNSAFE = stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE | 0x40000 | 0x400000

_kernel = c.WinDLL("kernel32", use_last_error=True)
_drive_type = _kernel.GetDriveTypeW
_drive_type.argtypes = [w.LPCWSTR]
_drive_type.restype = w.UINT
_open = _kernel.CreateFileW
_open.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
_open.restype = w.HANDLE
_close = _kernel.CloseHandle
_close.argtypes = [w.HANDLE]
_close.restype = w.BOOL
_attributes = _kernel.GetFileAttributesW
_attributes.argtypes = [w.LPCWSTR]
_attributes.restype = w.DWORD


def _unsafe_name(name):
    return (not name or name.endswith((" ", ".")) or _DEVICE.match(name) or
            any(ch in ':\\/<>"|?*' or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
                for ch in name))


def _candidate(name):
    if (_GENERATED.search(name) or
            re.search(r"(?:^|[._-])(?:trivy(?:ignore)?|auth)(?:[._-].*)?\.(?:ya?ml|json)$", name)):
        return False
    return (name in _MANIFESTS or ("." in name and name.rpartition(".")[2] in _TEXT) or
            name.endswith((".tf.json", ".deps.json", ".dockerfile", ".containerfile")) or
            re.fullmatch(r"(?:dockerfile|containerfile)\.(?:dev(?:elopment)?|prod(?:uction)?|stage|"
                         r"staging|local|ci|build|base|runtime|debug|release|api|web|worker)|"
                         r"requirements[\w.-]*\.txt", name) is not None)


def _attrs(path):
    attrs = _attributes(str(path))
    if attrs == 0xffffffff:
        raise ValueError("TRIVY_INPUT_UNAVAILABLE")
    return attrs


@contextmanager
def _pinned(path, directory):
    # Deny rename/deletion while descending. Open a reparse point itself if a
    # directory entry changes between enumeration and opening, never its target.
    if _attrs(path) & _UNSAFE:
        raise ValueError("TRIVY_INPUT_UNAVAILABLE")
    flags = 0x00200000 | (0x02000000 if directory else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
    handle = _open(str(path), 0 if directory else 0x80000000,
                   3 if directory else 1, None, 3, flags, None)
    if handle == c.c_void_p(-1).value:
        raise ValueError("TRIVY_INPUT_UNAVAILABLE")
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        _close(handle)
        raise
    try:
        info = os.fstat(fd)
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        if not expected(info.st_mode) or info.st_file_attributes & _UNSAFE:
            raise ValueError("TRIVY_INPUT_UNAVAILABLE")
        yield fd, info
    finally:
        os.close(fd)


def _pin_tree(path, stack):
    path = Path(path)
    if (not re.fullmatch(r"[a-zA-Z]:\\", path.anchor) or len(path.parts) < 2 or
            any(_unsafe_name(p) for p in path.parts[1:]) or _drive_type(path.anchor) not in (2, 3)):
        raise ValueError("TRIVY_LOCAL_DIRECTORY_REQUIRED")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        stack.enter_context(_pinned(current, True))
    return path


def validate_root(path):
    """Require an absolute directory on a local fixed/removable Windows volume."""
    try:
        with ExitStack() as stack:
            return _pin_tree(path, stack)
    except OSError:
        raise ValueError("TRIVY_INPUT_UNAVAILABLE") from None


def _read_text(path, remaining):
    with _pinned(path, False) as (fd, info):
        if info.st_nlink > 1:
            return None
        limit = min(MAX_FILE, remaining)
        if info.st_size > limit:
            raise ValueError("TRIVY_INPUT_LIMIT")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or len(data) > limit:
            raise ValueError("TRIVY_INPUT_UNAVAILABLE")
    if (b"\0" in data or data.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF", b"\x1f\x8b"))):
        return None
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return data


def stage(root, dest):
    """Copy only reviewed file types to an empty private directory. No project code runs."""
    selected = {}
    total = entries = 0

    def visit(folder, depth):
        nonlocal entries, total
        if depth > 100:
            raise ValueError("TRIVY_INPUT_LIMIT")
        with os.scandir(folder) as listing:
            for entry in listing:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise ValueError("TRIVY_INPUT_LIMIT")
                name = entry.name.casefold()
                if name.startswith(".") or _unsafe_name(entry.name) or _SENSITIVE.search(name):
                    continue
                path = Path(entry.path)
                attrs = _attrs(path)
                if attrs & (_UNSAFE | stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM):
                    continue
                if attrs & stat.FILE_ATTRIBUTE_DIRECTORY:
                    if name not in _SKIP:
                        with _pinned(path, True):
                            visit(path, depth + 1)
                    continue
                if not _candidate(name):
                    continue
                data = _read_text(path, MAX_TOTAL - total)
                if data is None:
                    continue
                if len(selected) >= MAX_FILES:
                    raise ValueError("TRIVY_INPUT_LIMIT")
                rel = path.relative_to(root)
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as output:
                    output.write(data)
                total += len(data)
                selected[rel.as_posix()] = rel.as_posix()

    try:
        with ExitStack() as stack:
            root = _pin_tree(root, stack)
            dest = _pin_tree(dest, stack)
            if root.is_relative_to(dest) or dest.is_relative_to(root) or any(dest.iterdir()):
                raise ValueError("TRIVY_INPUT_OVERLAP")
            visit(root, 0)
    except OSError:
        raise ValueError("TRIVY_INPUT_UNAVAILABLE") from None
    return selected
