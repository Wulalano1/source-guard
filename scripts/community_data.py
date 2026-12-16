"""Read one locked, vendor-supplied data archive. No checkout or package scripts."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_rule_index import COMMIT, DIGEST, ROOT, LIMIT, documents, download

ARCHIVE = ROOT / ".local" / "semgrep-rules-pinned.zip"
SOURCE_EXT = set("php java js jsx ts tsx html swift c cs go py rb scala rs kt sh bash".split())


def load(online):
    if ARCHIVE.is_symlink():
        raise ValueError("unexpected link")
    if ARCHIVE.exists():
        with ARCHIVE.open("rb") as stream:
            data = stream.read(LIMIT + 1)
    elif online:
        data = download()
        with tempfile.NamedTemporaryFile(dir=ARCHIVE.parent, delete=False) as out:
            out.write(data)
        Path(out.name).replace(ARCHIVE)
    else:
        raise ValueError("cache not installed")
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected digest")
    docs = documents(data)
    base = f"semgrep-rules-{COMMIT}/"
    examples = {}
    with ZipFile(io.BytesIO(data)) as archive:
        notice = archive.read(base + "LICENSE").decode("utf-8").strip()
        # Only paired upstream examples, provided to the parser as inert text.
        for info in archive.infolist():
            name = info.filename.removeprefix(base)
            stem, _, ext = name.rpartition(".")
            if (not info.filename.startswith(base) or ext not in SOURCE_EXT or
                    info.file_size > 128 * 1024 or ".." in name.split("/") or "\\" in name):
                continue
            key = stem.removesuffix(".session").replace("/", ".")
            if key.endswith(".fixed"):
                continue
            examples.setdefault(key, []).append([name, archive.read(info).decode("utf-8")])
    return {"commit": COMMIT, "sha256": DIGEST, "notice": notice,
            "documents": [[name, yaml, examples.get(name, [])] for name, yaml in docs]}


if __name__ == "__main__":
    if sys.argv[1:] not in (["--cached"], ["--download"]):
        raise SystemExit(2)
    sys.stdout.buffer.write(json.dumps(load(sys.argv[1] == "--download"), ensure_ascii=False).encode("utf-8"))
