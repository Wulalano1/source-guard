"""Maintainer-only rebuild of offline ID statistics from one pinned public archive."""

import hashlib
import http.client
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
DIGEST = "4a4b3bb57c77a14303a6554559890fc51b80728c7cd59b4debbeba5fcd49d8d3"
LANGUAGES = set("javascript typescript php kotlin java swift python go ruby rust csharp bash scala c html".split())
LIMIT = 8 * 1024 * 1024


def download():
    # No redirect, authentication, project argument or configurable destination.
    client = http.client.HTTPSConnection("codeload.github.com", timeout=45)
    try:
        client.request("GET", "/semgrep/semgrep-rules/zip/" + COMMIT)
        response = client.getresponse()
        if response.status != 200:
            raise ValueError("Unexpected archive response")
        data = response.read(LIMIT + 1)
    finally:
        client.close()
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Archive verification failed")
    return data


def documents(data):
    prefix = f"semgrep-rules-{COMMIT}/"
    entries = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if len(archive.infolist()) > 8192 or sum(f.file_size for f in archive.infolist()) > LIMIT:
            raise ValueError("Archive size limit")
        for f in archive.infolist():
            name = f.filename.removeprefix(prefix)
            if (name == f.filename or name.split("/")[0] not in LANGUAGES or
                    not name.endswith((".yml", ".yaml")) or name.endswith((".test.yml", ".test.yaml"))):
                continue
            if f.file_size > 128 * 1024 or "\\" in name or ".." in name.split("/"):
                raise ValueError("Invalid archive member")
            # Never extract a file or load anything from the archive as a module.
            entries.append([name.rsplit(".", 1)[0].replace("/", "."), archive.read(f).decode("utf-8")])
    if len(entries) != 1038:
        raise ValueError("Unexpected document count")
    return entries


# Reuse the project's pinned YAML parser and language aliases. All input is
# piped as data, never interpolated into the program or passed to a scanner.
PARSER = """
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {parse} from 'yaml';
import {languages, normalizeLanguage, validId} from './src/catalog.mjs';
const groups = new Map([...languages].map(language => [language, new Set()]));
const ids = new Set();
for (const [prefix, text] of JSON.parse(readFileSync(0, 'utf8'))) {
  const doc = parse(text, {schema:'core', maxAliasCount:0, strict:true, logLevel:'error'});
  for (const rule of doc.rules) {
    if (rule.metadata?.category !== 'security') continue;
    const id = prefix + '.' + rule.id;
    if (!validId(id) || !Array.isArray(rule.languages)) throw Error('Invalid metadata');
    const digest = createHash('sha256').update(id).digest('hex').slice(0, 24);
    ids.add(digest);
    for (const key of rule.languages) groups.get(normalizeLanguage(key))?.add(digest);
  }
}
const byLanguage = Object.fromEntries([...groups].map(([key, ids]) => [key, [...ids].sort()]));
process.stdout.write(JSON.stringify({securityIds:ids.size, byLanguage}));
"""


def build():
    entries = documents(download())
    result = subprocess.run(
        ["node", "--input-type=module", "-e", PARSER], cwd=ROOT, timeout=60,
        input=json.dumps(entries).encode("utf-8"), capture_output=True,
    )
    if result.returncode or len(result.stdout) > 128 * 1024:
        raise ValueError("Could not read rule metadata")
    parsed = json.loads(result.stdout)
    groups = parsed["byLanguage"]
    mapped = {item for ids in groups.values() for item in ids}
    if (set(groups) != LANGUAGES or parsed["securityIds"] != 927 or len(mapped) != 871 or
            any(not re.fullmatch("[0-9a-f]{24}", item) for item in mapped)):
        raise ValueError("Unexpected index contents")
    return {
        "source": "https://github.com/semgrep/semgrep-rules", "commit": COMMIT,
        "archiveSha256": DIGEST, "documents": len(entries), "securityIds": parsed["securityIds"],
        "mappedIds": len(mapped), "byLanguage": groups,
    }


if __name__ == "__main__":
    if sys.argv[1:] != ["--download"]:
        raise SystemExit("Use --download to rebuild the pinned public index.")
    index = build()
    target = ROOT / "src" / "baseline.json"
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        out.write((json.dumps(index, indent=2) + "\n").encode("utf-8"))
    Path(out.name).replace(target)
    print(f"Indexed {index['mappedIds']} distinct IDs across {len(index['byLanguage'])} languages.")
