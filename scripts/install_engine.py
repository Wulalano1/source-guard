"""Install exactly the pinned Windows CE runtime. Never imports or executes wheel code."""
import hashlib
import http.client
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WHEEL = ("/packages/06/df/6edcc7ba69b9ddacc5babe628dbd27f1dde8f9e90d2c3d6ec70c4ff13876/"
         "semgrep-1.189.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-win_amd64.whl")
DIGEST = "407559c7eca3c2f543e3eb03def3fb5da8166a2e50f2f4015a84b175e28f5ab1"
LIMIT = 65 * 1024 * 1024

def wheel():
    if len(sys.argv)==2 and sys.argv[1]=="--download":
        client = http.client.HTTPSConnection('files.pythonhosted.org',timeout=90)
        try:
            client.request('GET', WHEEL, headers={'Accept':'application/octet-stream'})
            response = client.getresponse()
            if response.status != 200:
                raise ValueError("Unexpected PyPI status")
            return response.read(LIMIT)
        finally:
            client.close()
    if len(sys.argv)==2 and sys.argv[1].lower().endswith('.whl'):
        name=sys.argv[1]
        if name.startswith(('\\\\','//')):
            raise ValueError("Only local files are allowed")
        with Path(name).open('rb') as f:
            return f.read(LIMIT)
    raise SystemExit('Use --download or a pinned local .whl file.')

def main():
    if sys.platform!='win32' or sys.version_info < (3,11):
        raise SystemExit('Requires Windows x64 and Python 3.11 or newer.')
    data=wheel()
    if hashlib.sha256(data).hexdigest()!=DIGEST:
        raise SystemExit('Wheel verification failed.')
    pins=json.loads((ROOT/'src/engine-sha256.json').read_text(encoding='utf8'))
    with tempfile.TemporaryDirectory(prefix='source-guard-') as temp, zipfile.ZipFile(io.BytesIO(data)) as z:
        for name,digest in pins.items():
            if Path(name).name!=name:
                raise ValueError("Invalid pin")
            for member in z.infolist():
                if member.filename.split('/')[-1]!=name or member.file_size>300*1024*1024:
                    continue
                with z.open(member) as stream:
                    if hashlib.file_digest(stream,'sha256').hexdigest()!=digest:
                        continue
                with z.open(member) as stream, (Path(temp)/name).open('xb') as out:
                    while block:=stream.read(1024*1024):
                        out.write(block)
                break
            else:
                raise SystemExit('Missing pinned file: '+name)
        subprocess.run(['node.exe',str(ROOT/'bin/guard.mjs'),'setup','--python',sys.executable,
                        '--engine',temp],cwd=ROOT,check=True)
if __name__=='__main__':
    main()
