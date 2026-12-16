"""Offline Trivy adapter. No network library, inherited tool arguments or project hooks."""
import hashlib, json, os, re, shutil, stat, sys, tarfile, uuid, zipfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC))
from isolated import new_box, run, cleanup

HOME = SRC.parent / '.local' / 'trivy'
PIN = json.loads((SRC / 'trivy-pin.json').read_text('utf-8'))
MIB = 1024 * 1024
LEVELS = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN']

def require(ok):
    if not ok:
        raise ValueError('invalid local data')

def digest(file):
    require(file.is_file() and not file.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    with file.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()

def install():
    src = HOME / ('trivy-' + PIN['version'] + '.zip')
    require(digest(src) == PIN['archive'])
    tmp = HOME / (uuid.uuid4().hex + '.tmp')
    try:
        with zipfile.ZipFile(src) as z:
            require(z.getinfo('trivy.exe').file_size < 400*MIB)
            with z.open('trivy.exe') as inp, tmp.open('xb') as out:
                shutil.copyfileobj(inp,out,MIB)
        require(digest(tmp) == PIN['binary'])
        os.replace(tmp,HOME/'trivy.exe')
    finally:
        tmp.unlink(missing_ok=True)
    return {'installed':True}

def unpack(cache, key, sha):
    require(re.fullmatch('[0-9a-f]{64}',sha))
    file=HOME/(sha+'.tar.gz')
    dest=cache/('db' if key=='db' else 'policy/content')
    dest.mkdir(parents=True)
    seen=set()
    total=0
    # The compressed layer is verified before parsing; never extract archive links,
    # arbitrary files, absolute names, alternate streams or traversal components.
    require(digest(file)==sha)
    with tarfile.open(file,'r|gz',bufsize=MIB) as tar:
        for entry in tar:
            name=entry.name.removeprefix('./')
            require(entry.isfile() and not entry.issparse() and entry.size>=0)
            if key=='db':
                require(name in ('trivy.db','metadata.json'))
                require(entry.size <= (4*1024*MIB if name=='trivy.db' else 16384))
            else:
                require(re.fullmatch(r'(?:policies|commands|specs|lib)/(?:[A-Za-z0-9_+-]+/)*[A-Za-z0-9_.+-]+\.(?:rego|yaml|json)',name))
                require(entry.size<=MIB)
            total+=entry.size
            require(name.lower() not in seen and len(seen)<5000 and (key=='db' or total<=32*MIB))
            seen.add(name.lower())
            output=dest/name
            output.parent.mkdir(parents=True,exist_ok=True)
            with tar.extractfile(entry) as inp, output.open('xb') as out:
                shutil.copyfileobj(inp,out,MIB)
    if key=='db':
        require(seen=={'metadata.json','trivy.db'} and (dest/'trivy.db').stat().st_size>10*MIB)
        meta=json.loads((dest/'metadata.json').read_bytes())
        require(meta['Version']==2)
        updated=datetime.fromisoformat(meta['UpdatedAt'])
        require(updated.tzinfo is not None and updated <= datetime.now(timezone.utc)+timedelta(hours=12))
        return updated.date().isoformat()
    require(sum(n.endswith('.rego') for n in seen)>100)

def parse_document(doc, files):
    require(doc.get('SchemaVersion')==2 and doc.get('ArtifactType')=='filesystem')
    results=doc.get('Results',[])
    require(isinstance(results,list))
    issues=[]
    seen=set()
    for result in results:
        name=result['Target'].replace('\\','/').removeprefix('./')
        # Some manifests report a display suffix. Locations must still be in the staged set.
        if name not in files and name.endswith(')'):
            name=name.rsplit(' (',1)[0]
        if name.startswith('repo/') and name not in files:
            name=name[5:]
        if name not in files and not any(result.get(k) for k in ('Vulnerabilities','Secrets','Misconfigurations')):
            continue
        require(name in files)
        for kind,field,code in [('vulnerability','Vulnerabilities','VulnerabilityID'),
                                ('misconfiguration','Misconfigurations','ID'),('secret','Secrets','RuleID')]:
            for item in result.get(field) or []:
                if kind=='misconfiguration' and item.get('Status','FAIL')!='FAIL':
                    continue
                rule=item[code]
                require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,159}',rule))
                severity=item.get('Severity','UNKNOWN')
                require(severity in LEVELS)
                loc=(item.get('CauseMetadata') or {}).get('StartLine') if kind=='misconfiguration' else item.get('StartLine')
                line=loc if isinstance(loc,int) and 0<loc<2**31 else None
                row=dict(kind=kind,id=rule,severity=severity,path=files[name],line=line)
                if kind=='vulnerability':
                    for dst,src in [('pkg','PkgName'),('installed','InstalledVersion'),('fixed','FixedVersion')]:
                        v=item.get(src,'')
                        pattern=r'(?:@?[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+' if dst=='pkg' else r'[0-9A-Za-z][0-9A-Za-z.~+_,: <>=!*^-]*'
                        if isinstance(v,str) and len(v)<=240 and re.fullmatch(pattern,v):
                            row[dst]=v
                # No matched code, values, snippets, arbitrary messages or URLs cross the pipe.
                key=tuple(row.items())
                if key not in seen:
                    issues.append(row)
                    seen.add(key)
    issues.sort(key=lambda i:(LEVELS.index(i['severity']),i['path'],i['line'] or 0,i['id']))
    return {'findings':issues,'targets':len(results),'files':len(files)}

def check(job):
    stage='TRIVY_ISOLATION'
    box=None
    try:
        from trivy_input import stage as copy_inputs
        if not (HOME/'trivy.exe').is_file():
            return {'error':'TRIVY_SETUP'}
        box,sid=new_box(HOME,{'trivy.exe':PIN['binary']})
        repo=box/'repo'
        repo.mkdir()
        stage='TRIVY_INPUT'
        if job['op']=='verify':
            # Fixed benign fixture only. The online update command takes no project paths.
            (repo/'Dockerfile').write_text('FROM scratch\nCOPY sample.txt /sample.txt\n',encoding='utf-8')
            (repo/'package-lock.json').write_text('{"name":"sample","lockfileVersion":3,"packages":{"":{"name":"sample"},"node_modules/sg-sample":{"version":"1.0.0"}}}',encoding='utf-8')
            files={p.name:p.name for p in repo.iterdir()}
        else:
            require(job['op']=='scan')
            files=copy_inputs(Path(job['root']),repo)
        if not files:
            return {'error':'TRIVY_SKIPPED'}
        stage='TRIVY_DB_INVALID'
        cache=box/'tmp'/'cache'
        updated=unpack(cache,'db',job['db'])
        unpack(cache,'checks',job['checks'])
        (cache/'policy/metadata.json').write_text(json.dumps({
            'Digest':'sha256:'+job['checks'],'MajorVersion':2,'DownloadedAt':job['created'][:10]+'T00:00:00Z'
        }),encoding='utf-8')
        (box/'modules').mkdir()
        args=['fs','--config=','--ignorefile=','--secret-config=','--module-dir','modules',
              '--cache-dir',str(cache),'--cache-backend','memory','--skip-db-update',
              '--skip-java-db-update','--skip-check-update','--skip-vex-repo-update',
              '--skip-version-check','--disable-telemetry','--offline-scan','--no-progress',
              '--timeout','6m','--format','json','--scanners','vuln,misconfig,secret','repo']
        stage='TRIVY_ISOLATION'
        code,payload,err=run(box,sid,args,400,trivy=True)
        stage='TRIVY_ENGINE'
        if code:
            return {'error':stage}
        stage='TRIVY_OUTPUT'
        doc=json.loads(payload)
        actual=doc.get('Trivy',{}).get('Version')
        require(actual==PIN['version'])
        result=parse_document(doc,files)
        result['updated']=updated
        diagnostics=err.lower()
        if any(x in diagnostics for x in (b'embedded',b'failed to parse',b'failed to analyze',b'failed to scan',
                                           b'unable to parse',b'failed to load',b'failed to evaluate',b'failed to read')):
            result['error']='TRIVY_SKIPPED'
        if job['op']=='verify':
            require(any(r.get('Target')=='Dockerfile' and r.get('Misconfigurations') for r in doc.get('Results',[])))
            require(any(r.get('Target')=='package-lock.json' for r in doc.get('Results',[])))
        return result
    except Exception:
        return {'error':stage}
    finally:
        if box is not None:
            cleanup(box)

def read_record(job):
    # Use the same pinned local handles for validation and reading. Never
    # reopen the supplied path in Node or forward a parser diagnostic.
    from contextlib import ExitStack
    from trivy_input import _pin_tree, _unsafe_name, _read_text
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj
    path = Path(job['path'])
    require(path.suffix.lower() == '.json' and not _unsafe_name(path.name))
    with ExitStack() as stack:
        _pin_tree(path.parent, stack)
        raw = _read_text(path, 64 * 1024)
    require(raw is not None)
    return {'record': json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique)}

def paths(job):
    from trivy_input import validate_root
    for value in job['paths']:
        p=Path(value)
        if job['mode']=='out':
            # Validate one existing ancestor at a time, before descending.
            parts=p.parts
            require(len(parts)>1)
            from trivy_input import _unsafe_name, _drive_type
            require(_drive_type(p.anchor) in (2,3))
            current=Path(p.anchor)
            exists=True
            for part in parts[1:]:
                require(not _unsafe_name(part))
                current/=part
                if exists:
                    try:
                        current.lstat()
                        validate_root(current)
                    except FileNotFoundError:
                        exists=False
        else:
            validate_root(p.parent if job['mode']=='config' else p)
    return {'local':True}

if __name__=='__main__':
    try:
        job=json.load(sys.stdin.buffer)
        if job.get('op')=='record':
            result=read_record(job)
        else:
            result=install() if job.get('op')=='install' else paths(job) if job.get('op')=='paths' else check(job)
        print(json.dumps(result,ensure_ascii=True))
    except Exception:
        print('{"error":"TRIVY_ISOLATION"}')
