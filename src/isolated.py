"""Run a known local scanner under a temporary no-capability Windows AppContainer SID."""
import hashlib, re, json, sys
import ctypes as c, os, subprocess, msvcrt, uuid, threading, shutil, tempfile
from pathlib import Path
from ctypes import wintypes as w
P=c.c_void_p
D=w.DWORD
B=w.BOOL
S=c.c_size_t
ptr=c.byref
root=Path(__file__).parent.resolve()
temp_root=Path(tempfile.gettempdir()).resolve()
K=c.WinDLL("kernel32",use_last_error=True)
A=c.WinDLL("advapi32",use_last_error=True)
U=c.WinDLL("userenv",use_last_error=True)
class Caps(c.Structure):
    _fields_=[('sid',P),('capabilities',P),('count',D),('reserved',D)]
class SI(c.Structure):
    _fields_=[('cb',D),('reserved',P),('desktop',P),('title',P),('x',D),('y',D),('xsize',D),('ysize',D),
        ('xcount',D),('ycount',D),('attr',D),('flags',D),('show',w.WORD),('reservedn',w.WORD),
        ('reserved2',P),('stdin',P),('stdout',P),('stderr',P),('attrs',P)]
class PI(c.Structure):
    _fields_=[('proc',P),('thread',P),('pid',D),('tid',D)]
def check(val,label):
    if not val: raise OSError(label+" "+str(c.WinError(c.get_last_error())))
def wfunc(dll,name,restype,*args):
    f=getattr(dll,name); f.argtypes=list(args); f.restype=restype; return f
create_profile=wfunc(U,'CreateAppContainerProfile',c.c_long,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR,P,D,P)
delete_profile=wfunc(U,'DeleteAppContainerProfile',c.c_long,w.LPCWSTR)
profiles={}
text_sid=wfunc(A,'ConvertSidToStringSidW',B,P,P)
init=wfunc(K,'InitializeProcThreadAttributeList',B,P,D,D,P)
attr=wfunc(K,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
start=wfunc(K,'CreateProcessW',B,w.LPCWSTR,w.LPWSTR,P,P,B,D,P,w.LPCWSTR,P,P)
gettok=wfunc(A,'OpenProcessToken',B,P,D,P)
info=wfunc(A,'GetTokenInformation',B,P,D,P,D,P)
close=wfunc(K,'CloseHandle',B,P)
wait=wfunc(K,'WaitForSingleObject',D,P,D)
resume=wfunc(K,'ResumeThread',D,P)
stop=wfunc(K,'TerminateProcess',B,P,D)
getexit=wfunc(K,'GetExitCodeProcess',B,P,P)
free=wfunc(K,'DeleteProcThreadAttributeList',None,P)
def grant(target,sid,perm="RX"):
    result=subprocess.run([r'C:\Windows\System32\icacls.exe',str(target),"/grant:r",f"*{sid}:(OI)(CI)({perm})"],capture_output=True)
    if result.returncode: raise RuntimeError("Temporary sandbox directory ACL not set: "+result.stderr.decode(errors="ignore")[:200])
def new_box(engine, pins):
    # No persistent Windows profile or machine firewall change.
    sid=P()
    name="sg"+uuid.uuid4().hex[:9]
    h=create_profile(name,name,"Temporary offline Source Guard scan",None,0,ptr(sid))
    if h: raise RuntimeError("SID generation failed "+hex(h&0xffffffff))
    s=w.LPWSTR()
    check(text_sid(sid,ptr(s)),"read SID")
    box=temp_root/("box-"+uuid.uuid4().hex[:9]);box.mkdir()
    profiles[box]=name
    try:
        grant(box,s.value)
        (box/'tmp').mkdir();grant(box/'tmp',s.value,"M")
        subprocess.run([r'C:\Windows\System32\icacls.exe',str(box/'tmp'),"/setintegritylevel","(OI)(CI)L"],check=True,capture_output=True)
        for filename, digest in pins.items():
            if not re.fullmatch(r'[A-Za-z0-9._+-]+\.dll|semgrep-core\.exe|trivy\.exe', filename):
                raise ValueError('Invalid engine file')
            path = engine / filename
            target = box / filename
            shutil.copyfile(path, target)
            with target.open('rb') as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    raise ValueError("Engine integrity failure")
    except BaseException:
        cleanup(box); raise
    return box,sid
def run(box,sid,cmd,timeout=120,*,trivy=False):
    init_size=S()
    init(None,2,0,ptr(init_size))
    buf=c.create_string_buffer(init_size.value)
    check(init(buf,2,0,ptr(init_size)),"start sandbox attributes")
    caps=Caps(sid,None,0,0)
    check(attr(buf,0,0x20009,ptr(caps),c.sizeof(caps),None,None),"security capabilities")
    rd,wr=os.pipe()
    err_r,err_w=os.pipe()
    with open(os.devnull,'rb') as empty:
        fds=[empty.fileno(),wr,err_w]
        for f in fds: os.set_inheritable(f,True)
        hs=(P*3)(*[msvcrt.get_osfhandle(fd) for fd in fds])
        check(attr(buf,0,0x20002,hs,c.sizeof(hs),None,None),"handle allowlist")
        si=SI();si.cb=c.sizeof(si);si.flags=0x100;si.stdin=hs[0];si.stdout=hs[1];si.stderr=hs[2];si.attrs=c.addressof(buf)
        pi=PI()
        env={"SYSTEMROOT":r"C:\Windows","WINDIR":r"C:\Windows","PATH":str(box)+r";C:\Windows\System32",
             "TEMP":str(box/'tmp'),"TMP":str(box/'tmp'),"USERPROFILE":str(box/'tmp'),"HOME":str(box/'tmp'),
             "SEMGREP_ENABLE_VERSION_CHECK":"0","SEMGREP_SEND_METRICS":"off","LANG":"C.UTF-8"}
        # Windows builds the lowbox environment from these well-known profile paths.
        env.update({k:os.environ[k] for k in ("USERNAME","USERPROFILE","LOCALAPPDATA","APPDATA","PROGRAMDATA","HOMEDRIVE","HOMEPATH","PUBLIC","ALLUSERSPROFILE","OS","PROCESSOR_ARCHITECTURE","COMSPEC","SYSTEMDRIVE","NUMBER_OF_PROCESSORS") if k in os.environ})
        if trivy:
            # Go's GetTempPath uses the Windows lowbox subdirectory of LOCALAPPDATA.
            (box/'tmp'/'Packages'/profiles[box]/'AC'/'Temp').mkdir(parents=True,exist_ok=True)
            env.update({k:str(box/'tmp') for k in ('HOME','USERPROFILE','LOCALAPPDATA','APPDATA','XDG_CACHE_HOME','XDG_CONFIG_HOME')})
            env.update({'TRIVY_DISABLE_TELEMETRY':'true','TRIVY_SKIP_VERSION_CHECK':'true','GOMAXPROCS':'3'})
        block=c.create_unicode_buffer(''.join(k+'='+v+'\0' for k,v in sorted(env.items())))
        exe=box/('trivy.exe' if trivy else 'semgrep-core.exe')
        command=c.create_unicode_buffer(subprocess.list2cmdline([str(exe),*cmd]))
        flags=0x08000000|0x80000|0x400|0x04
        try:check(start(str(exe),command,None,None,True,flags,block,str(box),ptr(si),ptr(pi)),"AppContainer creation")
        finally:
            free(buf);os.close(wr);os.close(err_w)
    tok=P()
    try:
        check(gettok(pi.proc,8,ptr(tok)),"read scanner token")
        isbox=D();n=D();capinfo=c.create_string_buffer(8192)
        check(info(tok,29,ptr(isbox),4,ptr(n)),"check AppContainer")
        check(info(tok,30,capinfo,len(capinfo),ptr(n)),"check capabilities")
        count=D.from_buffer(capinfo).value
        if isbox.value!=1 or count!=0: raise RuntimeError("No verified network isolation. Refusing to start.")
        stream={}
        def drain(fd):
            with os.fdopen(fd,'rb') as f: stream[fd]=f.read(64 * 1024 * 1024 + 1)
            if len(stream[fd]) > 64 * 1024 * 1024: stop(pi.proc, 1)
        readers=[threading.Thread(target=drain,args=(fd,),daemon=True) for fd in (rd,err_r)]
        for t in readers:t.start()
        if resume(pi.thread)==0xffffffff: raise RuntimeError("Cannot start isolated scanner")
        if wait(pi.proc,int(timeout*1000))!=0: raise TimeoutError('AppContainer process timed out')
        code=D()
        check(getexit(pi.proc,ptr(code)),"process result")
        for t in readers:t.join(5)
        return code.value,stream[rd],stream[err_r]
    finally:
        if wait(pi.proc,0)!=0:stop(pi.proc,1)
        close(tok);close(pi.proc);close(pi.thread)
def cleanup(box):
    if box.parent!=temp_root or not box.name.startswith('box-') or box.resolve()!=box or box.is_symlink():
        raise ValueError("Unrecognized temp path")
    if box not in profiles: raise RuntimeError("Unexpected temporary sandbox")
    try:shutil.rmtree(box)
    finally:
        hr=delete_profile(profiles.pop(box))
        if hr:raise RuntimeError("Temporary profile cleanup failed "+hex(hr&0xffffffff))


def check_sources(job):
    # The external process sees only temporary IDs, selected documents and local rules.
    with (root / "engine-sha256.json").open(encoding="utf-8") as f:
        pins = json.load(f)
    box, sid = new_box(Path(job['engine']), pins)
    try:
        targets = []
        handles = {}
        for index, source in enumerate(job['files']):
            name = "f%d.%s" % (index, source['ext'])
            if not re.fullmatch(r"f\d+\.[A-Za-z0-9]+", name):
                raise ValueError("File type")
            handles[name] = index
            (box / name).write_bytes(source['content'].encode('utf-8'))
            targets.append(["CodeTarget", {"path": {"fpath": name, "ppath": "/" + source['relative']},
                                           "analyzer": source['lang'], "products": ["sast"]}])
        (box/'targets.json').write_text(json.dumps(["Targets", targets]), encoding='utf-8')
        (box/'policy.json').write_text(json.dumps({"rules": job['rules']}, ensure_ascii=False), encoding='utf-8')
        args = ["-j", "2", "-rules", "policy.json", "-targets", "targets.json",
                "-json_nodots", "-timeout", "8", "-max_memory", "1500"]
        code, payload, _ = run(box, sid, args, 480)
        if code != 0:
            raise RuntimeError('Engine exited unsuccessfully')
        document = json.loads(payload)
        if document['version'] != '1.189.0':
            raise RuntimeError("Unexpected engine")
        scanned = [handles[f] for f in document["paths"]["scanned"]]
        def _is_partial_warn(err):
            et = err.get("error_type")
            kind = et[0] if isinstance(et, list) and et else et
            return err.get("severity") == "warn" and kind == "PartialParsing"
        raw_errors = document.get("errors", [])
        hard_errors = [e for e in raw_errors if not _is_partial_warn(e)]
        partial_warnings = len(raw_errors) - len(hard_errors)
        invalid = {handles[e['location']['path']] for e in hard_errors
                   if (e.get('location') or {}).get('path') in handles}
        engine_errors = len(hard_errors)
        skipped_rules = len(document.get("skipped_rules") or [])
        events = []
        lines = {}
        for match in document["results"]:
            if match.get('extra', {}).get('engine_kind') != 'OSS':
                raise RuntimeError('Only the offline CE engine is supported')
            index = handles[match['path']]
            line, col = int(match['start']['line']), int(match['start']['col'])
            if index not in lines:
                lines[index] = job['files'][index]['content'].split('\n')
            if line < 1 or line > len(lines[index]) or col < 1:
                raise ValueError('Invalid line or column')
            # Native CE reports UTF-8 byte columns. Editors, TypeScript and
            # SARIF use one-based UTF-16 code units in this application.
            source_line = lines[index][line-1].encode('utf-8')
            if col > len(source_line)+1:
                raise ValueError('Invalid column')
            prefix = source_line[:col-1].decode('utf-8')
            events.append([index, match['check_id'], line, 1+len(prefix.encode('utf-16-le'))//2])
        return {"issues": events, "scanned": scanned, "invalid": sorted(invalid),
                "errors": engine_errors + skipped_rules, "engineErrors": engine_errors,
                "skippedRules": skipped_rules, "partialWarnings": partial_warnings}
    finally:
        cleanup(box)

if __name__ == "__main__":
    try:
        print(json.dumps(check_sources(json.load(sys.stdin.buffer))))
    except Exception as exc:
        # Never forward a native diagnostic, source text or a path over this pipe.
        print(json.dumps({"failure": type(exc).__name__}))
        sys.exit(2)
