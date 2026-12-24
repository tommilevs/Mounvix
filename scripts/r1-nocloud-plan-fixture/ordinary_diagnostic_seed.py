"""Deterministic diagnostic-only NoCloud source seed, no artifact or app code.
Host-side in-memory builder. Exact reviewed module bytes only.
"""
from dataclasses import dataclass
import ast
import base64
import hashlib
from types import MappingProxyType
from bootstrap import canonical,require
from ordinary_diagnostic import DiagnosticExpectation,COUNT_KEYS,BOOL_KEYS,ENUM_KEYS

SOURCE_COMMIT="2b623a0de110a20739841869223902a3bceb99ed"
SOURCE_LIST=(
 ("provision",20773,"a0f611b218670f43fda625dd842bb48338595a9dd800b9b7c716caeee48c1d9b"),
 ("inventory",20618,"945f62998740687f1487b8e73189f9d3b5c63e035cb67d82dfd0a86aec1f4279"),
 ("bootstrap",14496,"c8758f5dc7ea78e9eb31c260619c2aed9575aa2b668ca80a384d3b7a8be244ca"),
 ("ordinary",8884,"f03e183d9e154bdb5d6f03a8d74e3acee6f0d24c3e7d4b730c550abd09f140f0"),
 ("ordinary_inline",4735,"452fe93589ffc7fedfead97f288bf1b9aa2a5bf0821d2484a9cbcc377c8ed399"),
 ("ordinary_boot_gate",12111,"679dc183763b67fae7f24c023aee1d94aca0974e8d80814772705630126ce7af"),
 ("ordinary_process_plan",5310,"8c4cd35167acacc8c6aac80640f3afa9025b58c84bd3caf9af70aa59fed9d26c"),
 ("ordinary_owned_tree",11308,"83134ed16b078db2ca142286e74fcd6132c71839ff2bc8f25c441fac3d222905"),
 ("ordinary_native_pins",4030,"8666514ea2f76464ef3acee4ec9fc5c32d558ba96ad40836f0bf9f2b04f675b3"),
 ("ordinary_diagnostic",29798,"61bb4a93a6b15055b7fa47d1ae1ff71ee56d7690d33c93bd14f59833a8e40823"))
SOURCE_MANIFEST_SHA=hashlib.sha256(canonical(SOURCE_LIST)).hexdigest()
MAX_USER_DATA=1<<20

@dataclass(frozen=True,slots=True)
class Seed:
    files:object
    expectation_sha256:str
    source_manifest_sha256:str

def _source_rows(sources):
    require(type(sources) is dict and set(sources)=={r[0] for r in SOURCE_LIST},"unexpected diagnostic source set")
    rows=[]
    for name,size,sha in SOURCE_LIST:
        raw=sources[name]
        require(type(raw) is bytes and len(raw)==size and hashlib.sha256(raw).hexdigest()==sha,"diagnostic source mismatch")
        ast.parse(raw,filename=name+".py")
        e=base64.b64encode(raw)
        rows.append((name,size,sha,b"\n".join(e[i:i+76] for i in range(0,len(e),76))+b"\n"))
    return rows

LOADER=r'''
import base64
import hashlib
import json
import os
import re
import stat
import sys
import types

def _require(ok):
    if not ok:raise ValueError("diagnostic gate refused")

def _canon(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")

def _read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode))
        out=bytearray()
        while len(out)<=limit:
            b=os.read(fd,min(4096,limit+1-len(out)))
            if not b:break
            out.extend(b)
        _require(len(out)<=limit)
        return out.decode("ascii")
    finally:os.close(fd)

def _address(e):
    _require(os.geteuid()==0 and os.getegid()==0)
    _require(_read("/sys/class/dmi/id/product_uuid",128).lower()==e["dmi_uuid"]+"\n" and
             _read("/sys/class/dmi/id/sys_vendor",128)=="QEMU\n" and
             _read("/var/lib/cloud/data/instance-id",128) in (e["instance_id"],e["instance_id"]+"\n"))

def _boot(e):
    boot=_read("/proc/sys/kernel/random/boot_id",128)
    _require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n",boot) is not None and
             boot[:-1] not in (e["prior_success_boot_id"],e["failed_boot_id"],"00000000-0000-0000-0000-000000000000"))
    names=[]
    with os.scandir("/sys/class/net") as entries:
        for x in entries:
            _require(len(names)<8)
            names.append(x.name)
    _require(names==["lo"] and _read("/sys/class/net/lo/type",32)=="772\n")
    return boot[:-1]

def _category(exc):
    if isinstance(exc,MemoryError):return "memory_error"
    if isinstance(exc,UnicodeError):return "unicode_error"
    if isinstance(exc,OSError):return "os_error"
    if isinstance(exc,ValueError):return "value_error"
    return "unknown"

def _early_line(e,stage,boot,exc,keys):
    # Pure sanitized receipt shape; live emission is separately address-gated.
    prefix=b"MOUNVIX_R1_INLINE_HOLD_V1 "
    f={"version":1,"status":"HOLD","exit_code":78,"expectation_sha256":e["expectation_sha256"],
       "nonce":e["nonce"],"dmi_uuid":e["dmi_uuid"],"instance_id":e["instance_id"],
       "prior_success_boot_id":e["prior_success_boot_id"],"prior_success_receipt_sha256":e["prior_success_receipt_sha256"],
       "failed_run_sha256":e["failed_run_sha256"],"failed_serial_sha256":e["failed_serial_sha256"],
       "failed_boot_id":e["failed_boot_id"],"host_attestation_sha256":e["host_attestation_sha256"],
       "identity":"verified" if boot else "unavailable","observed_boot_id":boot,"stage":stage,"category":_category(exc),
       "association":"unavailable","observation_stage":None,"observation_category":None,
       "observed":{k:None for k in keys},"workload":"not_performed","authority":"unavailable"}
    checksum=hashlib.sha256(prefix+_canon(f)).hexdigest()
    line=prefix+_canon(dict(f,receipt_sha256=checksum))+b"\n"
    _require(len(line)<=4096)
    return line

def _early_hold(e,stage,boot,exc,keys):
    # Only called after exact safe root/DMI/vendor/IID address. Recheck address
    # before emitting; no raw exception message, path, body or credentials.
    _address(e)
    if boot is not None:
        try:_require(_boot(e)==boot)
        except BaseException:boot=None;stage="loader_boot"
    line=_early_line(e,stage,boot,exc,keys)
    fd=os.open("/dev/ttyS0",os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_NOCTTY|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        _require(stat.S_ISCHR(s.st_mode) and (os.major(s.st_rdev),os.minor(s.st_rdev))==(4,64))
        _require(os.write(fd,line)==len(line))
    except BaseException:
        os.close(fd);raise
    os._exit(78)

def _verify_rows(rows,manifest_sha):
    _require(hashlib.sha256(_canon([list(r[:3]) for r in rows])).hexdigest()==manifest_sha)
    checked=[]
    for name,size,digest,encoded in rows:
        _require(name not in sys.modules and 0<size<=32768 and len(encoded)<=65536)
        raw=base64.b64decode(b"".join(encoded.splitlines()),validate=True)
        _require(len(raw)==size and hashlib.sha256(raw).hexdigest()==digest)
        checked.append((name,compile(raw,"<reviewed-diagnostic:"+name+">","exec")))
    return checked

def _init_rows(checked):
    for name,code in checked:
        module=types.ModuleType(name)
        module.__file__="<reviewed-diagnostic:"+name+">"
        sys.modules[name]=module
        exec(code,module.__dict__)

def _guest_main(e,rows,keys):
    safe=False
    boot=None
    stage="loader_address"
    try:
        _address(e);safe=True
        stage="loader_boot";boot=_boot(e)
        stage="loader_source_manifest";checked=_verify_rows(rows,e["source_manifest_sha256"])
        stage="loader_source_init";_init_rows(checked)
        stage="loader_expected_binding"
        from ordinary_diagnostic import DiagnosticExpectation,run_live
        x=DiagnosticExpectation(e["nonce"],e["dmi_uuid"],e["prior_success_boot_id"],e["prior_success_receipt_sha256"],
             e["failed_run_sha256"],e["failed_serial_sha256"],e["failed_boot_id"],e["host_attestation_sha256"],e["optical_bytes"])
        _require(x.instance_id==e["instance_id"] and x.sha256==e["expectation_sha256"])
    except BaseException as exc:
        if safe:
            try:_early_hold(e,stage,boot,exc,keys)
            except BaseException:pass
        return 78
    # The read-only probe owns its own exact receipt. Never emit a second
    # marker after it started (including partial serial/write failure).
    try:return run_live(x)
    except BaseException:return 78
'''

def build_seed(expected,sources):
    require(type(expected) is DiagnosticExpectation,"invalid diagnostic seed expectation")
    expected.checked()
    e=dict(expected.fields(),expectation_sha256=expected.sha256,source_manifest_sha256=SOURCE_MANIFEST_SHA)
    rows=_source_rows(sources)
    parts=[b"#!/bin/sh\nexec /usr/bin/python3 -I -B -S - <<'MOUNVIX_DIAGNOSTIC_PY'\n",
           LOADER.encode("ascii"),b"\nEXPECTED="+repr(canonical(e).decode("ascii")).encode("ascii")+b"\n",
           b"OBSERVATION_KEYS="+repr(COUNT_KEYS+BOOL_KEYS+tuple(ENUM_KEYS)).encode("ascii")+b"\n",
           b"SOURCES=(\n"]
    for name,size,sha,encoded in rows:
        parts.append(("("+repr(name)+","+str(size)+","+repr(sha)+",b'''").encode("ascii")+encoded+b"'''),\n")
    parts.append(b")\nif __name__ == '__main__':\n    raise SystemExit(_guest_main(json.loads(EXPECTED),SOURCES,OBSERVATION_KEYS))\nMOUNVIX_DIAGNOSTIC_PY\n")
    user_data=b"".join(parts)
    require(len(user_data)<=MAX_USER_DATA,"diagnostic user-data bound")
    return Seed(MappingProxyType({"meta-data":canonical({"instance-id":expected.instance_id,"local-hostname":"mounvix-r1-plan"})+b"\n",
                                 "network-config":b"version: 1\nconfig: []\n","user-data":user_data}),
                expected.sha256,SOURCE_MANIFEST_SHA)
