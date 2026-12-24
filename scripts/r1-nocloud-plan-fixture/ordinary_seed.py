"""Deterministic fixed ordinary inline NoCloud seed generator.
Host-side, in-memory only. Actual large artifact generation requires approval.
Embedded source bytes are fixed exact reviewed Git blobs, never arbitrary code.
"""
from dataclasses import dataclass
import ast
import base64
import hashlib
from types import MappingProxyType
from bootstrap import canonical,require,exact,SHA
from ordinary import ARTIFACT_SHA,ARTIFACT_SIZE
from ordinary_boot_gate import BootExpectation
from ordinary_inline import Payload,encode_artifact,MAX_ENCODED
from ordinary_workload_receipt import expected_digest

SOURCE_COMMIT="38ec2ce85e2455fc7558f9fdfda7d844c55d6d53"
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
 ("ordinary_candidate",19536,"ce4be06cf8c817cb85cd7ef995c7eb14a0fc47e3edbffda670070cff3e094089"),
 ("ordinary_http",7194,"0d81605d645da963b60366acf922cf33dd8969e68d3c077411bd29fd7dd91f0b"),
 ("ordinary_cleanup",5589,"ed530281cca80fda1e95011f98d9adbecad5efdaa8b10631a0ee906e625ce1f8"),
 ("ordinary_workload_receipt",6075,"a7fecd03bf57d2c285346ec3e02648f06b2075e12e0469f805675425831fd66b"),
 ("ordinary_executor",7608,"3278289c962e58223aba29e45368921175ea21df4e279049b2fa128c382b9dae")
)
SOURCE_MANIFEST_SHA=hashlib.sha256(canonical(SOURCE_LIST)).hexdigest()

@dataclass(frozen=True,slots=True)
class Seed:
    files:object
    expectation_sha256:str
    source_manifest_sha256:str

def _source_rows(sources):
    require(type(sources) is dict and set(sources)=={x[0] for x in SOURCE_LIST},"unexpected source module set")
    rows=[]
    for name,size,digest in SOURCE_LIST:
        raw=sources[name]
        require(type(raw) is bytes and len(raw)==size and hashlib.sha256(raw).hexdigest()==digest,
                "reviewed module digest mismatch")
        try:ast.parse(raw,filename=name+".py")
        except (SyntaxError,UnicodeError):raise ValueError("reviewed source syntax") from None
        e=base64.b64encode(raw)
        wrapped=b"\n".join(e[i:i+76] for i in range(0,len(e),76))+b"\n"
        rows.append((name,size,digest,wrapped))
    return rows

# Fixed guest loader; verifies disposable identity BEFORE loading/decoding
# module bytes or artifact, and never explicitly writes decoded source to disk. Exact reviewed
# modules are definitions/constants only at import. Python -I -B -S.
LOADER_SOURCE=r'''
import base64
import hashlib
import json
import os
import re
import stat
import sys
import types

def _require(ok):
    if not ok: raise ValueError("ordinary identity or source refused")

def _read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode))
        out=bytearray()
        while len(out)<=limit:
            chunk=os.read(fd,min(4096,limit+1-len(out)))
            if not chunk:break
            out.extend(chunk)
        _require(len(out)<=limit)
        return out.decode("ascii")
    finally:os.close(fd)

def _gate(e):
    _require(os.geteuid()==0 and os.getegid()==0)
    dmi=_read("/sys/class/dmi/id/product_uuid",128)
    boot=_read("/proc/sys/kernel/random/boot_id",128)
    iid=_read("/var/lib/cloud/data/instance-id",128)
    _require(dmi.lower()==e["dmi_uuid"]+"\n" and
             re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n",boot) is not None and
             boot[:-1] not in (e["prior_boot_id"],"00000000-0000-0000-0000-000000000000") and
             iid in (e["instance_id"],e["instance_id"]+"\n") and
             _read("/sys/class/dmi/id/sys_vendor",128)=="QEMU\n")
    names=[]
    with os.scandir("/sys/class/net") as entries:
        for item in entries:
            _require(len(names)<8)
            names.append(item.name)
    _require(names==["lo"] and _read("/sys/class/net/lo/type",32)=="772\n")

def _load_reviewed(rows,manifest_sha):
    # Verify all exact ordered source rows and compile before any module init.
    # Artifact data is never evaluated. Exact host ISO hash independent.
    manifest=json.dumps([list(r[:3]) for r in rows],sort_keys=True,ensure_ascii=True,
                        separators=(",",":"),allow_nan=False).encode("ascii")
    _require(hashlib.sha256(manifest).hexdigest()==manifest_sha)
    checked=[]
    for name,size,digest,encoded in rows:
        _require(name not in sys.modules and 0<size<=32768 and len(encoded)<=65536)
        raw=base64.b64decode(b"".join(encoded.splitlines()),validate=True)
        _require(len(raw)==size and hashlib.sha256(raw).hexdigest()==digest)
        checked.append((name,compile(raw,"<reviewed-mounvix:"+name+">","exec")))
    for name,code in checked:
        module=types.ModuleType(name)
        module.__file__="<reviewed-mounvix:"+name+">"
        sys.modules[name]=module
        exec(code,module.__dict__)

def _guest_main(e,rows,encoded,raw_size,raw_sha):
    try:
        _gate(e)
        _load_reviewed(rows,e["source_manifest_sha256"])
        from ordinary import OrdinaryPlan
        from ordinary_boot_gate import BootExpectation
        from ordinary_inline import Payload
        from ordinary_workload_receipt import expected_digest
        from ordinary_executor import run
        p=OrdinaryPlan(e["nonce"],e["dmi_uuid"],e["prior_boot_id"],e["bootstrap_receipt_sha256"])
        x=BootExpectation(p,e["host_attestation_sha256"],e["optical_bytes"])
        _require(x.plan.instance_id==e["instance_id"] and expected_digest(x)==e["expectation_sha256"])
        return run(x,Payload(encoded,raw_size,raw_sha))
    except BaseException:
        # Fixed HOLD exit only. Never print exception/credential/body/log data.
        # Host native watchdog retains/stops exact VM without a success marker.
        return 78
'''

def _render(expected,sources,payload):
    """Private inert test seam. Public generator only fixed exact artifact."""
    require(type(expected) is BootExpectation and type(payload) is Payload,"invalid seed input")
    expected.checked()
    require(type(payload.encoded) is bytes and 0<len(payload.encoded)<=MAX_ENCODED and
            payload.encoded.endswith(b"\n") and
            all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n" for c in payload.encoded),
            "unsafe inline data framing")
    require(type(payload.raw_size) is int and 0<payload.raw_size<=ARTIFACT_SIZE and exact(payload.raw_sha256,SHA),"invalid inline artifact metadata")
    p=expected.plan
    digest=expected_digest(expected)
    e={"nonce":p.nonce,"dmi_uuid":p.dmi_uuid,"prior_boot_id":p.prior_boot_id,
       "bootstrap_receipt_sha256":p.bootstrap_receipt_sha256,"instance_id":p.instance_id,
       "host_attestation_sha256":expected.host_attestation_sha256,"optical_bytes":expected.optical_bytes,
       "expectation_sha256":digest,"source_manifest_sha256":SOURCE_MANIFEST_SHA}
    rows=_source_rows(sources)
    parts=[b"#!/bin/sh\nexec /usr/bin/python3 -I -B -S - <<'MOUNVIX_ORDINARY_PY'\n",
           LOADER_SOURCE.encode("ascii"),b"\nEXPECTED="+repr(canonical(e).decode("ascii")).encode("ascii")+b"\n",
           b"SOURCES=(\n"]
    for name,size,sha,encoded in rows:
        parts.append(("("+repr(name)+","+str(size)+","+repr(sha)+",b'''").encode("ascii")+encoded+b"'''),\n")
    parts.append(b")\nPAYLOAD=b'''"+payload.encoded+b"'''\n")
    parts.append(("if __name__ == '__main__':\n    raise SystemExit(_guest_main(json.loads(EXPECTED),SOURCES,PAYLOAD,"+
                  str(payload.raw_size)+","+repr(payload.raw_sha256)+"))\nMOUNVIX_ORDINARY_PY\n").encode("ascii"))
    userdata=b"".join(parts)
    require(len(userdata)<=MAX_ENCODED,"whole user-data exceeds 32 MiB cap")
    files=MappingProxyType({"meta-data":canonical({"instance-id":p.instance_id,"local-hostname":"mounvix-r1-plan"})+b"\n",
                           "network-config":b"version: 1\nconfig: []\n","user-data":userdata})
    return Seed(files,digest,SOURCE_MANIFEST_SHA)

def build_seed(expected,sources,raw):
    """Exact reviewed artifact only. No ISO/guest operation."""
    payload=encode_artifact(raw)
    require(payload.raw_size==ARTIFACT_SIZE and payload.raw_sha256==ARTIFACT_SHA,"artifact mismatch")
    return _render(expected,sources,payload)
