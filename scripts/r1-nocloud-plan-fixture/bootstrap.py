"""Inert first-boot NoCloud seed generator and strict serial receipt parser.

This module only generates in-memory bytes. No ISO/VM/guest/network action.
The fixed embedded guest source is for the separately approved owned VM; tests
compile definitions and use a fake reader, never invoke guest live I/O.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from types import MappingProxyType
from typing import Mapping

GIB = 1 << 30
CASE = "r1-first-boot"
PREFIX = b"MOUNVIX_R1_BOOTSTRAP_RECEIPT_V1 "
STEM = b"MOUNVIX_R1_BOOTSTRAP_RECEIPT"
MAX_CAPTURE = 256 << 10
MAX_RECEIPT = 4096
NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)


class Refused(ValueError):
    """Invalid or uncertain synthetic seed/receipt."""


def require(ok, msg="bootstrap receipt refused"):
    if not ok:
        raise Refused(msg)


def exact(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and any(c not in "0-" for c in value)


def canonical(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")


@dataclass(frozen=True, slots=True)
class Manifest:
    nonce: str
    dmi_uuid: str

    def checked(self):
        require(exact(self.nonce,NONCE) and exact(self.dmi_uuid,UUID),"invalid first-boot identity")
        return self

    @property
    def instance_id(self):
        return "mounvix-r1-plan-" + self.nonce

    def fields(self):
        self.checked()
        return {"version":1,"case_id":CASE,"nonce":self.nonce,"dmi_uuid":self.dmi_uuid,
                "instance_id":self.instance_id,"seed_label":"CIDATA",
                "expected_disks":[{"role":"boot","serial":"mvr1b-"+self.nonce[:12],"size":8*GIB},
                                  {"role":"state","serial":"mvr1s-"+self.nonce[:12],"size":GIB},
                                  {"role":"content","serial":"mvr1c-"+self.nonce[:12],"size":GIB}]}

    @property
    def sha256(self):
        return hashlib.sha256(canonical(self.fields())).hexdigest()


@dataclass(frozen=True, slots=True)
class BootstrapSeed:
    files: Mapping[str,bytes]
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class Receipt:
    manifest: Manifest
    boot_id: str
    status: str
    exit_code: int
    memory_total_kib: int | None
    memory_available_kib: int | None
    uptime_ms: int | None
    online_cpus: int | None
    reason: str | None
    receipt_sha256: str
    line: bytes

    @property
    def bootstrap_only(self):
        return self.status=="BOOTSTRAP_ONLY" and self.exit_code==0


# Exact fixed guest code. All reads/serial writes are contained in LiveReader
# and main(); collect() is pure over reader-provided metadata and is the fake
# test seam. No disk inventory embedded in first boot.
GUEST_SOURCE = r'''
import hashlib
import json
import os
import re
import stat

PREFIX = b"MOUNVIX_R1_BOOTSTRAP_RECEIPT_V1 "
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
NUM = re.compile(r"(?:0|[1-9][0-9]{0,15})", re.ASCII)


class Uncertain(ValueError):
    pass


def check(ok):
    if not ok:
        raise Uncertain("invalid bootstrap metadata")


def canonical(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")


def plain(raw,limit=128,optional_lf=False):
    check(type(raw) is str and 0<len(raw)<=limit+1 and "\0" not in raw and "\r" not in raw)
    if raw.endswith("\n"):
        raw=raw[:-1]
    else:
        check(optional_lf)
    check(raw and raw.isascii() and raw==raw.strip() and "\n" not in raw)
    return raw


def exact_uuid(raw):
    value=plain(raw).lower()
    check(UUID.fullmatch(value) is not None and value!="00000000-0000-0000-0000-000000000000")
    return value


def memory(raw):
    check(type(raw) is str and 0<len(raw)<=16384 and raw.endswith("\n"))
    check(len(raw.splitlines())<=128)
    found={}
    for line in raw.splitlines():
        if line.startswith(("MemTotal:","MemAvailable:")):
            m=re.fullmatch(r"(MemTotal|MemAvailable):[ \t]+(0|[1-9][0-9]{0,12})[ \t]+kB",line)
            check(m is not None and m[1] not in found)
            found[m[1]]=int(m[2])
    check(set(found)=={"MemTotal","MemAvailable"})
    total=found["MemTotal"]; available=found["MemAvailable"]
    check(0<total<=1<<30 and 0<=available<=total)
    return total,available


def uptime(raw):
    v=plain(raw,64)
    m=re.fullmatch(r"(0|[1-9][0-9]{0,9})\.([0-9]{2}) (0|[1-9][0-9]{0,12})\.[0-9]{2}",v)
    check(m is not None)
    milliseconds=int(m[1])*1000+int(m[2])*10
    check(0<=milliseconds<=86_400_000)
    return milliseconds


def cpus(raw):
    v=plain(raw,128)
    seen=set()
    last=-1
    for part in v.split(","):
        m=re.fullmatch(r"(0|[1-9][0-9]{0,2})(?:-(0|[1-9][0-9]{0,2}))?",part)
        check(m is not None)
        first=int(m[1]); end=int(m[2]) if m[2] is not None else first
        check(last<first<=end<=255 and (m[2] is None or end>first))
        seen.update(range(first,end+1)); last=end
        check(len(seen)<=64)
    check(0<len(seen)<=64)
    return len(seen)


def identity(manifest,reader):
    dmi=exact_uuid(reader.read("dmi"))
    boot=exact_uuid(reader.read("boot"))
    check(dmi==manifest["dmi_uuid"] and plain(reader.read("vendor"))=="QEMU"
          and plain(reader.read("instance"),128,True)==manifest["instance_id"])
    return dmi,boot


def collect(manifest,expected_sha,reader):
    """Fake reader seam. Identity mismatch returns no receipt, never success."""
    check(hashlib.sha256(canonical(manifest)).hexdigest()==expected_sha)
    try:
        dmi,boot=identity(manifest,reader)
    except (Uncertain,OSError,UnicodeError):
        return None
    fields={"version":1,"case_id":manifest["case_id"],"nonce":manifest["nonce"],
            "dmi_uuid":dmi,"boot_id":boot,"instance_id":manifest["instance_id"],
            "manifest_sha256":expected_sha,"hypervisor_no_nic":"unproven",
            "disk_inventory":"not_performed","authority":"unavailable"}
    try:
        check(reader.interfaces()==("lo",) and plain(reader.read("lo_type"))=="772")
    except (Uncertain,OSError,UnicodeError):
        fields.update(status="BOOTSTRAP_REFUSED",exit_code=78,reason="guest_interface",
                      guest_interfaces="unverified",memory_total_kib=None,
                      memory_available_kib=None,uptime_ms=None,online_cpus=None)
    else:
        try:
            total,available=memory(reader.read("memory"))
            up=uptime(reader.read("uptime"))
            count=cpus(reader.read("cpus"))
        except (Uncertain,OSError,UnicodeError):
            fields.update(status="BOOTSTRAP_REFUSED",exit_code=78,reason="resource_metadata",
                          guest_interfaces="lo_only",memory_total_kib=None,
                          memory_available_kib=None,uptime_ms=None,online_cpus=None)
        else:
            fields.update(status="BOOTSTRAP_ONLY",exit_code=0,reason=None,
                          guest_interfaces="lo_only",memory_total_kib=total,
                          memory_available_kib=available,uptime_ms=up,online_cpus=count)
    # Recheck exact identity and guest loopback if success; changed identity
    # never emits any marker. No claim that this is a lifetime fence.
    try:
        check(identity(manifest,reader)==(dmi,boot))
        if fields["guest_interfaces"]=="lo_only":
            check(reader.interfaces()==("lo",) and plain(reader.read("lo_type"))=="772")
    except (Uncertain,OSError,UnicodeError):
        return None
    receipt_sha=hashlib.sha256(PREFIX+canonical(fields)).hexdigest()
    line=PREFIX+canonical(dict(fields,receipt_sha256=receipt_sha))+b"\n"
    check(len(line)<=4096)
    return fields["exit_code"],line


class LiveReader:
    _paths={
        "dmi":("/sys/class/dmi/id/product_uuid",128),
        "boot":("/proc/sys/kernel/random/boot_id",128),
        "vendor":("/sys/class/dmi/id/sys_vendor",128),
        "instance":("/var/lib/cloud/data/instance-id",128),
        "lo_type":("/sys/class/net/lo/type",32),
        "memory":("/proc/meminfo",16384),
        "uptime":("/proc/uptime",128),
        "cpus":("/sys/devices/system/cpu/online",128),
    }
    def read(self,key):
        check(type(key) is str and key in self._paths)
        path,limit=self._paths[key]
        fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            check(stat.S_ISREG(os.fstat(fd).st_mode))
            chunks=[]; total=0
            while total<=limit:
                b=os.read(fd,min(4096,limit+1-total))
                if not b: break
                chunks.append(b);total+=len(b)
            check(total<=limit)
            return b"".join(chunks).decode("utf-8",errors="strict")
        finally:
            os.close(fd)

    def interfaces(self):
        out=[]
        with os.scandir("/sys/class/net") as entries:
            for e in entries:
                check(len(out)<8)
                out.append(e.name)
        return tuple(sorted(out))


def main(manifest,expected_sha):
    try:
        result=collect(manifest,expected_sha,LiveReader())
        if result is None: return 78
        code,line=result
        # The only write: one bounded terminal receipt to the exact guest
        # serial character device. No file/device creation or disk writes.
        fd=os.open("/dev/ttyS0",os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_NOCTTY)
        try:
            st=os.fstat(fd)
            check(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev)==4 and os.minor(st.st_rdev)==64)
            check(os.write(fd,line)==len(line))
        finally:
            os.close(fd)
        return code
    except (Uncertain,OSError,UnicodeError):
        return 78
'''


def build_seed(manifest):
    require(type(manifest) is Manifest,"invalid bootstrap manifest")
    manifest.checked()
    # JSON literal safely quoted by repr; no arbitrary commands/paths.
    manifest_repr=repr(canonical(manifest.fields()).decode("ascii"))
    payload=("#!/bin/sh\n"
             "# First-boot metadata only; no fixture disk or VM operations.\n"
             "exec /usr/bin/python3 -I -B -S - <<'MOUNVIX_R1_BOOTSTRAP_PY'\n"
             +GUEST_SOURCE+
             "\nif __name__ == '__main__':\n"
             +"    raise SystemExit(main(json.loads("+manifest_repr+"),"+repr(manifest.sha256)+"))\n"
             +"MOUNVIX_R1_BOOTSTRAP_PY\n").encode("ascii")
    return BootstrapSeed(MappingProxyType({
        "meta-data":canonical({"instance-id":manifest.instance_id,
                               "local-hostname":"mounvix-r1-plan"})+b"\n",
        "user-data":payload,
        "network-config":b"version: 1\nconfig: []\n",
    }),manifest.sha256)


def strict_pairs(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"duplicate receipt field")
        out[k]=v
    return out


def invalid_constant(_):
    raise Refused("nonfinite receipt value")


def integer(v,lo,hi):
    return type(v) is int and lo<=v<=hi


def parse_receipt(capture,manifest):
    """One exact complete marker; host must prove completed owned capture."""
    require(type(manifest) is Manifest,"invalid bootstrap manifest")
    manifest.checked()
    require(type(capture) is bytes and 0<len(capture)<=MAX_CAPTURE
            and capture.endswith(b"\n") and capture.count(STEM)==1,
            "missing, duplicate, oversized or incomplete serial receipt")
    lines=[x for x in capture.split(b"\n") if STEM in x]
    require(len(lines)==1 and lines[0].startswith(PREFIX),"invalid serial framing")
    line=lines[0]
    if line.endswith(b"\r"): line=line[:-1]
    line+=b"\n"
    require(len(line)<=MAX_RECEIPT,"oversized receipt")
    try:
        fields=json.loads(line[len(PREFIX):-1].decode("ascii"),
                          object_pairs_hook=strict_pairs,parse_constant=invalid_constant)
    except (UnicodeError,json.JSONDecodeError):
        raise Refused("invalid receipt JSON") from None
    keys={"version","case_id","nonce","dmi_uuid","boot_id","instance_id","manifest_sha256",
          "hypervisor_no_nic","disk_inventory","authority","status","exit_code","reason",
          "guest_interfaces","memory_total_kib","memory_available_kib","uptime_ms",
          "online_cpus","receipt_sha256"}
    require(type(fields) is dict and set(fields)==keys,"unexpected receipt schema")
    require(type(fields["version"]) is int and fields["version"]==1 and
            fields["case_id"]==CASE and fields["nonce"]==manifest.nonce and
            fields["dmi_uuid"]==manifest.dmi_uuid and exact(fields["boot_id"],UUID) and
            fields["instance_id"]==manifest.instance_id and
            fields["manifest_sha256"]==manifest.sha256 and
            fields["hypervisor_no_nic"]=="unproven" and
            fields["disk_inventory"]=="not_performed" and fields["authority"]=="unavailable",
            "receipt identity or claim mismatch")
    status=fields["status"]; code=fields["exit_code"]
    total,available,up,count=(fields[k] for k in ("memory_total_kib","memory_available_kib","uptime_ms","online_cpus"))
    reason=fields["reason"]
    require(type(code) is int,"invalid exit code")
    if status=="BOOTSTRAP_ONLY":
        require(code==0 and reason is None and fields["guest_interfaces"]=="lo_only" and
                integer(total,1,1<<30) and integer(available,0,total) and
                integer(up,0,86_400_000) and integer(count,1,64),"invalid bootstrap success")
    elif status=="BOOTSTRAP_REFUSED":
        require(code==78 and
                ((reason=="guest_interface" and fields["guest_interfaces"]=="unverified") or
                 (reason=="resource_metadata" and fields["guest_interfaces"]=="lo_only")) and
                all(x is None for x in (total,available,up,count)),"invalid bootstrap refusal")
    else:
        raise Refused("unknown bootstrap status")
    checksum=fields.pop("receipt_sha256")
    require(exact(checksum,SHA),"invalid receipt digest")
    expected=hashlib.sha256(PREFIX+canonical(fields)).hexdigest()
    require(hmac.compare_digest(checksum,expected)
            and hmac.compare_digest(line,PREFIX+canonical(dict(fields,receipt_sha256=expected))+b"\n"),
            "receipt digest or canonical framing mismatch")
    return Receipt(manifest,fields["boot_id"],status,code,total,available,up,count,reason,checksum,line)
