"""Read-only, bounded guest inventory receipt for the disposable R1 lab.

The live reader has fixed Linux metadata paths and never opens a block device,
writes, invokes commands or grants authority. Call only in the separately
approved owned VM. Tests pass a fake metadata reader, never live /sys or /proc.
A complete inventory is NOT a fresh-disk/exclusive-writer/alias proof.
"""
from dataclasses import dataclass
import hashlib
import json
import os
import posixpath
import re
import stat

from provision import (GIB, NONCE, UUID, Role, Refused, exact_hex, number,
                       pair, require, serial)

MAX_BLOCKS = 16
MAX_HOLDERS = 16
MAX_MOUNT_BYTES = 128 << 10
MAX_MOUNTS = 512
MAX_RECEIPT_BYTES = 8 << 10
WHOLE = re.compile(r"(?:sd[a-z]{1,3}|vd[a-z]{1,3}|sr[0-9]{1,3})", re.ASCII)
PART = re.compile(r"(sd[a-z]{1,3}|vd[a-z]{1,3})([1-9][0-9]{0,3})", re.ASCII)
DEV = re.compile(r"([0-9]{1,10}):([0-9]{1,10})", re.ASCII)
DEC = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)
MOUNT_ESCAPES = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
PREFIX = b"MOUNVIX_R1_GUEST_INVENTORY_V1 "


@dataclass(frozen=True, slots=True)
class ReviewedDisk:
    role: Role
    serial: str
    size: int
    # In a first-boot manifest major:minor is not a hypervisor property.
    # If already reviewed, require it exactly; otherwise observe and report.
    device: tuple | None = None

    def checked(self):
        require(type(self.role) is Role and serial(self.serial)
                and number(self.size, 512) and self.size % 512 == 0,
                "invalid immutable disk manifest")
        require(self.device is None or pair(self.device), "invalid expected device")
        if self.role in (Role.STATE, Role.CONTENT):
            require(self.size == GIB, "fixture size must be exact 1 GiB")
        elif self.role is Role.BOOT:
            require(self.size == 8*GIB, "boot size must be exact 8 GiB")
        elif self.role is Role.CIDATA:
            require(self.size <= 128*1024*1024, "CIDATA exceeds bound")
        return self


@dataclass(frozen=True, slots=True)
class Manifest:
    nonce: str
    dmi_uuid: str
    boot: ReviewedDisk
    state: ReviewedDisk
    content: ReviewedDisk
    prior_boot_id: str
    cidata: ReviewedDisk | None = None
    reviewed_boot_id: str | None = None

    @property
    def disks(self):
        return (self.boot,self.state,self.content) + (() if self.cidata is None else (self.cidata,))

    @property
    def instance_id(self):
        return "mounvix-r1-plan-" + self.nonce + "-dedicated-r1"

    def checked(self):
        require(exact_hex(self.nonce, NONCE) and exact_hex(self.dmi_uuid, UUID)
                and exact_hex(self.prior_boot_id, UUID)
                and (self.reviewed_boot_id is None or (exact_hex(self.reviewed_boot_id, UUID)
                                                     and self.reviewed_boot_id != self.prior_boot_id)),
                "invalid immutable guest manifest")
        for d, role in zip(self.disks,(Role.BOOT,Role.STATE,Role.CONTENT,Role.CIDATA)):
            require(type(d) is ReviewedDisk and d.checked().role is role,
                    "invalid disk role")
        require(len({d.serial for d in self.disks}) == len(self.disks),
                "duplicate reviewed serial")
        known = [d.device for d in self.disks if d.device is not None]
        require(len(set(known)) == len(known), "duplicate reviewed device")
        require(self.boot.serial == "mvr1b-" + self.nonce[:12] and
                self.state.serial == "mvr1s-" + self.nonce[:12] and
                self.content.serial == "mvr1c-" + self.nonce[:12],
                "fixture serial not bound to nonce")
        return self


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def line_text(raw, limit=128):
    require(type(raw) is str and 0 < len(raw) <= limit + 1 and raw.endswith("\n")
            and "\n" not in raw[:-1] and "\r" not in raw and "\0" not in raw,
            "malformed metadata line")
    value = raw[:-1]
    require(value == value.strip() and value and value.isascii(),
            "noncanonical metadata value")
    return value


def decimal(raw, lo=0, hi=(1 << 64)-1):
    value=line_text(raw,20)
    require(DEC.fullmatch(value) is not None and number(int(value),lo,hi),
            "invalid numeric metadata")
    return int(value)


def device(raw):
    value=line_text(raw,21)
    m=DEV.fullmatch(value)
    require(m is not None, "invalid device metadata")
    d=tuple(map(int,m.groups()))
    require(pair(d) and value == f"{d[0]}:{d[1]}", "noncanonical device metadata")
    return d


def names(items, maximum, pattern):
    require(type(items) is tuple and len(items) <= maximum and
            all(type(n) is str and pattern.fullmatch(n) is not None for n in items)
            and len(set(items)) == len(items), "invalid/incomplete sysfs inventory")
    return items


def block_name(n):
    return type(n) is str and (WHOLE.fullmatch(n) is not None or PART.fullmatch(n) is not None)


@dataclass(frozen=True, slots=True)
class Block:
    name: str
    device: tuple
    parent: str | None
    partition: int | None
    size: int
    ro: bool
    serial: str | None
    holders: tuple
    target: str


@dataclass(frozen=True, slots=True)
class Mount:
    mount_id: int
    device: tuple
    point: str
    root: str
    fs: str
    ro: bool
    super_ro: bool


def unescape_mount(value):
    out=[]
    i=0
    while i < len(value):
        if value[i] == "\\":
            code=value[i+1:i+4]
            require(code in MOUNT_ESCAPES, "invalid mountinfo escape")
            out.append(MOUNT_ESCAPES[code]); i+=4
        else:
            require(ord(value[i]) >= 32 and ord(value[i]) != 127, "invalid mountinfo byte")
            out.append(value[i]); i+=1
    return "".join(out)


def mount_options(value):
    parts=value.split(",")
    require(parts and all(parts) and len(parts)==len(set(parts))
            and (("ro" in parts) != ("rw" in parts)), "unknown mount read-only state")
    return "ro" in parts


def parse_mounts(raw):
    require(type(raw) is str and 0 < len(raw.encode("utf-8")) <= MAX_MOUNT_BYTES
            and raw.endswith("\n") and "\0" not in raw, "incomplete mountinfo")
    lines=raw.splitlines()
    require(0 < len(lines) <= MAX_MOUNTS, "oversized mountinfo")
    result=[]
    for line in lines:
        f=line.split(" ")
        require(all(f) and f.count("-")==1, "invalid mountinfo framing")
        sep=f.index("-")
        require(sep>=6 and len(f)==sep+4, "invalid mountinfo fields")
        mid=decimal(f[0]+"\n",1)
        decimal(f[1]+"\n",1)
        # mountinfo may include pseudo filesystems major 0; never fixture targets.
        m=DEV.fullmatch(f[2])
        require(m is not None, "invalid mount device")
        d=tuple(map(int,m.groups()))
        require(all(number(n,0,(1<<32)-1) for n in d)
                and f[2]==f"{d[0]}:{d[1]}", "noncanonical mount device")
        root=unescape_mount(f[3]); point=unescape_mount(f[4])
        require(root.startswith("/") and point.startswith("/") and
                posixpath.normpath(root)==root and posixpath.normpath(point)==point
                and not root.startswith("//") and not point.startswith("//"),
                "noncanonical mount paths")
        unescape_mount(f[sep+2])
        result.append(Mount(mid,d,point,root,f[sep+1],mount_options(f[5]),mount_options(f[sep+3])))
    require(len({m.mount_id for m in result})==len(result)
            and len({m.point for m in result})==len(result), "stacked/ambiguous mounts")
    return tuple(result)


def route_target(name, raw):
    require(type(raw) is str and 0 < len(raw) <= 1024 and "\0" not in raw,
            "invalid sysfs block link")
    path=posixpath.normpath(posixpath.join("/sys/class/block", raw))
    require(path.startswith("/sys/devices/") and not path.startswith("/sys/devices/virtual/")
            and posixpath.basename(path)==name, "unexpected physical block path")
    part=PART.fullmatch(name)
    if part is not None:
        parent=part.group(1)
        require(path.endswith("/block/"+parent+"/"+name), "partition parent mismatch")
        return path,parent,int(part.group(2))
    require(WHOLE.fullmatch(name) is not None and path.endswith("/block/"+name),
            "unknown whole-disk topology")
    return path,None,None


def read_block(reader,name):
    target,parent,part=route_target(name,reader.block_link(name))
    d=device(reader.block_field(name,"dev"))
    sectors=decimal(reader.block_field(name,"size"),1,(1<<55))
    ro=decimal(reader.block_field(name,"ro"),0,1)==1
    value=reader.block_field(name,"partition",optional=True)
    require((part is None and value is None) or
            (part is not None and value is not None and decimal(value,1,9999)==part),
            "partition attribute mismatch")
    holders=names(reader.holders(name),MAX_HOLDERS,re.compile(r"[A-Za-z0-9_.-]{1,64}",re.ASCII))
    serial_value=None
    if part is None:
        present=[]
        for field in ("serial","device/serial"):
            raw=reader.block_field(name,field,optional=True)
            if raw is not None:
                present.append(line_text(raw,64))
        require(present and all(serial(x) for x in present) and len(set(present))==1,
                "missing or ambiguous exact QEMU disk serial")
        serial_value=present[0]
    return Block(name,d,parent,part,sectors*512,ro,serial_value,holders,target)


@dataclass(frozen=True, slots=True)
class InventoryReceipt:
    nonce: str
    dmi_uuid: str
    boot_id: str
    instance_id: str
    root_device: tuple
    root_disk: tuple
    disks: tuple
    manifest_sha256: str
    receipt_sha256: str
    line: bytes
    prior_boot_id: str
    boot_transition_verified: bool
    status: str = "INVENTORY_ONLY"


def identity_gate(manifest, reader):
    # cloud-init may write its exact instance-id with or without a terminal LF;
    # all other whitespace/control bytes are rejected, no fuzzy matching.
    instance=reader.identity("instance")
    require(type(instance) is str and instance in (manifest.instance_id,manifest.instance_id+"\n"),
            "disposable cloud instance mismatch")
    actual_uuid=line_text(reader.identity("dmi_uuid")).lower()
    boot_id=line_text(reader.identity("boot_id")).lower()
    require(exact_hex(actual_uuid,UUID) and actual_uuid==manifest.dmi_uuid
            and exact_hex(boot_id,UUID) and boot_id!=manifest.prior_boot_id
            and (manifest.reviewed_boot_id is None or boot_id==manifest.reviewed_boot_id)
            and line_text(reader.identity("vendor"))=="QEMU",
            "disposable guest identity mismatch")
    require(reader.interfaces()==("lo",) and decimal(reader.loopback_type(),772,772)==772,
            "guest interface inventory not loopback only")
    return actual_uuid,boot_id


def _probe_inventory(manifest,reader,provenance):
    """Only supplied metadata APIs; no raw block access."""
    require(type(manifest) is Manifest, "invalid reviewed manifest")
    manifest.checked()
    # Hard identity/network gate BEFORE any block or mount enumeration.
    actual_uuid,boot_id=identity_gate(manifest,reader)
    entries=reader.block_names()
    require(type(entries) is tuple and 0 < len(entries) <= MAX_BLOCKS
            and all(block_name(n) for n in entries) and len(set(entries))==len(entries),
            "unknown or oversized block inventory")
    blocks=tuple(read_block(reader,n) for n in entries)
    require(len({b.device for b in blocks})==len(blocks) and
            len({b.target for b in blocks})==len(blocks), "duplicate block identity")
    whole=tuple(b for b in blocks if b.parent is None)
    require(len(whole)==len(manifest.disks) and len({b.serial for b in whole})==len(whole),
            "unexpected whole-disk inventory")
    byserial={b.serial:b for b in whole}
    ordered=[]
    for wanted in manifest.disks:
        require(wanted.serial in byserial, "reviewed disk missing")
        b=byserial[wanted.serial]
        require(b.size==wanted.size and (wanted.device is None or b.device==wanted.device),
                "reviewed size/device mismatch")
        children=tuple(p for p in blocks if p.parent==b.name)
        for part in children:
            require(part.target.startswith(b.target+"/") and part.device!=b.device,
                    "partition topology mismatch")
        if wanted.role in (Role.STATE,Role.CONTENT):
            require(WHOLE.fullmatch(b.name) and not b.name.startswith("sr")
                    and not b.ro and not b.holders and not children,
                    "fixture not an unused whole writable disk")
        elif wanted.role is Role.CIDATA:
            require(b.name.startswith("sr") and b.ro and not b.holders and not children,
                    "CIDATA not exact readonly optical device")
            label=reader.cidata_link()
            require(type(label) is str and 0 < len(label) <= 256
                    and posixpath.normpath(posixpath.join("/dev/disk/by-label",label))=="/dev/"+b.name,
                    "CIDATA label target mismatch")
        else:
            require(not b.name.startswith("sr"), "root boot not a disk")
        ordered.append((wanted,b,children))
    require(all(b.parent is None or b.parent in {w.name for w in whole} for b in blocks),
            "orphan partition")
    mounts=parse_mounts(reader.mountinfo())
    roots=tuple(m for m in mounts if m.point=="/")
    require(len(roots)==1 and roots[0].fs=="ext4" and roots[0].root=="/", "unknown root boot filesystem")
    root=roots[0]
    boot=ordered[0]
    require(root.device in {boot[1].device,*[x.device for x in boot[2]]},
            "root device not on reviewed boot disk")
    facts=[]
    for wanted,b,children in ordered:
        ids={b.device,*[x.device for x in children]}
        mapped=tuple(m for m in mounts if m.device in ids)
        if wanted.role in (Role.STATE,Role.CONTENT):
            require(not mapped, "fixture mounted")
        if wanted.role is Role.CIDATA:
            require(all(m.ro and m.super_ro and m.fs=="iso9660" for m in mapped),
                    "CIDATA mounted with unexpected access")
        facts.append({"role":wanted.role.value,"serial":b.serial,"device":list(b.device),
                      "size":b.size,"read_only":b.ro,"node":b.name,
                      "partitions":[list(p.device) for p in sorted(children,key=lambda x:x.device)],
                      "holder_count":len(b.holders),"mount_count":len(mapped)})
    # Independently re-read bounded metadata at the end; any observed change
    # is uncertainty. This is not a TOCTOU fence or exclusive device pin.
    require(identity_gate(manifest,reader)==(actual_uuid,boot_id)
            and reader.block_names()==entries
            and tuple(read_block(reader,n) for n in entries)==blocks
            and parse_mounts(reader.mountinfo())==mounts,
            "guest inventory changed during observation")
    if manifest.cidata is not None:
        seed=ordered[-1][1]
        label=reader.cidata_link()
        require(type(label) is str and 0 < len(label) <= 256
                and posixpath.normpath(posixpath.join("/dev/disk/by-label",label))=="/dev/"+seed.name,
                "CIDATA label changed")
    expected_fields={"nonce":manifest.nonce,"dmi_uuid":manifest.dmi_uuid,
                     "reviewed_boot_id":manifest.reviewed_boot_id,"prior_boot_id":manifest.prior_boot_id,
                     "disks":[{"role":d.role.value,"serial":d.serial,"size":d.size,
                               "device":d.device} for d in manifest.disks]}
    manifest_sha=hashlib.sha256(canonical(expected_fields)).hexdigest()
    fields={"version":1,"status":"INVENTORY_ONLY","nonce":manifest.nonce,
            "dmi_uuid":actual_uuid,"boot_id":boot_id,"instance_id":manifest.instance_id,
            "prior_boot_id":manifest.prior_boot_id,"boot_transition_verified":True,
            "root_device":root.device,"root_disk":boot[1].device,"disks":facts,
            "manifest_sha256":manifest_sha,
            "provenance":provenance,
            "guest_interfaces":["lo"],"hypervisor_no_nic":"unproven",
            "raw_aliases":"unproven","writers":"unproven","full_zero":"not_performed",
            "exclusive_pin":"not_performed","authority":"unavailable"}
    receipt_sha=hashlib.sha256(PREFIX+canonical(fields)).hexdigest()
    line=PREFIX+canonical({**fields,"receipt_sha256":receipt_sha})+b"\n"
    require(len(line)<=MAX_RECEIPT_BYTES, "oversized inventory receipt")
    return InventoryReceipt(manifest.nonce,actual_uuid,boot_id,manifest.instance_id,
                            root.device,boot[1].device,tuple((x[0].role,x[1]) for x in ordered),
                            manifest_sha,receipt_sha,line,manifest.prior_boot_id,True)


def probe_inventory(manifest,reader):
    """Supplied/fake metadata only: never label the result as a live capture."""
    return _probe_inventory(manifest,reader,"supplied_metadata_not_live")


# Live adapter has no arbitrary-path public API. Only known Linux metadata.
# No /dev block nodes are ever opened, including for label or signatures.
class _LinuxMetadataReader:
    _IDENTITY={
        "dmi_uuid":"/sys/class/dmi/id/product_uuid",
        "boot_id":"/proc/sys/kernel/random/boot_id",
        "vendor":"/sys/class/dmi/id/sys_vendor",
        "instance":"/var/lib/cloud/data/instance-id",
    }
    _FIELDS=frozenset({"dev","size","ro","partition","serial","device/serial"})

    @staticmethod
    def _text(path,limit,optional=False):
        fd=None
        try:
            fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
            require(stat.S_ISREG(os.fstat(fd).st_mode),"metadata is not regular")
            chunks=[]; total=0
            while total<=limit:
                b=os.read(fd,min(4096,limit+1-total))
                if not b: break
                chunks.append(b); total+=len(b)
            require(total<=limit,"oversized metadata")
            return b"".join(chunks).decode("utf-8",errors="strict")
        except FileNotFoundError:
            if optional: return None
            raise Refused("required metadata missing") from None
        except (OSError,UnicodeError):
            raise Refused("required metadata unreadable") from None
        finally:
            if fd is not None: os.close(fd)

    @staticmethod
    def _list(path,limit):
        try:
            out=[]
            with os.scandir(path) as entries:
                for x in entries:
                    require(len(out)<limit,"metadata inventory limit exceeded")
                    out.append(x.name)
            return tuple(sorted(out))
        except OSError:
            raise Refused("metadata enumeration failed") from None

    @staticmethod
    def _link(path):
        try: return os.readlink(path)
        except OSError: raise Refused("required metadata link unavailable") from None

    def identity(self,key):
        require(type(key) is str and key in self._IDENTITY,"unknown identity key")
        return self._text(self._IDENTITY[key],256)

    def interfaces(self):
        return self._list("/sys/class/net",8)

    def loopback_type(self):
        return self._text("/sys/class/net/lo/type",32)

    def block_names(self):
        return self._list("/sys/class/block",MAX_BLOCKS)

    def block_link(self,name):
        require(block_name(name),"invalid block name")
        return self._link("/sys/class/block/"+name)

    def block_field(self,name,field,optional=False):
        require(block_name(name) and type(field) is str and field in self._FIELDS
                and type(optional) is bool,"invalid block metadata field")
        return self._text("/sys/class/block/"+name+"/"+field,128,optional)

    def holders(self,name):
        require(block_name(name),"invalid holder block")
        return self._list("/sys/class/block/"+name+"/holders",MAX_HOLDERS)

    def cidata_link(self):
        return self._link("/dev/disk/by-label/CIDATA")

    def mountinfo(self):
        return self._text("/proc/self/mountinfo",MAX_MOUNT_BYTES)


def probe_live(manifest):
    """Owned disposable guest only, under separate process/time/host admission.

    No CLI, no invocation on development host/hypervisor/router. Returns an
    immutable inventory-only receipt; a trusted collector must establish
    provenance, and a real exclusive adapter still needs separate review.
    """
    return _probe_inventory(manifest,_LinuxMetadataReader(),"bounded_guest_linux_metadata")
