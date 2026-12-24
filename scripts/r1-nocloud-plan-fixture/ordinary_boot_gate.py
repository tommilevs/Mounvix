"""Read-only ordinary guest admission gate. No creation, mount, signal or launch.
Requires sibling reviewed inventory module on an explicitly prepared import path.
Only call live gate inside the separately authorized exact disposable guest.
"""
from dataclasses import dataclass
import os
import stat
import hashlib
from bootstrap import canonical, exact, require, SHA
from ordinary import OrdinaryPlan,GIB
from ordinary_inline import GuestIdentity,identity_gate
import inventory as inv

@dataclass(frozen=True,slots=True)
class BootExpectation:
    plan:OrdinaryPlan
    host_attestation_sha256:str
    optical_bytes:int

    def checked(self):
        require(type(self.plan) is OrdinaryPlan and exact(self.host_attestation_sha256,SHA) and
                type(self.optical_bytes) is int and 0<self.optical_bytes<=128<<20 and
                self.optical_bytes%512==0,"invalid reviewed host expectation")
        self.plan.checked()
        return self

@dataclass(frozen=True,slots=True)
class RootFacts:
    boot_id:str
    boot_device:tuple
    root_device:tuple
    root_mount_id:int
    root_mount_digest:str
    block_digest:str
    host_attestation_sha256:str

def _identity(expected,reader):
    obs=GuestIdentity(inv.line_text(reader.identity("dmi_uuid")).lower(),
                      inv.line_text(reader.identity("boot_id")).lower(),
                      reader.identity("instance").removesuffix("\n"),
                      inv.line_text(reader.identity("vendor")),
                      reader.interfaces(),inv.decimal(reader.loopback_type(),772,772))
    return identity_gate(expected.plan,obs)

def _metadata(expected,reader):
    # Fail before touching block metadata on unknown identity.
    boot_id=_identity(expected,reader)
    entries=reader.block_names()
    require(type(entries) is tuple and 0<len(entries)<=inv.MAX_BLOCKS and
            len(set(entries))==len(entries) and all(inv.block_name(n) for n in entries),"unknown block inventory")
    blocks=tuple(inv.read_block(reader,n) for n in entries)
    require(len({b.device for b in blocks})==len(blocks) and
            len({b.target for b in blocks})==len(blocks),"duplicate block identity")
    whole=[b for b in blocks if b.parent is None]
    byserial={b.serial:b for b in whole}
    prefix=expected.plan.nonce[:12]
    wanted={"mvr1b-"+prefix:8*GIB,"mvr1s-"+prefix:GIB,
            "mvr1c-"+prefix:GIB,"mvr1i-"+prefix:expected.optical_bytes}
    require(len(whole)==4 and set(byserial)==set(wanted) and
            all(byserial[s].size==size for s,size in wanted.items()),"unexpected disk set")
    boot=byserial["mvr1b-"+prefix]; state=byserial["mvr1s-"+prefix]
    content=byserial["mvr1c-"+prefix]; optical=byserial["mvr1i-"+prefix]
    require(not boot.name.startswith("sr") and not boot.ro and not boot.holders,"invalid boot disk")
    require(optical.name.startswith("sr") and optical.ro and not optical.holders,"invalid optical identity")
    require(all(not b.name.startswith("sr") and not b.ro and not b.holders for b in (state,content)),
            "unexpected fixture metadata")
    children=[b for b in blocks if b.parent is not None]
    require(all(p.parent==boot.name and p.target.startswith(boot.target+"/") and
                not p.ro and not p.holders for p in children),"unexpected partition")
    label=reader.cidata_link()
    require(type(label) is str and 0<len(label)<=256 and
            inv.posixpath.normpath(inv.posixpath.join("/dev/disk/by-label",label))=="/dev/"+optical.name,
            "unknown optical label")
    raw=reader.mountinfo()
    mounts=inv.parse_mounts(raw)
    root=next((m for m in mounts if m.point=="/"),None)
    require(root is not None and root.fs=="ext4" and root.root=="/" and not root.ro and not root.super_ro and
            root.device in {boot.device,*[p.device for p in children]},"root not exact writable boot ext4")
    # Exact root VFS and superblock options: no noexec; absence of a nested
    # mapping over /var or /var/tmp or below the proposed owned directory.
    rootline=[line.split(" ") for line in raw.splitlines() if line.split(" ")[0]==str(root.mount_id)]
    require(len(rootline)==1,"unknown root mount record")
    f=rootline[0];sep=f.index("-")
    require("noexec" not in set(f[5].split(","))|set(f[sep+3].split(",")),"root noexec")
    forbidden={state.device,content.device,optical.device}
    d=expected.plan.directory
    require(all(m.device not in forbidden and (m.point=="/" or not
                (d==m.point or d.startswith(m.point+"/") or m.point.startswith(d+"/"))) for m in mounts),
            "fixture/optical mounted or unexpected temporary mount")
    bd=hashlib.sha256(canonical([{"name":b.name,"dev":b.device,"parent":b.parent,"partition":b.partition,
                            "size":b.size,"ro":b.ro,"serial":b.serial,"holders":b.holders,"target":b.target}
                          for b in blocks])).hexdigest()
    return RootFacts(boot_id,boot.device,root.device,root.mount_id,
                     hashlib.sha256(raw.encode("utf-8")).hexdigest(),bd,expected.host_attestation_sha256)

def inspect_metadata(expected,reader):
    require(type(expected) is BootExpectation,"invalid expected guest")
    expected.checked()
    a=_metadata(expected,reader)
    require(_metadata(expected,reader)==a,"guest metadata changed")
    return a

class RootPin:
    """Open pinned root/var/var/tmp dirfds only, no write API."""
    def __init__(self,expectation):
        self.expectation=expectation
        self.fds=[]
        self.facts=None

    def _checked_dir(self,fd,facts,sticky=False):
        s=os.fstat(fd)
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==0 and
                (os.major(s.st_dev),os.minor(s.st_dev))==facts.root_device,"unexpected boot directory")
        if sticky:
            require(stat.S_IMODE(s.st_mode)==0o1777,"unexpected temp directory mode")
        else:
            require(not (stat.S_IMODE(s.st_mode)&0o022),"writable boot parent")
        raw=inv._LinuxMetadataReader._text("/proc/self/fdinfo/"+str(fd),4096)
        ids=[line.split(":",1)[1].strip() for line in raw.splitlines() if line.startswith("mnt_id:")]
        require(ids==[str(facts.root_mount_id)],"directory mount identity mismatch")

    def __enter__(self):
        # Actual live metadata read-only, before any filesystem modifications.
        require(os.geteuid()==0 and os.getegid()==0,"not admitted guest root")
        reader=inv._LinuxMetadataReader()
        try:
            self.facts=inspect_metadata(self.expectation,reader)
            flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
            self.fds.append(os.open("/",flags))
            self._checked_dir(self.fds[-1],self.facts)
            for name in ("var","tmp"):
                self.fds.append(os.open(name,flags,dir_fd=self.fds[-1]))
                self._checked_dir(self.fds[-1],self.facts,sticky=name=="tmp")
            leaf=self.expectation.plan.directory.rsplit("/",1)[1]
            try:
                os.stat(leaf,dir_fd=self.fds[-1],follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                require(False,"owned temporary path already exists")
            require(inspect_metadata(self.expectation,reader)==self.facts,"boot metadata changed after pin")
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self,*_):
        while self.fds:
            os.close(self.fds.pop())
        return False

# No live calls, no guest script main, no write/exec adapter yet.
