"""Read-only ordinary guest admission gate. No creation, mount, signal or launch.
Requires sibling reviewed inventory module on an explicitly prepared import path.
Only call live gate inside the separately authorized exact disposable guest.
"""
from dataclasses import dataclass
import os
import errno
import stat
import hashlib
import re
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
    guest_optical_serial:str
    empty_loop_devices:tuple=()

def _identity(expected,reader):
    obs=GuestIdentity(inv.line_text(reader.identity("dmi_uuid")).lower(),
                      inv.line_text(reader.identity("boot_id")).lower(),
                      reader.identity("instance").removesuffix("\n"),
                      inv.line_text(reader.identity("vendor")),
                      reader.interfaces(),inv.decimal(reader.loopback_type(),772,772))
    return identity_gate(expected.plan,obs)

def _read_optical(reader,name):
    # Non-target optical metadata only. Serial may be absent on Linux guest;
    # never use label/size alone as physical authorization. Exact host seed
    # attestation is independently required by the host controller.
    target,parent,part=inv.route_target(name,reader.block_link(name))
    require(parent is None and part is None and
            reader.block_field(name,"partition",optional=True) is None,"optical partition")
    d=inv.device(reader.block_field(name,"dev"))
    size=inv.decimal(reader.block_field(name,"size"),1,1<<55)*512
    ro=inv.decimal(reader.block_field(name,"ro"),0,1)==1
    holders=inv.names(reader.holders(name),inv.MAX_HOLDERS,inv.re.compile(r"[A-Za-z0-9_.-]{1,64}"))
    present=[]
    for field in ("serial","device/serial"):
        raw=reader.block_field(name,field,optional=True)
        if raw is not None:present.append(inv.line_text(raw,64))
    require(not present or (all(inv.serial(x) for x in present) and len(set(present))==1),
            "ambiguous optical serial")
    return inv.Block(name,d,None,None,size,ro,present[0] if present else None,holders,target)

LOOP=re.compile(r"loop(?:0|[1-9][0-9]{0,2})",re.ASCII)

def _empty_loop(reader,name):
    require(type(name) is str and LOOP.fullmatch(name),"invalid virtual loop")
    raw=reader.block_link(name)
    require(type(raw) is str and inv.posixpath.normpath(inv.posixpath.join("/sys/class/block",raw))
            =="/sys/devices/virtual/block/"+name,"unknown loop topology")
    d=inv.device(reader.block_field(name,"dev"))
    require(d[0]==7 and inv.decimal(reader.block_field(name,"size"),0,0)==0 and
            reader.block_field(name,"partition",optional=True) is None and
            reader.block_field(name,"loop/backing_file",optional=True) is None and
            reader.holders(name)==(),"configured or unknown loop device")
    inv.decimal(reader.block_field(name,"ro"),0,1)
    return name,d

class OrdinaryMetadataReader(inv._LinuxMetadataReader):
    # Explicit bounded exception for kernel's unused empty virtual loop entries;
    # all unknown names and configured/backed/mounted loops still refuse.
    def block_link(self,name):
        if type(name) is str and LOOP.fullmatch(name):
            return self._link("/sys/class/block/"+name)
        return super().block_link(name)
    def block_field(self,name,field,optional=False):
        if type(name) is str and LOOP.fullmatch(name):
            require(field in ("dev","size","ro","partition","loop/backing_file"),"unknown loop metadata")
            return self._text("/sys/class/block/"+name+"/"+field,128,optional)
        return super().block_field(name,field,optional)
    def holders(self,name):
        if type(name) is str and LOOP.fullmatch(name):
            return self._list("/sys/class/block/"+name+"/holders",inv.MAX_HOLDERS)
        return super().holders(name)

def _metadata(expected,reader):
    # Fail before touching block metadata on unknown identity.
    boot_id=_identity(expected,reader)
    entries=reader.block_names()
    require(type(entries) is tuple and 0<len(entries)<=inv.MAX_BLOCKS and
            len(set(entries))==len(entries) and all(inv.block_name(n) or (type(n) is str and LOOP.fullmatch(n)) for n in entries),"unknown block inventory")
    loops=tuple(_empty_loop(reader,n) for n in entries if LOOP.fullmatch(n))
    blocks=tuple(_read_optical(reader,n) if n.startswith("sr") else inv.read_block(reader,n)
                 for n in entries if not LOOP.fullmatch(n))
    require(len({b.device for b in blocks}|{d for _,d in loops})==len(blocks)+len(loops) and
            len({b.target for b in blocks})==len(blocks),"duplicate block identity")
    whole=[b for b in blocks if b.parent is None]
    media=[b for b in whole if b.name.startswith("sr")]
    byserial={b.serial:b for b in whole if not b.name.startswith("sr")}
    prefix=expected.plan.nonce[:12]
    wanted={"mvr1b-"+prefix:8*GIB,"mvr1s-"+prefix:GIB,"mvr1c-"+prefix:GIB}
    require(len(whole)==4 and len(media)==1 and set(byserial)==set(wanted) and
            all(byserial[s].size==size for s,size in wanted.items()),"unexpected disk set")
    boot=byserial["mvr1b-"+prefix]; state=byserial["mvr1s-"+prefix]
    content=byserial["mvr1c-"+prefix]; optical=media[0]
    require(optical.size==expected.optical_bytes and optical.serial in (None,"mvr1i-"+prefix),
            "unexpected optical metadata")
    optical_serial="unavailable" if optical.serial is None else "observed_exact"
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
    forbidden={state.device,content.device,optical.device,*[d for _,d in loops]}
    d=expected.plan.directory
    require(all(m.device not in forbidden and (m.point=="/" or not
                (d==m.point or d.startswith(m.point+"/") or m.point.startswith(d+"/"))) for m in mounts),
            "fixture/optical mounted or unexpected temporary mount")
    bd=hashlib.sha256(canonical({"blocks":[{"name":b.name,"dev":b.device,"parent":b.parent,"partition":b.partition,
                            "size":b.size,"ro":b.ro,"serial":b.serial,"holders":b.holders,"target":b.target}
                          for b in blocks],"empty_loops":loops})).hexdigest()
    return RootFacts(boot_id,boot.device,root.device,root.mount_id,
                     hashlib.sha256(raw.encode("utf-8")).hexdigest(),bd,expected.host_attestation_sha256,optical_serial,loops)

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
        for key in ("system.posix_acl_access","system.posix_acl_default"):
            try:os.getxattr(fd,key)
            except OSError as e:require(e.errno==errno.ENODATA,"boot parent ACL metadata unavailable")
            else:require(False,"unexpected boot parent ACL")
        raw=inv._LinuxMetadataReader._text("/proc/self/fdinfo/"+str(fd),4096)
        ids=[line.split(":",1)[1].strip() for line in raw.splitlines() if line.startswith("mnt_id:")]
        require(ids==[str(facts.root_mount_id)],"directory mount identity mismatch")

    def __enter__(self):
        # Actual live metadata read-only, before any filesystem modifications.
        require(os.geteuid()==0 and os.getegid()==0,"not admitted guest root")
        reader=OrdinaryMetadataReader()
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

    def rewalk(self):
        require(len(self.fds)==3 and self.facts is not None,"root pin unavailable")
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        opened=[]
        try:
            opened.append(os.open("/",flags))
            for name in ("var","tmp"):opened.append(os.open(name,flags,dir_fd=opened[-1]))
            for i,(old,new) in enumerate(zip(self.fds,opened)):
                a=os.fstat(old);b=os.fstat(new)
                require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),"boot path replaced")
                self._checked_dir(new,self.facts,sticky=i==2)
        finally:
            for fd in reversed(opened):os.close(fd)

    def __exit__(self,*_):
        while self.fds:
            os.close(self.fds.pop())
        return False

# No live calls, no guest script main, no write/exec adapter yet.
