"""Fixed owned boot-FS preparation. Live calls require exact RootPin.
Never invoke on development host. No process launch/raw block access.
"""
from dataclasses import dataclass
import errno
import hashlib
import os
import re
import stat
from bootstrap import canonical,require
from ordinary import ARTIFACT_SHA,ARTIFACT_SIZE,generate
from ordinary_inline import GuestIdentity,decoded_artifact
from ordinary_boot_gate import RootPin,inspect_metadata,OrdinaryMetadataReader,_identity
from ordinary_process_plan import recipe

MIN_FREE=256<<20
MIN_RAM_KIB=512<<10
FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
D_FLAGS=FLAGS|os.O_DIRECTORY

def _mount_id(fd):
    from inventory import _LinuxMetadataReader
    raw=_LinuxMetadataReader._text("/proc/self/fdinfo/"+str(fd),4096)
    ids=[x.split(":",1)[1].strip() for x in raw.splitlines() if x.startswith("mnt_id:")]
    require(len(ids)==1 and ids[0].isdigit(),"unknown descriptor mount")
    return int(ids[0])

def _same_mount(fd,facts):
    st=os.fstat(fd)
    require((os.major(st.st_dev),os.minor(st.st_dev))==facts.root_device and
            _mount_id(fd)==facts.root_mount_id,"unexpected descriptor mount")
    return st

def _no_xattr(fd,name):
    try:os.getxattr(fd,name)
    except OSError as e:require(e.errno==errno.ENODATA,"security xattr metadata unavailable")
    else:require(False,"unexpected security xattr")

def _no_file_cap(fd):
    _no_xattr(fd,"security.capability")
    _no_xattr(fd,"system.posix_acl_access")

def _no_dir_acl(fd):
    _no_xattr(fd,"system.posix_acl_access")
    _no_xattr(fd,"system.posix_acl_default")

def _names(fd,limit=32):
    out=[]
    with os.scandir(fd) as entries:
        for e in entries:
            require(len(out)<limit,"owned directory census bound")
            out.append(e.name)
    return out

def _read_exact(fd,size):
    require(type(size) is int and 0<=size<=ARTIFACT_SIZE,"bounded read size")
    os.lseek(fd,0,os.SEEK_SET)
    out=bytearray()
    while len(out)<=size:
        chunk=os.read(fd,min(65536,size+1-len(out)))
        if not chunk:break
        out.extend(chunk)
    require(len(out)==size,"file readback size mismatch")
    return bytes(out)

def _write_all(fd,data):
    view=memoryview(data)
    while view:
        n=os.write(fd,view)
        require(n>0,"short file write")
        view=view[n:]

def _same_entry(parent,name,fd):
    a=os.fstat(fd);b=os.stat(name,dir_fd=parent,follow_symlinks=False)
    require((a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,a.st_nlink)==
            (b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid,b.st_nlink),"owned entry changed")
    return a

def _available(pin):
    from inventory import _LinuxMetadataReader
    raw=_LinuxMetadataReader._text("/proc/meminfo",16384)
    vals=re.findall(r"^MemAvailable:[ \t]+([0-9]{1,12})[ \t]+kB$",raw,re.MULTILINE)
    require(len(vals)==1 and int(vals[0])>=MIN_RAM_KIB,"insufficient available RAM")
    v=os.fstatvfs(pin.fds[-1])
    require(v.f_bavail*v.f_frsize>=MIN_FREE,"insufficient owned boot free space")

@dataclass(frozen=True,slots=True)
class Created:
    name:str
    fd:int
    directory:bool
    mode:int
    uid:int
    gid:int

class OwnedTree:
    """One exact RootPin-held unique temp tree. Never auto-deletes after launch."""
    def __init__(self,pin):
        require(type(pin) is RootPin and pin.facts is not None and len(pin.fds)==3,"live RootPin required")
        self.pin=pin;self.expected=pin.expectation;self.facts=pin.facts
        self.parent=pin.fds[-1];self.leaf=self.expected.plan.directory.rsplit("/",1)[1]
        self.root_fd=None;self.entries=[];self.started=False;self.selftest_active=False;self.complete=False

    def _recheck(self):
        require(inspect_metadata(self.expected,OrdinaryMetadataReader())==self.facts,"boot metadata changed")
        self.pin._checked_dir(self.parent,self.facts,sticky=True)
        if self.root_fd is not None:
            _same_entry(self.parent,self.leaf,self.root_fd);_same_mount(self.root_fd,self.facts)

    def prepare(self,payload):
        require(self.root_fd is None and not self.started,"duplicate preparation")
        self._recheck();_available(self.pin)
        p=self.expected.plan
        boot=_identity(self.expected,OrdinaryMetadataReader())
        require(boot==self.facts.boot_id,"guest boot changed")
        obs=GuestIdentity(p.dmi_uuid,boot,p.instance_id,"QEMU",("lo",),772)
        raw=decoded_artifact(p,obs,payload)
        require(len(raw)==ARTIFACT_SIZE and hashlib.sha256(raw).hexdigest()==ARTIFACT_SHA,"artifact mismatch")
        self._recheck()
        # mkdir is exclusive: existing/ambiguous path refuses, never opens it.
        os.mkdir(self.leaf,0o700,dir_fd=self.parent)
        fd=os.open(self.leaf,D_FLAGS,dir_fd=self.parent)
        try:
            st=_same_entry(self.parent,self.leaf,fd);_same_mount(fd,self.facts)
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_gid==0 and
                    stat.S_IMODE(st.st_mode)==0o700,"new owned directory mismatch")
        except BaseException:
            os.close(fd);raise
        try:_no_dir_acl(fd)
        except BaseException:
            os.close(fd);raise
        self.root_fd=fd
        r=recipe(self.expected)
        for name,uid,gid,mode in r.directories:
            if name:self._mkdir(name,uid,gid,mode)
        files={"mounvix-server":raw,"config.json":generate(p)["config.json"],
               "owner.marker":canonical({"plan_sha256":p.sha256,
                 "host_attestation_sha256":self.expected.host_attestation_sha256,"boot_id":boot})+b"\n",
               "app.log":b""}
        for name,uid,gid,mode in r.files:self._file(name,files[name],uid,gid,mode)
        del files,raw
        # Root remains inaccessible to unprivileged user until readback.
        os.fchown(fd,0,20001);os.fchmod(fd,0o710);os.fsync(fd)
        self.complete=True;self.verify()
        return self

    def _mkdir(self,name,uid,gid,mode):
        os.mkdir(name,0o700,dir_fd=self.root_fd)
        fd=os.open(name,D_FLAGS,dir_fd=self.root_fd)
        try:
            st=_same_entry(self.root_fd,name,fd);_same_mount(fd,self.facts)
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700,
                    "new child directory mismatch")
            self.entries.append(Created(name,fd,True,mode,uid,gid))
        except BaseException:
            os.close(fd);raise
        os.fchown(fd,uid,gid);os.fchmod(fd,mode);os.fsync(fd);_no_dir_acl(fd);self._check(self.entries[-1])

    def _file(self,name,data,uid,gid,mode):
        require(type(data) is bytes and len(data)<=ARTIFACT_SIZE,"file bound")
        fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.root_fd)
        try:
            st=_same_entry(self.root_fd,name,fd);_same_mount(fd,self.facts)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and st.st_size==0,"new file mismatch")
            self.entries.append(Created(name,fd,False,mode,uid,gid))
        except BaseException:
            os.close(fd);raise
        _write_all(fd,data);os.fsync(fd)
        require(_read_exact(fd,len(data))==data,"file readback mismatch")
        os.fchown(fd,uid,gid);os.fchmod(fd,mode);os.fsync(fd)
        _no_file_cap(fd);self._check(self.entries[-1])
        # Linux exec refuses an executable with any writable description.
        # Pin the same file via readonly reopen, verify inode then close RW.
        ro=os.open(name,FLAGS,dir_fd=self.root_fd)
        try:
            a=os.fstat(fd);b=os.fstat(ro)
            require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),"read-only reopen mismatch")
            _same_mount(ro,self.facts);_no_file_cap(ro)
        except BaseException:
            os.close(ro);raise
        os.close(fd)
        self.entries[-1]=Created(name,ro,False,mode,uid,gid)
        self._check(self.entries[-1])

    def _check(self,e):
        st=_same_entry(self.root_fd,e.name,e.fd);_same_mount(e.fd,self.facts)
        require(st.st_uid==e.uid and st.st_gid==e.gid and stat.S_IMODE(st.st_mode)==e.mode and
                (stat.S_ISDIR(st.st_mode) if e.directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1),
                "owned entry identity/mode mismatch")

    def verify(self):
        require(self.root_fd is not None and self.complete and not self.started,"tree not prepared")
        self._recheck()
        st=os.fstat(self.root_fd)
        require(st.st_uid==0 and st.st_gid==20001 and stat.S_IMODE(st.st_mode)==0o710,"owned traversal root mismatch")
        _no_dir_acl(self.root_fd)
        names=_names(self.root_fd)
        require(set(names)=={e.name for e in self.entries} and len(names)==len(self.entries),"unexpected owned tree entry")
        for e in self.entries:
            self._check(e)
            if e.directory:
                _no_dir_acl(e.fd);require(_names(e.fd)==[],"unexpected prelaunch directory contents")
            else:_no_file_cap(e.fd)
        artifact=next(e for e in self.entries if e.name=="mounvix-server")
        require(hashlib.sha256(_read_exact(artifact.fd,ARTIFACT_SIZE)).hexdigest()==ARTIFACT_SHA,"artifact changed")
        config=next(e for e in self.entries if e.name=="config.json")
        data=generate(self.expected.plan)["config.json"]
        require(_read_exact(config.fd,len(data))==data,"config changed")
        marker=next(e for e in self.entries if e.name=="owner.marker")
        data=canonical({"plan_sha256":self.expected.plan.sha256,
             "host_attestation_sha256":self.expected.host_attestation_sha256,"boot_id":self.facts.boot_id})+b"\n"
        require(_read_exact(marker.fd,len(data))==data,"owner marker changed")
        log=next(e for e in self.entries if e.name=="app.log")
        require(os.fstat(log.fd).st_size==0,"preexisting log contents")

    def mark_started(self):
        self.verify()
        # Irreversible within controller: prelaunch cleanup no longer legal
        # even if launch outcome ambiguous. Separate collector proves absence.
        self.started=True

    def cleanup_before_launch(self):
        require(not self.started and not self.selftest_active and self.root_fd is not None,"prelaunch cleanup refused")
        self._recheck()
        names=_names(self.root_fd)
        require(set(names)=={e.name for e in self.entries} and len(names)==len(self.entries),"unknown created entry, retain")
        for e in self.entries:
            self._check(e)
            if e.directory:require(_names(e.fd)==[],"unexpected child, retain")
        for e in reversed(self.entries):
            _same_entry(self.root_fd,e.name,e.fd)
            if e.directory:os.rmdir(e.name,dir_fd=self.root_fd)
            else:os.unlink(e.name,dir_fd=self.root_fd)
        require(_names(self.root_fd)==[],"cleanup incomplete")
        _same_entry(self.parent,self.leaf,self.root_fd)
        os.rmdir(self.leaf,dir_fd=self.parent)
        try:os.stat(self.leaf,dir_fd=self.parent,follow_symlinks=False)
        except FileNotFoundError:pass
        else:require(False,"cleanup path reappeared")

    def close(self):
        for e in reversed(self.entries):os.close(e.fd)
        self.entries=[]
        if self.root_fd is not None:os.close(self.root_fd);self.root_fd=None

# No executable main; caller owns exact RootPin lifecycle.
