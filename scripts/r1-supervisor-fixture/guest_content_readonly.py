"""Guest-only final receipt reader. Inert on import; no CLI or host fallback.

Do not execute except independently admitted, retained disposable guest.
No actual read in the tests. No release, mount, signal, write or cleanup.
"""
from array import array
from contextlib import contextmanager
import fcntl
import hashlib
import os
import stat
import struct
import time

from content_receipt import (ReceiptPlan, ReceiptAdmission, Entry, RAW_SIZE, CHUNK,
                             MAX_FILE, DigestBudget)
from guest_linux_readonly import LinuxGuestReader, _meta, precheck_volume_mounts, BLKROGET
from guest_observation_reader import Budget
from linux_observation import parse_fdinfo, parse_mountinfo, volume_views, ext4_uuid
from fence import require

BLKGETSIZE64=0x80081272  # _IOR(0x12,114,size_t), x86-64 reviewed guest only


def stable_stat(s):
    # Atime is not part of the receipt; metadata drift including ctime is.
    return (_meta(s),s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def verify_entry_meta(plan, meta, dev, inode=None):
    require(meta.dev==dev and (inode is None or meta.inode==inode)
            and meta.uid==plan.uid and meta.gid==plan.gid and stat.S_IMODE(meta.mode)==plan.mode)
    if plan.kind=="file":
        require(stat.S_ISREG(meta.mode) and meta.nlink==1)
    else:
        require(plan.kind=="dir" and stat.S_ISDIR(meta.mode))


class LinuxReceiptReader:
    def __init__(self,plan):
        require(type(plan) is ReceiptPlan)
        self._plan=plan.checked()
        self._reader=LinuxGuestReader(plan.spec)
        self._busy=False

    @contextmanager
    def volume(self,plan,admission,budget):
        require(not self._busy and type(budget) is DigestBudget and type(admission) is ReceiptAdmission
                and any(plan is p for p in self._plan.volumes))
        spec=self._plan.spec
        admission.checked(spec,time.monotonic_ns)
        self._busy=True
        reader=self._reader
        gate=Budget(time.monotonic_ns)
        try:
            # Fresh gate and exact full private raw-node/mount inventory,
            # before any long raw open. Current collector's fixed state-marker
            # mode must match provisioning, otherwise fail closed here.
            try:
                reader.begin_sample(spec,admission.proof,gate)
                mounts=reader.mountinfo(gate)
                precheck_volume_mounts(spec,mounts)
                views=reader.volumes(gate)
                require(volume_views(spec.capture,mounts,views.snapshots,views.nodes,True)
                        ==admission.observation.volumes)
                require(reader._pre_raw_topology(gate)[2]==mounts)
                reader.end_gate(spec,admission.proof,gate)
            finally:
                reader.end_sample()
            budget.check()
            dev_mount=[m.mount_id for m in parse_mountinfo(mounts) if m.point=="/dev"]
            require(len(dev_mount)==1)
            v=plan.volume
            label=v.path.rsplit("/",1)[1]
            name=v.raw_path.rsplit("/",1)[1]
            with reader._dir(("dev",),budget) as dev, reader._dir(("run","mounvix-r1-lab",spec.nonce,label),budget) as root:
                # Pin the exact raw node using O_PATH, not a read open on
                # arbitrary type/path. Only own kernel link is opened O_RDONLY.
                admission.checked(spec,time.monotonic_ns)
                pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dev)
                try:
                    native=os.fstat(pin)
                    meta=_meta(native)
                    require(stat.S_ISBLK(meta.mode) and meta.dev==v.raw_node_fs
                            and meta.inode==v.raw_node_inode and meta.rdev==v.device
                            and meta.uid==0 and meta.gid==20001 and stat.S_IMODE(meta.mode)==0o440
                            and meta==reader._lstat_at(dev,name,budget))
                    with reader._dir(("proc",str(os.getpid()),"fd"),budget) as ownfds:
                        admission.checked(spec,time.monotonic_ns)
                        raw=os.open(str(pin),os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=ownfds)
                        try:
                            require(_meta(os.fstat(raw))==meta)
                            opened=_Opened(reader,plan,dev,root,raw,name,meta,dev_mount[0],budget)
                            opened.check()
                            require(ext4_uuid(opened.pread(128,1024))==v.uuid)
                            yield opened
                            opened.check()
                        finally:
                            os.close(raw)
                finally:
                    os.close(pin)
        finally:
            self._busy=False


class _Opened:
    def __init__(self,reader,plan,dev,root,raw,name,rawmeta,raw_mount,budget):
        self.reader,self.plan,self.dev,self.root,self.raw=reader,plan,dev,root,raw
        self.name,self.rawmeta,self.raw_mount,self.budget=name,rawmeta,raw_mount,budget
        self.v=plan.volume
        self.root_before=stable_stat(os.fstat(root))

    def _fd_identity(self,fd,mount_id,inode):
        with self.reader._dir(("proc",str(os.getpid()),"fdinfo"),self.budget) as parent:
            info=parse_fdinfo(self.reader._read_at(parent,str(fd),8192,self.budget)[0])
        require(info.mount_id==mount_id and info.inode==inode and (info.flags&os.O_ACCMODE)==os.O_RDONLY)

    def _readonly(self):
        self.budget.check()
        flag=array("i",[0])
        fcntl.ioctl(self.raw,BLKROGET,flag,True)
        self.budget.check()
        require(flag[0]==1)

    def check(self):
        self._readonly()
        size=bytearray(8)
        fcntl.ioctl(self.raw,BLKGETSIZE64,size,True)
        self.budget.check()
        require(struct.unpack("<Q",size)[0]==self.plan.size==RAW_SIZE
                and _meta(os.fstat(self.raw))==self.rawmeta
                and self.reader._lstat_at(self.dev,self.name,self.budget)==self.rawmeta
                and stable_stat(os.fstat(self.root))==self.root_before)
        root_plan=next(e for e in self.plan.entries if e.path=="")
        verify_entry_meta(root_plan,self.root_before[0],self.v.device,self.v.root_inode)
        self._fd_identity(self.raw,self.raw_mount,self.rawmeta.inode)
        self._fd_identity(self.root,self.v.mount_id,self.v.root_inode)
        self.budget.check()

    def pread(self,n,at):
        require(type(n) is int and 0<n<=CHUNK and type(at) is int and 0<=at<=RAW_SIZE
                and (at+n<=RAW_SIZE or (at==RAW_SIZE and n==1)))
        self._readonly()
        result=os.pread(self.raw,n,at)
        self._readonly()
        return result

    def _entry(self,p,fd,before):
        self.budget.check()
        meta,size,mtime,_ctime=before
        expected=self.v.root_inode if not p.path else self.v.marker_inode if p.path==".mounvix-volume-id" else None
        verify_entry_meta(p,meta,self.v.device,expected)
        self._fd_identity(fd,self.v.mount_id,meta.inode)
        # Exact fixture plan contains no xattrs, ACLs or file caps; unknown
        # or unsupported enumeration is an error, never presumed absent.
        require(os.listxattr(fd)==[])
        self.budget.check()
        if p.kind=="dir":
            if p.path=="lost+found":
                require(self.reader._names(fd,1,self.budget)==())
            sha=""
        else:
            require(size==p.size and 0<size<=MAX_FILE)
            h=hashlib.sha256()
            at=0
            while at<size:
                self.budget.check()
                data=os.pread(fd,min(65536,size-at),at)
                self.budget.check()
                require(len(data)==min(65536,size-at))
                h.update(data)
                at+=len(data)
            require(os.pread(fd,1,size)==b"")
            self.budget.check()
            sha=h.hexdigest()
        require(stable_stat(os.fstat(fd))==before and os.listxattr(fd)==[])
        self.budget.check()
        return Entry(p.path,p.kind,p.mode,p.uid,p.gid,size,mtime,meta.nlink,sha)

    @contextmanager
    def _open_entry(self,p):
        # O_PATH nofollow first, verify exact type/device/metadata before
        # opening through our own kernel FD reference. No symlink/special IO.
        pin=os.open(p.path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.root)
        try:
            before=stable_stat(os.fstat(pin))
            expected=self.v.marker_inode if p.path==".mounvix-volume-id" else None
            verify_entry_meta(p,before[0],self.v.device,expected)
            require(before==stable_stat(os.stat(p.path,dir_fd=self.root,follow_symlinks=False)))
            # The O_PATH pin itself also must sit on expected mount, not a
            # bind-mounted same-device alias. FDInfo access bits for O_PATH
            # are 0 (read-only metadata; no content access).
            self._fd_identity(pin,self.v.mount_id,before[0].inode)
            flags=os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK
            if p.kind=="dir":
                flags|=os.O_DIRECTORY
            with self.reader._dir(("proc",str(os.getpid()),"fd"),self.budget) as ownfds:
                fd=os.open(str(pin),flags,dir_fd=ownfds)
                try:
                    require(stable_stat(os.fstat(fd))==before)
                    yield fd,before
                    require(stable_stat(os.fstat(fd))==before
                            and stable_stat(os.stat(p.path,dir_fd=self.root,follow_symlinks=False))==before)
                finally:
                    os.close(fd)
        finally:
            os.close(pin)

    def tree(self,plan,budget):
        require(plan is self.plan and budget is self.budget)
        expected=tuple(sorted(e.path for e in plan.entries if e.path))
        require(self.reader._names(self.root,len(expected),self.budget)==expected)
        out=[]
        identities={self.root_before[0].inode}
        pins={}
        for p in plan.entries:
            self.budget.check()
            if not p.path:
                out.append(self._entry(p,self.root,self.root_before))
            else:
                with self._open_entry(p) as (fd,before):
                    require(before[0].inode not in identities)
                    identities.add(before[0].inode)
                    pins[p.path]=before
                    out.append(self._entry(p,fd,before))
        require(self.reader._names(self.root,len(expected),self.budget)==expected)
        for p in plan.entries:
            if p.path:
                require(stable_stat(os.stat(p.path,dir_fd=self.root,follow_symlinks=False))==pins[p.path])
        require(stable_stat(os.fstat(self.root))==self.root_before)
        self.budget.check()
        return tuple(out)
