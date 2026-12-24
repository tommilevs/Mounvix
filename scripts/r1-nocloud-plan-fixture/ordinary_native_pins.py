"""Read-only pinned native tool metadata for the exact ordinary guest.
No commands are executed here. Runtime must still verify options/hard-kill.
"""
from dataclasses import dataclass
import os
import re
import stat
from bootstrap import require
from ordinary_boot_gate import RootPin
from ordinary_owned_tree import D_FLAGS,FLAGS,_same_mount,_no_file_cap,_no_dir_acl

TOOL_PATHS=("/usr/bin/setpriv","/usr/bin/timeout","/usr/bin/nice","/usr/bin/python3")
LOADER="/lib64/ld-linux-x86-64.so.2"
LIBC="/lib/x86_64-linux-gnu/libc.so.6"
LIB_TARGETS={
    LOADER:("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2","/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
    LIBC:("/lib/x86_64-linux-gnu/libc.so.6","/usr/lib/x86_64-linux-gnu/libc.so.6"),
    "/usr/bin/python3":("/usr/bin/python3",*(f"/usr/bin/python3.{i}" for i in range(8,20))),
}

def _resolved(path):
    resolved=os.path.realpath(path,strict=True)
    require(resolved in LIB_TARGETS.get(path,(path,)),"unexpected native path resolution")
    return resolved

def _glibc(value):
    require(type(value) is str and re.fullmatch(r"glibc [0-9]{1,2}\.[0-9]{1,3}",value),"unverified libc version")
    version=tuple(map(int,value.split()[1].split(".")))
    require(version>=(2,34),"glibc too old")
    return version

@dataclass(frozen=True,slots=True)
class NativeFile:
    original:str
    resolved:str
    fd:int
    device:int
    inode:int
    mode:int

class NativePins:
    """Trusted root-owned guest system binary paths only, no arbitrary path API."""
    def __init__(self,pin):
        require(type(pin) is RootPin and pin.facts is not None and len(pin.fds)==3,"live RootPin required")
        self.pin=pin;self.files=[];self.glibc=None

    def _open(self,path):
        require(path in TOOL_PATHS+(LOADER,LIBC),"unknown native tool")
        resolved=_resolved(path)
        root_fd=self.pin.fds[0]
        parts=resolved.split("/")[1:]
        parent=root_fd;opened=[]
        fd=None
        try:
            for name in parts[:-1]:
                parent=os.open(name,D_FLAGS,dir_fd=parent);opened.append(parent)
                st=_same_mount(parent,self.pin.facts)
                require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_gid==0 and
                        not stat.S_IMODE(st.st_mode)&0o022,"untrusted native parent")
                _no_dir_acl(parent)
            fd=os.open(parts[-1],FLAGS,dir_fd=parent)
            st=_same_mount(fd,self.pin.facts)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==0 and
                    not stat.S_IMODE(st.st_mode)&0o6022 and st.st_mode&0o111 and st.st_size>0,
                    "untrusted native executable")
            _no_file_cap(fd)
            result=NativeFile(path,resolved,fd,st.st_dev,st.st_ino,st.st_mode)
            fd=None
            return result
        finally:
            if fd is not None:os.close(fd)
            for x in reversed(opened):os.close(x)

    def prepare(self):
        require(not self.files,"duplicate native preflight")
        self.glibc=_glibc(os.confstr("CS_GNU_LIBC_VERSION"))
        try:
            for path in TOOL_PATHS+(LOADER,LIBC):self.files.append(self._open(path))
            self.verify()
            return self
        except BaseException:
            self.close()
            raise

    def verify(self):
        require(len(self.files)==len(TOOL_PATHS)+2 and _glibc(os.confstr("CS_GNU_LIBC_VERSION"))==self.glibc,
                "native preflight incomplete")
        for old in self.files:
            new=self._open(old.original)
            try:
                require((old.resolved,old.device,old.inode,old.mode)==
                        (new.resolved,new.device,new.inode,new.mode),"native executable changed")
            finally:os.close(new.fd)

    def close(self):
        for f in reversed(self.files):os.close(f.fd)
        self.files=[]

# Runtime option availability/actual timeout selftest/loader candidate check
# not performed by metadata pinning. No launch and no standalone entrypoint.
