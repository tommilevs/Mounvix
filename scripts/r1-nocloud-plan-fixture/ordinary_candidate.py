"""Bounded candidate identity and native timeout self-test, guest source only."""
from dataclasses import dataclass
import os
import re
import select
import signal
import stat
import subprocess
import time
from bootstrap import require,Refused
from ordinary_process_plan import privilege_status,recipe,UID
from ordinary_native_pins import NativePins
from ordinary_owned_tree import OwnedTree,_same_entry,_same_mount,_names,_read_exact

MAX_PROC=512
MAX_TIDS=64
PORT_HEX="C083"

def _read(path,limit):
    # Internal fixed proc metadata only. Caller supplies fixed validated names.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode),"unexpected proc metadata")
        b=bytearray()
        while len(b)<=limit:
            x=os.read(fd,min(4096,limit+1-len(b)))
            if not x:break
            b.extend(x)
        require(len(b)<=limit,"proc metadata bound")
        return b.decode("ascii")
    finally:os.close(fd)

def _pidpath(pid,suffix):
    require(type(pid) is int and 1<pid<=1<<22 and suffix in ("stat","status","exe","fd","children"),"invalid process reference")
    return "/proc/"+str(pid)+("/task/"+str(pid)+"/children" if suffix=="children" else "/"+suffix)

@dataclass(frozen=True,slots=True)
class CpuStat:
    pid:int
    parent:int
    pgrp:int
    session:int
    starttick:int
    nice:int
    user_ticks:int
    system_ticks:int

def parse_stat(raw,pid):
    require(type(raw) is str and 0<len(raw)<=4096 and raw.startswith(str(pid)+" (") and raw.endswith("\n"),"invalid process stat")
    pos=raw.rfind(") ")
    require(pos>0,"invalid comm framing")
    fields=raw[pos+2:].strip().split()
    require(len(fields)>=20 and len(fields[0])==1 and fields[0]!="Z","invalid live process state")
    try:
        parent,pgrp,session,user,sys,nice,start=(int(fields[i]) for i in (1,2,3,11,12,16,19))
    except ValueError:raise Refused("invalid process counters") from None
    require(all(x>0 for x in (parent,pgrp,session,start)) and user>=0 and sys>=0 and -20<=nice<=19,"invalid process identity")
    return CpuStat(pid,parent,pgrp,session,start,nice,user,sys)

def _stat(pid):return parse_stat(_read(_pidpath(pid,"stat"),4096),pid)

def _children(pid):
    raw=_read(_pidpath(pid,"children"),2048)
    parts=raw.split()
    require(len(parts)<=16 and all(re.fullmatch(r"[1-9][0-9]{0,6}",x) for x in parts),"invalid child list")
    result=tuple(map(int,parts))
    require(len(set(result))==len(result),"duplicate child")
    return result

def _exe(pid,dev,inode):
    st=os.stat(_pidpath(pid,"exe"))
    require(stat.S_ISREG(st.st_mode) and (st.st_dev,st.st_ino)==(dev,inode),"process executable mismatch")

def _uids(raw):
    lines=[x.split(":",1)[1].split() for x in raw.splitlines() if x.startswith("Uid:")]
    require(len(lines)==1 and len(lines[0])==4 and all(re.fullmatch(r"[0-9]{1,10}",x) for x in lines[0]),"unknown process uid")
    return tuple(map(int,lines[0]))

def uid_processes():
    count=0;found=[]
    with os.scandir("/proc") as entries:
        for e in entries:
            if not e.name.isdecimal():continue
            require(count<MAX_PROC,"process inventory bound");count+=1
            if int(e.name)==1:
                path="/proc/1/status"
            else:path=_pidpath(int(e.name),"status")
            try:raw=_read(path,16384)
            except FileNotFoundError:
                # A vanished entry is not an unknown surviving process.
                if os.path.exists("/proc/"+e.name):raise Refused("process identity uncertain") from None
                continue
            if UID in _uids(raw):found.append(int(e.name))
    return tuple(sorted(found))

def no_uid_processes():
    require(uid_processes()==(),"unexpected ordinary UID process")
    return True

def _task_ids(pid):
    out=[]
    with os.scandir("/proc/"+str(pid)+"/task") as entries:
        for e in entries:
            require(len(out)<MAX_TIDS and re.fullmatch(r"[1-9][0-9]{0,6}",e.name),"candidate task inventory bound")
            out.append(int(e.name))
    require(pid in out and len(out)==len(set(out)),"candidate task identity")
    return tuple(sorted(out))

def _thread_census(pid,expected_children):
    tids=_task_ids(pid)
    for tid in tids:
        base="/proc/"+str(pid)+"/task/"+str(tid)
        raw=_read(base+"/status",16384)
        privilege_status(raw)
        tgid=[x.split(":",1)[1].strip() for x in raw.splitlines() if x.startswith("Tgid:")]
        identity=[x.split(":",1)[1].strip() for x in raw.splitlines() if x.startswith("Pid:")]
        require(tgid==[str(pid)] and identity==[str(tid)],"candidate thread identity")
        children=_read(base+"/children",2048).split()
        require(children==([str(x) for x in expected_children] if tid==pid else []),"unknown candidate descendant")
    require(_task_ids(pid)==tids,"candidate task census changed")
    return tids

def all_tcp_rows(tcp,tcp6):
    out=[]
    for family,raw in ((4,tcp),(6,tcp6)):
        require(type(raw) is str and 0<len(raw)<=65536 and raw.endswith("\n"),"network metadata bound")
        lines=raw.splitlines()
        require(0<len(lines)<=512 and "local_address" in lines[0],"invalid network metadata")
        for line in lines[1:]:
            p=line.split()
            require(len(p)>=10 and all(re.fullmatch(r"[0-9A-Fa-f]+:[0-9A-Fa-f]{4}",x) for x in (p[1],p[2])) and
                    re.fullmatch(r"[0-9A-Fa-f]{2}",p[3]) and re.fullmatch(r"[0-9]{1,20}",p[9]),"invalid socket metadata")
            out.append((family,p[1].upper(),p[2].upper(),p[3].upper(),int(p[9])))
    return tuple(out)

def all_listener_rows(tcp,tcp6):
    rows=tuple((family,local,inode) for family,local,remote,state,inode in all_tcp_rows(tcp,tcp6) if state=="0A")
    require(all(x[2]>0 for x in rows),"invalid listening inode")
    return rows

def listener_rows(tcp,tcp6):
    return tuple(x for x in all_listener_rows(tcp,tcp6) if x[1].endswith(":"+PORT_HEX))

def port_unused(tcp,tcp6):
    return all(not local.endswith(":"+PORT_HEX) and not remote.endswith(":"+PORT_HEX)
               for _,local,remote,_,_ in all_tcp_rows(tcp,tcp6))

def _net():
    return _read("/proc/net/tcp",65536),_read("/proc/net/tcp6",65536)

def _listeners():return listener_rows(*_net())
def _port_unused():return port_unused(*_net())

def _fdinfo(pid,n):
    raw=_read("/proc/"+str(pid)+"/fdinfo/"+n,4096)
    flags=[x.split(":",1)[1].strip() for x in raw.splitlines() if x.startswith("flags:")]
    mnt=[x.split(":",1)[1].strip() for x in raw.splitlines() if x.startswith("mnt_id:")]
    require(len(flags)==1 and re.fullmatch(r"[0-7]{1,16}",flags[0]) and len(mnt)==1 and mnt[0].isdigit(),"unknown candidate fd flags")
    return int(flags[0],8),int(mnt[0])

def socket_scope(rows,sockets,inode):
    require(type(sockets) is set and inode in sockets,"candidate listener absent")
    own=[x for x in rows if x[4] in sockets]
    require({x[4] for x in own}==sockets and len(own)==len(sockets),"unknown candidate socket")
    listeners=[]
    for family,local,remote,state,ident in own:
        require(family==4 and local=="0100007F:"+PORT_HEX,"non-loopback candidate socket")
        if state=="0A":
            require(remote=="00000000:0000","unexpected listener peer")
            listeners.append(ident)
        else:
            require(remote.startswith("0100007F:") and not remote.endswith(":0000"),"unexpected candidate peer")
    require(listeners==[inode],"unexpected candidate listener")

def _socket_owned(pid,inode,tree):
    count=0;seen=0;sockets=set()
    root=tree.expected.plan.directory
    allowed_metadata={"/proc/stat","/proc/meminfo","/proc/loadavg","/proc/diskstats",
                      "/proc/net/dev","/proc/"+str(pid)+"/net/dev","/sys/block"}
    with os.scandir(_pidpath(pid,"fd")) as entries:
        for e in entries:
            require(seen<128 and e.name.isdecimal(),"candidate fd bound");seen+=1
            path=_pidpath(pid,"fd")+"/"+e.name
            target=os.readlink(path);st=os.stat(path)
            flags,mnt=_fdinfo(pid,e.name)
            require(not stat.S_ISBLK(st.st_mode),"candidate raw block descriptor")
            match=re.fullmatch(r"socket:\[([1-9][0-9]{0,19})\]",target)
            if match:
                require(stat.S_ISSOCK(st.st_mode),"socket metadata mismatch")
                sockets.add(int(match[1]))
                if target=="socket:["+str(inode)+"]":count+=1
            elif stat.S_ISCHR(st.st_mode):
                require(target=="/dev/null" and (os.major(st.st_rdev),os.minor(st.st_rdev))==(1,3),"unexpected char device")
            elif target in ("anon_inode:[eventpoll]","anon_inode:[eventfd]"):
                pass
            elif re.fullmatch(r"pipe:\[[1-9][0-9]{0,19}\]",target):
                require(stat.S_ISFIFO(st.st_mode),"unexpected pipe descriptor")
            elif stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode):
                if target==root or target.startswith(root+"/"):
                    require((os.major(st.st_dev),os.minor(st.st_dev))==tree.facts.root_device and
                            mnt==tree.facts.root_mount_id,"candidate owned fd mount mismatch")
                else:
                    require(target in allowed_metadata and flags&os.O_ACCMODE==os.O_RDONLY,
                            "candidate fd outside exact owned/metadata scope")
            else:require(False,"unknown candidate descriptor type")
    require(count==1,"candidate listener not exactly owned")
    socket_scope(all_tcp_rows(*_net()),sockets,inode)

def _pin_exe(pins,path):
    return next(f for f in pins.files if f.original==path)

def _pidfd(pid):
    require(hasattr(os,"pidfd_open") and hasattr(signal,"pidfd_send_signal"),"native pidfd unavailable")
    return os.pidfd_open(pid,0)

def _gone(fd,seconds=0):
    return bool(select.select([fd],[],[],seconds)[0])

SELFTEST_CODE="""import os,signal,time,sys
signal.signal(signal.SIGTERM,signal.SIG_IGN)
with open('/proc/self/stat','r',encoding='ascii') as f:s=f.read(4097)
if len(s)>4096:raise SystemExit(78)
tick=s[s.rfind(') ')+2:].split()[19]
os.write(int(sys.argv[1]),(str(os.getpid())+' '+tick+'\\n').encode('ascii'))
time.sleep(8)
"""

def watchdog_selftest(tree,pins):
    require(type(tree) is OwnedTree and type(pins) is NativePins and tree.pin is pins.pin,"native selftest binding")
    tree.verify();pins.verify();no_uid_processes()
    r=recipe(tree.expected)
    # Same setpriv chain as candidate; finite child8s cannot hang indefinitely.
    prefix=r.argv[:8]
    require(prefix[-1]=="--no-new-privs","setpriv recipe mismatch")
    read_fd,write_fd=os.pipe2(os.O_CLOEXEC)
    start=time.monotonic();proc=None;childfd=None
    try:
        argv=prefix+("/usr/bin/timeout","--kill-after=2s","1s","/usr/bin/python3","-I","-B","-S","-c",SELFTEST_CODE,str(write_fd))
        tree.selftest_active=True
        proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              cwd=r.directory,env=dict(r.environment),close_fds=True,pass_fds=(write_fd,),start_new_session=True)
        os.close(write_fd);write_fd=None
        require(bool(select.select([read_fd],[],[],1.5)[0]),"native selftest marker missing")
        marker=os.read(read_fd,128)
        m=re.fullmatch(rb"([1-9][0-9]{0,6}) ([1-9][0-9]{0,19})\n",marker)
        require(m is not None,"native selftest marker malformed")
        pid,tick=map(int,m.groups())
        childfd=_pidfd(pid)
        wrapper=_pin_exe(pins,"/usr/bin/timeout");py=_pin_exe(pins,"/usr/bin/python3")
        _exe(proc.pid,wrapper.device,wrapper.inode);_exe(pid,py.device,py.inode)
        st=_stat(pid)
        require(st.starttick==tick and st.parent==proc.pid and st.pgrp==proc.pid and st.session==proc.pid and
                _children(proc.pid)==(pid,),"native selftest child identity mismatch")
        privilege_status(_read(_pidpath(pid,"status"),16384))
        code=proc.wait(timeout=max(0.1,6-(time.monotonic()-start)))
        require(code in (124,137,-9) and 2.5<=time.monotonic()-start<=6 and _gone(childfd),"native hard-kill not proven")
        no_uid_processes()
        tree.selftest_active=False
        return True
    finally:
        if write_fd is not None:os.close(write_fd)
        os.close(read_fd)
        if childfd is not None:os.close(childfd)
        # No blind kill when proof fails. Host native watchdog stops/retains VM.
        # Finite selftest child has its own 8s bound; retain until host confirms.
        if proc is not None and proc.poll() is None:pass

def verify_loader(tree,pins):
    tree.verify();pins.verify();no_uid_processes()
    r=recipe(tree.expected)
    prefix=r.argv[:8]
    tree.selftest_active=True
    proc=subprocess.Popen(prefix+("/usr/bin/timeout","--kill-after=1s","2s",
                         "/lib64/ld-linux-x86-64.so.2","--verify",r.directory+"/mounvix-server"),
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         cwd=r.directory,env=dict(r.environment),close_fds=True,start_new_session=True)
    require(proc.wait(timeout=4)==0,"native dynamic loader verify failed")
    no_uid_processes()
    tree.selftest_active=False

class Candidate:
    """Fixed child process supervisor. No arbitrary commands or paths."""
    def __init__(self,tree,pins):
        require(type(tree) is OwnedTree and type(pins) is NativePins and tree.pin is pins.pin,"candidate binding")
        self.tree=tree;self.pins=pins;self.proc=None;self.pid=None;self.pidfd=None
        self.starttick=None;self.inode=None;self.started_at=None;self.stopped=False

    def start(self):
        require(self.proc is None and not self.tree.started,"duplicate candidate")
        self.tree.verify();self.pins.verify();no_uid_processes()
        require(_port_unused(),"ordinary port already occupied")
        require(watchdog_selftest(self.tree,self.pins),"native timeout selftest failed")
        verify_loader(self.tree,self.pins)
        self.tree.verify();self.pins.verify();no_uid_processes()
        require(_port_unused(),"ordinary port occupied after selftest")
        r=recipe(self.tree.expected)
        log=next(e for e in self.tree.entries if e.name=="app.log")
        logfd=os.open("app.log",os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.tree.root_fd)
        try:
            a=os.fstat(log.fd);b=_same_entry(self.tree.root_fd,"app.log",logfd)
            _same_mount(logfd,self.tree.facts)
            require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and b.st_size==0,"log pin changed")
            self.tree.mark_started()
            self.started_at=time.monotonic()
            self.proc=subprocess.Popen(r.argv,stdin=subprocess.DEVNULL,stdout=logfd,stderr=subprocess.STDOUT,
                        cwd=r.directory,env=dict(r.environment),close_fds=True,start_new_session=True)
        finally:os.close(logfd)
        # Native timeout process uses same PID as setpriv exec; wait bounded for
        # exact direct child executable and startup listener.
        deadline=self.started_at+6
        artifact=next(e for e in self.tree.entries if e.name=="mounvix-server")
        a=os.fstat(artifact.fd)
        wrapper=_pin_exe(self.pins,"/usr/bin/timeout")
        while time.monotonic()<deadline:
            require(self.proc.poll() is None,"candidate exited before admission")
            try:
                _exe(self.proc.pid,wrapper.device,wrapper.inode)
                children=_children(self.proc.pid)
            except (FileNotFoundError,Refused):
                if self.pid is not None or _listeners():raise
                time.sleep(0.05);continue
            require(len(children)<=1,"unexpected timeout children")
            if not children:
                time.sleep(0.05);continue
            pid=children[0]
            try:_exe(pid,a.st_dev,a.st_ino)
            except (FileNotFoundError,Refused):
                if self.pid is not None or _listeners():raise
                time.sleep(0.05);continue
            # Exact candidate exe observed. Never replace an admitted PID.
            st=_stat(pid)
            privilege_status(_read(_pidpath(pid,"status"),16384))
            require(st.parent==self.proc.pid and st.pgrp==self.proc.pid and st.session==self.proc.pid and st.nice==19,
                    "candidate parent/group mismatch")
            if self.pid is None:
                self.pid=pid;self.pidfd=_pidfd(pid);self.starttick=st.starttick
            else:
                require(pid==self.pid and st.starttick==self.starttick and not _gone(self.pidfd),"candidate replaced")
            rows=_listeners()
            if rows:
                require(len(rows)==1 and rows[0][:2]==(4,"0100007F:"+PORT_HEX),"non-loopback or extra listener")
                self.inode=rows[0][2]
                require(self.prove(),"candidate ownership mismatch")
                self.full_census()
                return self
            time.sleep(0.05)
        raise Refused("candidate admission deadline")

    def prove(self):
        require(self.proc is not None and self.proc.poll() is None and self.pidfd is not None and not _gone(self.pidfd),"candidate not live")
        require(self._identity(),"candidate identity mismatch")
        require(_listeners()==((4,"0100007F:"+PORT_HEX,self.inode),),"candidate listener changed")
        _socket_owned(self.pid,self.inode,self.tree)
        return True

    def _identity(self):
        artifact=next(e for e in self.tree.entries if e.name=="mounvix-server")
        a=os.fstat(artifact.fd);_exe(self.pid,a.st_dev,a.st_ino)
        wrapper=_pin_exe(self.pins,"/usr/bin/timeout");_exe(self.proc.pid,wrapper.device,wrapper.inode)
        privilege_status(_read(_pidpath(self.proc.pid,"status"),16384))
        st=_stat(self.pid)
        require(st.starttick==self.starttick and st.parent==self.proc.pid and
                st.pgrp==self.proc.pid and st.session==self.proc.pid and st.nice==19 and
                _children(self.proc.pid)==(self.pid,),"candidate identity changed")
        privilege_status(_read(_pidpath(self.pid,"status"),16384))
        return True

    def full_census(self):
        self.prove()
        require(uid_processes()==tuple(sorted((self.pid,self.proc.pid))),"unexpected ordinary UID process")
        _thread_census(self.pid,())
        _thread_census(self.proc.pid,(self.pid,))
        require(uid_processes()==tuple(sorted((self.pid,self.proc.pid))),"ordinary process census changed")
        self.prove()
        return True

    def snapshot(self):
        self.full_census()
        st=_stat(self.pid)
        out=dict(privilege_status(_read(_pidpath(self.pid,"status"),16384)))
        require(st.starttick==self.starttick,"candidate sample changed")
        out.update(user_ticks=st.user_ticks,system_ticks=st.system_ticks)
        self.prove()
        return out

    def graceful_stop(self):
        require(self.full_census(),"candidate identity before TERM")
        signal.pidfd_send_signal(self.pidfd,signal.SIGTERM,None,0)
        code=self.proc.wait(timeout=3)
        require(code==0 and _gone(self.pidfd) and _listeners()==(),"candidate graceful exit not proven")
        no_uid_processes()
        self.stopped=True
        return True

    def close(self):
        if self.pidfd is not None:os.close(self.pidfd);self.pidfd=None
        # Never kill unknown by process group or generic PID. Native timeout
        # 24+3 and host watchdog remain responsible if graceful path fails.
