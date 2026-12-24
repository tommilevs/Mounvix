"""Typed fixed ordinary process/cleanup recipe. No executor, no signal or write."""
from dataclasses import dataclass
import re
import stat
from types import MappingProxyType
from bootstrap import require,integer,canonical
from ordinary_boot_gate import BootExpectation,RootFacts

UID=GID=20001
MAX_ENTRIES=128
MAX_DEPTH=8
COMPONENT=re.compile(r"[A-Za-z0-9._-]{1,128}",re.ASCII)
DIRS=("data","root","plugins","rclone-root","home","xdg","empty-bin")
TOOLS=("/usr/bin/setpriv","/usr/bin/timeout","/usr/bin/nice","/lib64/ld-linux-x86-64.so.2")
TOP=frozenset(DIRS+("mounvix-server","config.json","owner.marker","app.log"))

@dataclass(frozen=True,slots=True)
class Recipe:
    directory:str
    argv:tuple
    environment:tuple
    files:tuple
    directories:tuple
    deadline_seconds:int=24
    kill_after_seconds:int=3
    adapter:str="MISSING_HOLD"

def recipe(expected):
    require(type(expected) is BootExpectation,"invalid runtime expectation")
    expected.checked()
    d=expected.plan.directory
    # Fixed native process group timeout; no --foreground. setpriv must be
    # verified actual guest util-linux with these supported options first.
    argv=("/usr/bin/setpriv","--reuid=20001","--regid=20001","--clear-groups",
          "--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","--no-new-privs",
          "/usr/bin/timeout","--kill-after=3s","24s","/usr/bin/nice","-n","19",
          d+"/mounvix-server","-config",d+"/config.json","-addr","127.0.0.1:49283")
    env=(("PATH",d+"/empty-bin"),("HOME",d+"/home"),("XDG_CONFIG_HOME",d+"/xdg"),
         ("XDG_CACHE_HOME",d+"/xdg"),("LC_ALL","C"),("TZ","UTC"),("GOMAXPROCS","1"))
    files=(("mounvix-server",0,20001,0o550),("config.json",0,20001,0o440),
           ("owner.marker",0,0,0o600),("app.log",0,0,0o600))
    dirs=(("",0,20001,0o710),("root",0,20001,0o550),("empty-bin",0,20001,0o550),
          *((n,UID,GID,0o700) for n in ("data","plugins","rclone-root","home","xdg")))
    return Recipe(d,argv,env,files,dirs)

def privilege_status(raw):
    """Pure parser of actual candidate status sample, not a privilege proof alone."""
    require(type(raw) is str and 0<len(raw)<=16384 and raw.endswith("\n"),"invalid status metadata")
    wanted={"Uid","Gid","Groups","CapInh","CapPrm","CapEff","CapBnd","CapAmb","NoNewPrivs",
            "VmRSS","VmHWM","Threads"}
    found={}
    for line in raw.splitlines():
        k,sep,v=line.partition(":")
        if k in wanted:
            require(sep and k not in found,"duplicate process status")
            found[k]=v.split()
    require(set(found)==wanted and found["Uid"]==["20001"]*4 and found["Gid"]==["20001"]*4 and
            found["Groups"]==[] and all(found[k]==["0000000000000000"] for k in
            ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")) and found["NoNewPrivs"]==["1"],
            "candidate privilege mismatch")
    out={}
    for k in ("VmRSS","VmHWM"):
        v=found[k]
        require(len(v)==2 and re.fullmatch(r"[1-9][0-9]{0,9}",v[0]) and v[1]=="kB","invalid RSS metadata")
        out[k]=int(v[0])
    t=found["Threads"]
    require(len(t)==1 and re.fullmatch(r"[1-9][0-9]{0,3}",t[0]) and 1<=int(t[0])<=1024 and
            out["VmHWM"]>=out["VmRSS"],"invalid process metrics")
    return MappingProxyType({"rss_kib":out["VmRSS"],"hwm_kib":out["VmHWM"],"threads":int(t[0])})

@dataclass(frozen=True,slots=True)
class Entry:
    path:tuple
    kind:str
    uid:int
    gid:int
    mode:int
    links:int
    device:tuple
    mount_id:int
    inode:int

def cleanup_order(facts,entries):
    """Pure bounded census validator. Caller must independently prove zero owned
    processes, no listener, no other writers, and pin/revalidate each entry before
    unlink/rmdir. Unknown tree means HOLD; no executable delete engine here.
    """
    require(type(facts) is RootFacts and type(entries) is tuple and 1<=len(entries)<=MAX_ENTRIES,"invalid census")
    bypath={}
    inode=set()
    for e in entries:
        require(type(e) is Entry and type(e.path) is tuple and len(e.path)<=MAX_DEPTH and
                all(type(c) is str and c not in (".","..") and COMPONENT.fullmatch(c) for c in e.path) and
                (not e.path or e.path[0] in TOP) and e.path not in bypath and
                e.kind in ("file","directory") and e.uid in (0,UID) and e.gid in (0,GID) and
                integer(e.mode,0,0o777) and not e.mode&0o002 and e.device==facts.root_device and
                e.mount_id==facts.root_mount_id and integer(e.inode,1,1<<64) and e.inode not in inode and
                integer(e.links,1,MAX_ENTRIES+2) and (e.kind!="file" or e.links==1),
                "unknown or unsafe owned-tree entry")
        bypath[e.path]=e;inode.add(e.inode)
    require(() in bypath and bypath[()].kind=="directory" and bypath[()].uid==0 and
            bypath[()].gid==GID and bypath[()].mode==0o710,"owned root mismatch")
    for path,e in bypath.items():
        if path:
            require(path[:-1] in bypath and bypath[path[:-1]].kind=="directory","incomplete owned tree")
        if e.kind=="directory":
            children=sum(1 for p,x in bypath.items() if p and p[:-1]==path and x.kind=="directory")
            require(e.links==2+children,"incomplete directory census")
    return tuple(sorted(entries,key=lambda e:(-len(e.path),e.path)))
