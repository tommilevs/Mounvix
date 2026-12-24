"""Bounded fake-only scale: 128 TGIDs, 256 TIDs, ~2k FDs.

No actual /proc, filesystem targets, guest, privilege or network. The mocked
clock permits measuring total pure work; the separate real-clock run preserves
the exact 250ms gate and reports HOLD if it expires. Not a real guest benchmark.
"""
from contextlib import contextmanager
from dataclasses import replace
import json
import stat
import time
import unittest

from guest_observation_reader import Budget
from guest_task_census import TaskFD, TaskRow, scan_task_fds
from linux_observation import PidStamp, StatMeta
from prelaunch_census import analyze_prelaunch
from test_baseline_receipt import fixture, NOW
from test_census_fixture import synthetic_test_census
from test_linux_observation import statline,statusline,IDMAP


class ScaleIO:
    """Precomputed metadata byte fixtures; no actual file or target operations."""
    def __init__(self,spec):
        base=synthetic_test_census(spec,NOW).before.rows
        outer=base[0].context
        rows=list(base)
        counter=0
        for pid in range(100,226):
            leader=PidStamp(pid,1000+pid)
            tids=[pid,1000+pid]+([2000+pid] if pid in (100,101) else [])
            for tid in tids:
                s=PidStamp(tid,1000+tid)
                raw=statusline(tid,1000,1000).replace(f"Tgid:\t{tid}\n".encode(),f"Tgid:\t{pid}\n".encode())
                from linux_observation import parse_status
                ctx=replace(outer,status=parse_status(raw),parent_pid=1)
                fds=[]
                for n in range(7 if counter<40 else 8):
                    inode=50000+tid*16+n
                    m=StatMeta((0,29),inode,stat.S_IFREG|0o600,1000,1000,1,(0,0))
                    fds.append(TaskFD(n,f"/synthetic/{tid}/{n}".encode(),m,n%2,1))
                rows.append(TaskRow(leader,s,tuple(fds),ctx))
                counter+=1
        self.rows={(r.leader.pid,r.task.pid):r for r in rows}
        self.tasks={}
        for pid,tid in self.rows:
            self.tasks.setdefault(pid,[]).append(tid)
        self.pid_list=tuple(self.tasks)
        self.task_names={pid:tuple(str(t) for t in tids) for pid,tids in self.tasks.items()}
        self.fd_names={}
        self.fds={}
        self.data={}
        self.links={}
        for (pid,tid),r in self.rows.items():
            key=(pid,tid)
            c=r.context
            self.fd_names[key]=tuple(str(f.number) for f in r.fds)
            rawstat=statline(tid,r.task.start_ticks).replace(b") S 0 ",f") S {c.parent_pid} ".encode())
            rawstatus=statusline(tid,c.status.uid[0],c.status.gid[0]).replace(f"Tgid:\t{tid}\n".encode(),f"Tgid:\t{pid}\n".encode())
            self.data[key]={"stat":rawstat,"status":rawstatus,"uid_map":IDMAP,"gid_map":IDMAP,
                "cgroup":("0::"+c.cgroup+"\n").encode(),"mountinfo":c.mounts,"maps":b""}
            self.links[key]={k:f"{k}:[{n}]".encode() for k,n in zip(("mnt","net","pid","user"),c.namespaces)}
            for f in r.fds:
                name=str(f.number)
                self.fds[(pid,tid,name)]=f
                self.data[key]["fdinfo:"+name]=f"pos:\t0\nflags:\t{f.flags:o}\nmnt_id:\t{f.mount_id}\nino:\t{f.meta.inode}\n".encode()
        self.counts=(len(self.pid_list),len(self.rows),len(self.fds))

    @contextmanager
    def proc(self,b): yield ("proc",)
    @contextmanager
    def sub(self,parent,name,b): yield parent+(name,)
    def pids(self,proc,b): return self.pid_list
    def key(self,path):
        pid=int(path[1])
        return (pid,int(path[3]) if len(path)>3 else pid)
    def names(self,path,limit,b):
        if path[-1]=="task": return self.task_names[int(path[-2])]
        if path[-1]=="fd": return self.fd_names[self.key(path)]
        raise AssertionError(path)
    def read(self,path,name,limit,b):
        key="fdinfo:"+name if path[-1]=="fdinfo" else name
        return self.data[self.key(path)][key]
    def link(self,path,name,b):
        k=self.key(path)
        if path[-1]=="ns": return self.links[k][name]
        return self.fds[(*k,name)].target
    def stat(self,path,name,b):
        return self.fds[(*self.key(path),name)].meta


def run_full(spec,source):
    return scan_task_fds(source,spec.owner,None,Budget(lambda:NOW),full=True)


def timed(fn):
    w=time.perf_counter_ns(); c=time.process_time_ns()
    result=fn()
    return result,round((time.perf_counter_ns()-w)/1e6,3),round((time.process_time_ns()-c)/1e6,3)


class GateBudget(Budget):
    def __init__(self,clock):
        self.expired=False
        super().__init__(clock)
    def check(self):
        try: return super().check()
        except ValueError:
            self.expired=True
            raise


def measure():
    spec,_=fixture()
    source=ScaleIO(spec)
    c,sw,sc=timed(lambda:run_full(spec,source))
    summary,aw,ac=timed(lambda:analyze_prelaunch(spec,c))
    assert summary.pins==spec.pins
    assert (len(c.before.pids),len(c.before.rows),sum(len(r.fds) for r in c.before.rows))==source.counts
    w=time.perf_counter_ns(); cpu=time.process_time_ns()
    real=GateBudget(time.monotonic_ns)
    try:
        actual=scan_task_fds(source,spec.owner,None,real,full=True)
        status="COMPLETE"
        assert actual.before==actual.after
    except ValueError:
        if not real.expired: raise
        status="HOLD_250MS"
    result=dict(pids=source.counts[0],tids=source.counts[1],fds=source.counts[2],
        scan_wall_ms=sw,scan_cpu_ms=sc,analyze_wall_ms=aw,analyze_cpu_ms=ac,
        real_gate=status,real_gate_wall_ms=round((time.perf_counter_ns()-w)/1e6,3),
        real_gate_cpu_ms=round((time.process_time_ns()-cpu)/1e6,3))
    print(json.dumps(result,sort_keys=True),flush=True)
    return result


class Tests(unittest.TestCase):
    def test_mount_bytes_checked_once_per_census_not_reparsed_for_equal_rows(self):
        from unittest.mock import patch
        import guest_task_census as g
        spec,_=fixture()
        c=synthetic_test_census(spec,NOW)
        # Two distinct exact immutable mountinfo values, repeated in before/after.
        with patch.object(g,"parse_mountinfo",wraps=g.parse_mountinfo) as calls:
            self.assertEqual(c.checked(),c)
            self.assertEqual(calls.call_count,2)
        # Distinct malformed bytes must still be parsed/rejected, even after a
        # prior successful check of a different exact mountinfo value.
        row=c.after.rows[0]
        bad=replace(row,context=replace(row.context,mounts=b"not mountinfo\n"))
        with self.assertRaises(ValueError): replace(c,after=replace(c.after,rows=(bad,*c.after.rows[1:]))).checked()
    def test_exact_scale_complete_under_synthetic_clock(self):
        spec,_=fixture()
        source=ScaleIO(spec)
        self.assertEqual(source.counts,(128,256,1993))
        c=run_full(spec,source)
        self.assertEqual(c.before,c.after)
        self.assertEqual(analyze_prelaunch(spec,c).pins,spec.pins)


if __name__=="__main__":
    measure()
