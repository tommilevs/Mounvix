"""Ordinary guest fixed executor. No standalone entrypoint; seed builder separate.
Call only in separately approved exact disposable guest. No real files/fixture disks.
"""
import hashlib
import os
import re
import resource
import stat
import time
from bootstrap import canonical,require,Refused
from ordinary import ARTIFACT_SHA,ARTIFACT_SIZE
from ordinary_boot_gate import RootPin,BootExpectation,inspect_metadata,OrdinaryMetadataReader
from ordinary_owned_tree import OwnedTree,FLAGS,_same_mount,_same_entry,_no_file_cap,_read_exact
from ordinary_native_pins import NativePins
from ordinary_candidate import Candidate,_read,_listeners,no_uid_processes
from ordinary_cleanup import cleanup_after_exit
from ordinary_http import LoopbackHTTP,workload
from ordinary_workload_receipt import PREFIX,STEPS,expected_digest,INLINE_WORKLOAD_SHA

def _data(tree):
    return next(e.fd for e in tree.entries if e.name=="data" and e.directory)

def history_absent(tree):
    try:os.stat("host-capacity-rollup.json",dir_fd=_data(tree),follow_symlinks=False)
    except FileNotFoundError:return True
    return False

def password(tree):
    parent=_data(tree)
    fd=os.open("admin-bootstrap-password",FLAGS,dir_fd=parent)
    try:
        st=_same_entry(parent,"admin-bootstrap-password",fd);_same_mount(fd,tree.facts)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==20001 and st.st_gid==20001 and
                stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and st.st_size==44,"synthetic password file mismatch")
        _no_file_cap(fd)
        return _read_exact(fd,44)
    finally:os.close(fd)

def _log_ok(tree):
    log=next(e for e in tree.entries if e.name=="app.log")
    s=_same_entry(tree.root_fd,"app.log",log.fd);_same_mount(log.fd,tree.facts)
    require(0<s.st_size<=1<<20,"application log bound")
    raw=_read_exact(log.fd,s.st_size)
    require(b"mounvix-server 0.2.8 on 127.0.0.1:49283" in raw and b"shutdown requested:" in raw and
            not any(x in raw for x in (b"http server:",b"http shutdown:",b"app shutdown:")),"application shutdown log failed")

def _guest_resources():
    raw=_read("/proc/meminfo",16384)
    out={}
    for k in ("MemTotal","MemAvailable"):
        m=re.findall(r"^"+k+r":[ \t]+([0-9]{1,12})[ \t]+kB$",raw,re.MULTILINE)
        require(len(m)==1,"invalid memory metadata")
        out[k]=int(m[0])
    clk=os.sysconf("SC_CLK_TCK");cpus=os.sysconf("SC_NPROCESSORS_ONLN")
    require(0<out["MemTotal"]<=1<<30 and 0<=out["MemAvailable"]<=out["MemTotal"] and
            1<=clk<=10000 and 1<=cpus<=64,"invalid guest resource sample")
    return out["MemTotal"],out["MemAvailable"],clk,cpus

def _receipt(expected,facts,candidate,before,after,elapsed,lifetime,resources):
    p=expected.plan
    total,available,clk,cpus=resources
    f={"version":1,"status":"WORKLOAD_ONLY","exit_code":0,"nonce":p.nonce,"dmi_uuid":p.dmi_uuid,
       "boot_id":facts.boot_id,"prior_boot_id":p.prior_boot_id,"instance_id":p.instance_id,
       "expectation_sha256":expected_digest(expected),"artifact_sha256":ARTIFACT_SHA,"artifact_size":ARTIFACT_SIZE,
       "workload_sha256":INLINE_WORKLOAD_SHA,"host_attestation_sha256":expected.host_attestation_sha256,
       "root_mount_digest":facts.root_mount_digest,"block_digest":facts.block_digest,
       "guest_optical_serial":facts.guest_optical_serial,"empty_loop_count":len(facts.empty_loop_devices),
       "authority":"unavailable","throughput":"not_measured","steps":list(STEPS),
       "candidate_pid":candidate.pid,"candidate_starttick":candidate.starttick,"socket_inode":candidate.inode,
       "clk_tck":clk,"elapsed_ms":elapsed,"candidate_lifetime_ms":lifetime,"memory_total_kib":total,
       "memory_available_kib":available,"online_cpus":cpus,"before":before,"after":after}
    digest=hashlib.sha256(PREFIX+canonical(f)).hexdigest()
    line=PREFIX+canonical(dict(f,receipt_sha256=digest))+b"\n"
    require(len(line)<=4096,"receipt bound")
    return line

def _serial(line):
    fd=os.open("/dev/ttyS0",os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_NOCTTY|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        require(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev)==4 and os.minor(st.st_rdev)==64,"serial identity mismatch")
        require(os.write(fd,line)==len(line),"partial serial receipt")
    except BaseException:
        os.close(fd)
        raise
    # Final success boundary: all substantive workload/context FDs closed
    # before this function. Do not execute user code or Python finalizers after
    # accepted full marker. Kernel closes only this final serial descriptor.
    os._exit(0)

def _close_all(candidate,tree,pins):
    try:
        if candidate is not None:candidate.close()
    finally:
        try:tree.close()
        finally:pins.close()

def run(expected,payload):
    """Fixed actual workload entry. Any uncertainty returns HOLD via exception,
    no success marker. Host watchdog independently retains/stops exact VM.
    """
    require(type(expected) is BootExpectation,"invalid guest expectation")
    line=None
    with RootPin(expected) as pin:
        # Process-local limits only; identity gate already completed.
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        pins=NativePins(pin);tree=OwnedTree(pin);candidate=None
        try:
            pins.prepare()
            no_uid_processes()
            tree.prepare(payload)
            require(history_absent(tree),"capacity history preexists")
            # Artifact already written/readback. Bound application log/files.
            resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20))
            candidate=Candidate(tree,pins)
            candidate.start()
            samples=[]
            def snap():
                out=candidate.snapshot()
                samples.append(time.monotonic_ns())
                return out
            adapter=LoopbackHTTP(candidate.prove,snap,lambda:history_absent(tree))
            before,after=workload(adapter,lambda:password(tree))
            require(len(samples)==2 and samples[0]<samples[1],"snapshot interval invalid")
            elapsed=(samples[1]-samples[0]+999999)//1000000
            resources=_guest_resources()
            require(candidate.graceful_stop(),"candidate stop failed")
            lifetime=int((time.monotonic()-candidate.started_at)*1000)
            require(history_absent(tree),"capacity history after graceful exit")
            _log_ok(tree)
            require(cleanup_after_exit(tree,candidate),"owned cleanup failed")
            require(inspect_metadata(expected,OrdinaryMetadataReader())==pin.facts,"guest identity changed")
            line=_receipt(expected,pin.facts,candidate,before,after,elapsed,lifetime,resources)
            # Strict parser independently validates shape before serial emission.
            from ordinary_workload_receipt import parse_workload
            parse_workload(line,expected)
            # Do not publish until every finally and RootPin.__exit__ succeeds.
        except BaseException:
            # Only exact known prelaunch tree and no active selftest can clean.
            # Otherwise preserve evidence; native timeout+host watchdog own stop.
            if tree.root_fd is not None and not tree.started and not tree.selftest_active:
                no_uid_processes()
                tree.cleanup_before_launch()
            raise
        finally:
            _close_all(candidate,tree,pins)
    require(type(line) is bytes,"ordinary success receipt unavailable")
    _serial(line)
    return 0  # fake test emitter may return; actual serial success exits.
