"""Synthetic census fixtures only. Not a real receipt/authority producer."""
from guest_task_census import TaskFD, TaskContext, TaskRow, TaskInventory, MetadataCensus
from linux_observation import PidStamp, parse_status, INITIAL_ID_MAP
from guest_baseline_readonly import RawView
from prelaunch_census import PrelaunchCensusReceipt, PrelaunchCensusAuthority
from test_linux_observation import statusline


def _pin_target(spec,p):
    if p.role=="executable":
        return ("/run/mounvix-r1-lab/"+spec.nonce+"/mounvix-dedicated").encode()
    role,kind=p.role.split("-")
    v=spec.volumes[0 if role=="state" else 1].volume
    if kind=="raw": return v.raw_path.encode()
    if kind=="marker": return (v.path+"/.mounvix-volume-id").encode()
    return v.path.encode()


def synthetic_test_census(spec,now):
    owner=spec.owner
    outer=b"1 2 0:29 / / rw - ext4 /dev/vda rw\n"
    own=outer+b"3 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
    own+=b"4 1 0:56 / /dev rw,nosuid,noexec - tmpfs tmpfs rw\n"
    for p in spec.volumes:
        v=p.volume
        own+=f"{v.mount_id} 1 {v.device[0]}:{v.device[1]} / {v.path} ro,nosuid,nodev,noexec - ext4 {v.raw_path} ro\n".encode()
    e=spec.executable
    own+=f"{e.mount_id} 1 {e.device[0]}:{e.device[1]} /mounvix-dedicated /run/mounvix-r1-lab/{spec.nonce}/mounvix-dedicated ro,nosuid,nodev - tmpfs tmpfs ro\n".encode()
    x=PidStamp(1,1)
    r=PidStamp(owner.supervisor.pid,owner.supervisor.start_ticks)
    outerctx=TaskContext(parse_status(statusline(1)),0,(owner.outer_mount_ns,owner.outer_net_ns,owner.pid_ns,5000),
        INITIAL_ID_MAP,INITIAL_ID_MAP,"/init.scope",outer,())
    rootctx=TaskContext(parse_status(statusline(r.pid)),1,(owner.mount_ns,owner.net_ns,owner.pid_ns,5000),
        INITIAL_ID_MAP,INITIAL_ID_MAP,"/init.scope",own,())
    fds=tuple(TaskFD(p.fd.number,_pin_target(spec,p),p.fd.meta,p.flags,p.fd.mount_id)
              for p in sorted(spec.pins,key=lambda x:x.fd.number))
    rows=(TaskRow(x,x,(),outerctx),TaskRow(r,r,fds,rootctx))
    inv=TaskInventory((1,r.pid),rows,True)
    return MetadataCensus(owner,None,now,now,inv,inv).checked()


def synthetic_test_receipt(spec,final,witness,sequence,now):
    c=synthetic_test_census(spec,now)
    raws=tuple(RawView(v.raw,v.view.uuid_target,v.raw if v.view.uuid_target else None) for v in final.volumes)
    authority=PrelaunchCensusAuthority(witness.hold,witness.keeper,now,witness.valid_until_ns,*([True]*13))
    return PrelaunchCensusReceipt(spec,witness.hold,sequence,now,c,raws,raws,authority)
