"""Read-only diagnostic-only second ordinary phase. No application or raw IO.
Fixed sanitized stage/observation receipt; never a workload-success marker.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
from types import MappingProxyType
from bootstrap import canonical, exact, require, integer, strict_pairs, invalid_constant, NONCE,UUID,SHA,Refused,MAX_CAPTURE,MAX_RECEIPT
from ordinary import GIB
from ordinary_boot_gate import OrdinaryMetadataReader,RootFacts,RootPin,LOOP,_empty_loop,_read_optical
from ordinary_native_pins import NativePins,TOOL_PATHS,LOADER,LIBC,_glibc
import inventory as inv

HOLD_PREFIX=b"MOUNVIX_R1_INLINE_HOLD_V1 "
DIAG_PREFIX=b"MOUNVIX_R1_DIAGNOSTIC_ONLY_V1 "
STAGES=("loader_address","loader_boot","loader_source_manifest","loader_source_init","loader_expected_binding",
        "metadata_entries","metadata_loops","metadata_serials","metadata_block_identity","metadata_disk_set",
        "metadata_optical","metadata_fixture_state","metadata_partitions","metadata_cidata_label",
        "metadata_mountinfo","metadata_root","metadata_temp_scope","metadata_repeat",
        "root_path_root","root_path_var","root_path_tmp","root_temp_leaf","root_rewalk",
        "native_glibc","native_setpriv","native_timeout","native_nice","native_python","native_loader",
        "native_libc_file","native_recheck","descriptor_closure","diagnostic_complete",
        # Future ordinary-workload refusal stages; diagnostic-only never enters.
        "owned_tree_decode_prepare","history_before_launch","uid_preflight","native_timeout_selftest",
        "native_loader_verify","candidate_start","candidate_admission","http_health","metrics_before",
        "http_login_get","http_login_post","http_stats","http_diagnostics","history_before_stop",
        "metrics_after","guest_resources","graceful_stop","history_after_stop","shutdown_log",
        "owned_tree_cleanup","final_identity","receipt_shape","serial_success")
DIAG_STAGES=STAGES[:STAGES.index("diagnostic_complete")+1]
CATEGORIES=("refused","os_error","subprocess_timeout","memory_error","unicode_error","value_error","unknown")
COUNT_KEYS=("block_count","physical_count","partition_count","optical_count","loop_count","unknown_count",
            "serial_match_count","serial_missing_count","serial_invalid_count","serial_other_count",
            "vpd_match_count","vpd_missing_count","vpd_invalid_count","vpd_other_count","vpd_conflict_count",
            "fixture_mount_count","optical_mount_count","loop_mount_count","native_tools_verified")
BOOL_KEYS=("boot_size_match","state_size_match","content_size_match","optical_size_match","optical_ro",
           "optical_label_match","root_ext4_writable","root_on_boot","root_exec_enabled",
           "owned_path_absent","glibc_compatible","vpd_boot_exact","vpd_state_exact","vpd_content_exact","vpd_ambiguous")
ENUM_KEYS={"optical_serial":("observed_exact","unavailable","other")}

@dataclass(frozen=True,slots=True)
class DiagnosticExpectation:
    nonce:str
    dmi_uuid:str
    prior_success_boot_id:str
    prior_success_receipt_sha256:str
    failed_run_sha256:str
    failed_serial_sha256:str
    failed_boot_id:str|None
    host_attestation_sha256:str
    optical_bytes:int

    @property
    def instance_id(self):return "mounvix-r1-plan-"+self.nonce+"-diagnostic-ordinary-r2"
    @property
    def directory(self):return "/var/tmp/mounvix-r1-ordinary-"+self.nonce
    def checked(self):
        require(exact(self.nonce,NONCE) and exact(self.dmi_uuid,UUID) and exact(self.prior_success_boot_id,UUID) and
                all(exact(x,SHA) for x in (self.prior_success_receipt_sha256,self.failed_run_sha256,
                                          self.failed_serial_sha256,self.host_attestation_sha256)) and
                (self.failed_boot_id is None or (exact(self.failed_boot_id,UUID) and
                 self.failed_boot_id!=self.prior_success_boot_id)) and type(self.optical_bytes) is int and
                0<self.optical_bytes<=128<<20 and self.optical_bytes%512==0,"invalid diagnostic expectation")
        return self
    def fields(self):
        self.checked()
        return {"version":1,"scope":"diagnostic_only","nonce":self.nonce,"dmi_uuid":self.dmi_uuid,
                "instance_id":self.instance_id,"prior_success_boot_id":self.prior_success_boot_id,
                "prior_success_receipt_sha256":self.prior_success_receipt_sha256,"failed_run_sha256":self.failed_run_sha256,
                "failed_serial_sha256":self.failed_serial_sha256,"failed_boot_id":self.failed_boot_id,
                "host_attestation_sha256":self.host_attestation_sha256,"optical_bytes":self.optical_bytes}
    @property
    def sha256(self):return hashlib.sha256(canonical(self.fields())).hexdigest()

def category(exc):
    if isinstance(exc,subprocess.TimeoutExpired):return "subprocess_timeout"
    if isinstance(exc,MemoryError):return "memory_error"
    if isinstance(exc,UnicodeError):return "unicode_error"
    if isinstance(exc,(Refused,inv.Refused)):return "refused"
    if isinstance(exc,OSError):return "os_error"
    if isinstance(exc,ValueError):return "value_error"
    return "unknown"

class Trace:
    def __init__(self):
        self.stage="loader_address";self.safe_address=False;self.boot_id=None
        self.primary_stage=None;self.association="unavailable"
        self.observed={k:None for k in COUNT_KEYS+BOOL_KEYS+tuple(ENUM_KEYS)}
    def enter(self,stage):
        require(type(stage) is str and stage in STAGES,"unknown diagnostic stage")
        self.stage=stage

def _address(expected,reader,trace):
    trace.enter("loader_address")
    previous=trace.boot_id
    trace.safe_address=False
    trace.boot_id=None
    dmi=inv.line_text(reader.identity("dmi_uuid")).lower()
    vendor=inv.line_text(reader.identity("vendor"))
    iid=reader.identity("instance")
    require(dmi==expected.dmi_uuid and vendor=="QEMU" and
            iid in (expected.instance_id,expected.instance_id+"\n"),"diagnostic address mismatch")
    trace.safe_address=True
    trace.enter("loader_boot")
    boot=inv.line_text(reader.identity("boot_id")).lower()
    require(exact(boot,UUID) and boot not in (expected.prior_success_boot_id,expected.failed_boot_id) and
            reader.interfaces()==("lo",) and inv.decimal(reader.loopback_type(),772,772)==772,
            "diagnostic identity mismatch")
    if previous is not None:require(previous==boot,"diagnostic boot changed")
    trace.boot_id=boot
    return boot

def parse_vpd_pg80(raw):
    # QEMU SCSI direct-access page80, Linux cached binary sysfs attribute.
    # No SCSI command, raw node, disk I/O or arbitrary length.
    require(type(raw) is bytes and 4<len(raw)<=260 and raw[0]==0 and raw[1]==0x80 and
            int.from_bytes(raw[2:4],"big")==len(raw)-4,"malformed cached VPD")
    try:text=raw[4:].decode("ascii")
    except UnicodeError:raise Refused("malformed cached VPD") from None
    require(inv.serial(text),"malformed cached VPD serial")
    return text

class DiagnosticReader(OrdinaryMetadataReader):
    # Larger bounded name census ONLY to reveal ordinary's MAX_BLOCKS refusal.
    # No extra device fields are read if original exact count/type gate fails.
    def block_names(self):return self._list("/sys/class/block",64)
    def vpd_pg80(self,name):
        require(type(name) is str and re.fullmatch(r"sd[a-z]{1,3}",name),"not scoped whole SCSI disk")
        fd=None
        try:
            fd=os.open("/sys/class/block/"+name+"/device/vpd_pg80",
                       os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            require(stat.S_ISREG(os.fstat(fd).st_mode),"cached VPD type")
            out=bytearray()
            while len(out)<=260:
                b=os.read(fd,min(261-len(out),260))
                if not b:break
                out.extend(b)
            require(len(out)<=260,"cached VPD bound")
            return bytes(out)
        except FileNotFoundError:return None
        finally:
            if fd is not None:os.close(fd)

def _read_vpd_associated_block(reader,name,serial_value):
    # Diagnostic-only exact cached VPD association. Never call ordinary
    # read_block with substituted text metadata; the original strict text gate
    # remains failed and this association is not a storage authorization.
    require(type(name) is str and re.fullmatch(r"sd[a-z]{1,3}",name) and inv.serial(serial_value),
            "invalid cached VPD association")
    target,parent,part=inv.route_target(name,reader.block_link(name))
    require(parent is None and part is None and reader.block_field(name,"partition",optional=True) is None,
            "unexpected VPD-associated partition")
    dev=inv.device(reader.block_field(name,"dev"))
    size=inv.decimal(reader.block_field(name,"size"),1,1<<55)*512
    ro=inv.decimal(reader.block_field(name,"ro"),0,1)==1
    holders=inv.names(reader.holders(name),inv.MAX_HOLDERS,inv.re.compile(r"[A-Za-z0-9_.-]{1,64}"))
    return inv.Block(name,dev,None,None,size,ro,serial_value,holders,target)

def _inspect(expected,reader,trace):
    """Same strict ordinary metadata predicates; stage and fixed counts only."""
    try:boot_id=_address(expected,reader,trace)
    except BaseException:
        for key in trace.observed:trace.observed[key]=None
        trace.primary_stage=None;trace.association="unavailable"
        raise
    o=trace.observed
    for key in o:
        if key not in ("owned_path_absent","glibc_compatible","native_tools_verified"):o[key]=None
    trace.enter("metadata_entries")
    entries=reader.block_names()
    require(type(entries) is tuple and 0<len(entries)<=64 and len(set(entries))==len(entries) and
            all(type(n) is str for n in entries),"invalid block names")
    loops_names=[n for n in entries if LOOP.fullmatch(n)]
    physical=[n for n in entries if inv.WHOLE.fullmatch(n) and not n.startswith("sr")]
    optical_names=[n for n in entries if inv.WHOLE.fullmatch(n) and n.startswith("sr")]
    parts=[n for n in entries if inv.PART.fullmatch(n)]
    o.update(block_count=len(entries),physical_count=len(physical),partition_count=len(parts),
             optical_count=len(optical_names),loop_count=len(loops_names),
             unknown_count=len(entries)-len(physical)-len(optical_names)-len(parts)-len(loops_names))
    require(len(entries)<=inv.MAX_BLOCKS and o["unknown_count"]==0 and len(physical)==3 and len(optical_names)==1,
            "ordinary block inventory scope refused")
    trace.enter("metadata_loops")
    loops=tuple(_empty_loop(reader,n) for n in entries if LOOP.fullmatch(n))
    trace.enter("metadata_serials")
    prefix=expected.nonce[:12]
    wanted={"mvr1b-"+prefix:8*GIB,"mvr1s-"+prefix:GIB,"mvr1c-"+prefix:GIB}
    counts={"serial_match_count":0,"serial_missing_count":0,"serial_invalid_count":0,"serial_other_count":0}
    text_serials={}
    for n in physical:
        values=[]
        for f in ("serial","device/serial"):
            raw=reader.block_field(n,f,optional=True)
            if raw is not None:values.append(raw)
        if not values:counts["serial_missing_count"]+=1
        else:
            try:parsed=[inv.line_text(x,64) for x in values]
            except (Refused,inv.Refused):counts["serial_invalid_count"]+=1;continue
            if len(set(parsed))!=1 or not all(inv.serial(x) for x in parsed):counts["serial_invalid_count"]+=1
            else:
                text_serials[n]=parsed[0]
                if parsed[0] in wanted:counts["serial_match_count"]+=1
                else:counts["serial_other_count"]+=1
    o.update(counts)
    # Diagnostic-only additional evidence, never authority or an ordinary gate
    # fallback. Cached kernel VPD metadata is read only after exact guest and
    # strict known physical inventory count. Do not output actual other serials.
    vcounts={"vpd_match_count":0,"vpd_missing_count":0,"vpd_invalid_count":0,"vpd_other_count":0,"vpd_conflict_count":0}
    vpd=[];vpd_by_disk={}
    for n in physical:
        raw=reader.vpd_pg80(n) if n.startswith("sd") else None
        if raw is None:vcounts["vpd_missing_count"]+=1;continue
        try:value=parse_vpd_pg80(raw)
        except Refused:vcounts["vpd_invalid_count"]+=1;continue
        if n in text_serials and text_serials[n]!=value:vcounts["vpd_conflict_count"]+=1
        if value in wanted:
            vcounts["vpd_match_count"]+=1;vpd.append(value);vpd_by_disk[n]=value
        else:vcounts["vpd_other_count"]+=1
    o.update(vcounts)
    for role,short in (("boot","b"),("state","s"),("content","c")):
        o["vpd_"+role+"_exact"]=vpd.count("mvr1"+short+"-"+prefix)==1
    o["vpd_ambiguous"]=len(vpd)!=len(set(vpd)) or vcounts["vpd_conflict_count"]!=0
    if counts["serial_match_count"]!=3:
        # Keep primary ordinary HOLD. Only continue read-only metadata when
        # exact three distinct cached VPD roles resolve all physical disks and
        # any present text serial agrees; malformed/unknown/conflict refuses.
        require(counts["serial_invalid_count"]==counts["serial_other_count"]==0 and
                counts["serial_match_count"]+counts["serial_missing_count"]==3 and
                vcounts["vpd_match_count"]==3 and not o["vpd_ambiguous"] and
                set(vpd_by_disk)==set(physical) and set(vpd)==set(wanted),
                "ordinary physical serial metadata refused")
        trace.primary_stage="metadata_serials"
        trace.association="cached_vpd_observation_only"
    else:
        require(not o["vpd_ambiguous"],"conflicting cached serial metadata")
        require(trace.primary_stage is None,"text serial observation changed")
        trace.association="text_serial"
    trace.enter("metadata_block_identity")
    blocks=tuple(_read_optical(reader,n) if n.startswith("sr") else
                 (_read_vpd_associated_block(reader,n,vpd_by_disk[n]) if
                  trace.association=="cached_vpd_observation_only" and n in vpd_by_disk else inv.read_block(reader,n))
                 for n in entries if not LOOP.fullmatch(n))
    require(len({b.device for b in blocks}|{d for _,d in loops})==len(blocks)+len(loops) and
            len({b.target for b in blocks})==len(blocks),"duplicate block identity")
    trace.enter("metadata_disk_set")
    whole=[b for b in blocks if b.parent is None]
    media=[b for b in whole if b.name.startswith("sr")]
    byserial={b.serial:b for b in whole if not b.name.startswith("sr")}
    for role,short in (("boot","b"),("state","s"),("content","c")):
        serial="mvr1"+short+"-"+prefix
        o[role+"_size_match"]=serial in byserial and byserial[serial].size==wanted[serial]
    require(len(whole)==4 and len(media)==1 and set(byserial)==set(wanted) and
            all(byserial[s].size==size for s,size in wanted.items()),"unexpected disk set")
    boot=byserial["mvr1b-"+prefix];state=byserial["mvr1s-"+prefix];content=byserial["mvr1c-"+prefix];optical=media[0]
    trace.enter("metadata_optical")
    o.update(optical_size_match=optical.size==expected.optical_bytes,optical_ro=optical.ro,
             optical_serial="unavailable" if optical.serial is None else
                 ("observed_exact" if optical.serial=="mvr1i-"+prefix else "other"))
    require(o["optical_size_match"] and o["optical_serial"]!="other" and optical.ro and not optical.holders,"ordinary optical metadata refused")
    trace.enter("metadata_fixture_state")
    require(not boot.name.startswith("sr") and not boot.ro and not boot.holders and
            all(not b.name.startswith("sr") and not b.ro and not b.holders for b in (state,content)),
            "ordinary fixture state refused")
    trace.enter("metadata_partitions")
    children=[b for b in blocks if b.parent is not None]
    require(all(p.parent==boot.name and p.target.startswith(boot.target+"/") and not p.ro and not p.holders for p in children),"ordinary partition scope refused")
    trace.enter("metadata_cidata_label")
    label=reader.cidata_link()
    o["optical_label_match"]=type(label) is str and 0<len(label)<=256 and inv.posixpath.normpath(inv.posixpath.join("/dev/disk/by-label",label))=="/dev/"+optical.name
    require(o["optical_label_match"],"ordinary optical label refused")
    trace.enter("metadata_mountinfo")
    raw=reader.mountinfo();mounts=inv.parse_mounts(raw)
    root=next((m for m in mounts if m.point=="/"),None)
    trace.enter("metadata_root")
    o["root_ext4_writable"]=root is not None and root.fs=="ext4" and root.root=="/" and not root.ro and not root.super_ro
    o["root_on_boot"]=root is not None and root.device in {boot.device,*[p.device for p in children]}
    require(o["root_ext4_writable"] and o["root_on_boot"],"ordinary root mount refused")
    rootline=[line.split(" ") for line in raw.splitlines() if line.split(" ")[0]==str(root.mount_id)]
    require(len(rootline)==1,"unknown root mount record")
    f=rootline[0];sep=f.index("-")
    o["root_exec_enabled"]="noexec" not in set(f[5].split(","))|set(f[sep+3].split(","))
    require(o["root_exec_enabled"],"ordinary root noexec")
    trace.enter("metadata_temp_scope")
    loop_ids={d for _,d in loops};fixtures={state.device,content.device}
    o.update(fixture_mount_count=sum(m.device in fixtures for m in mounts),
             optical_mount_count=sum(m.device==optical.device for m in mounts),
             loop_mount_count=sum(m.device in loop_ids for m in mounts))
    forbidden=fixtures|loop_ids|{optical.device};d=expected.directory
    require(all(m.device not in forbidden and (m.point=="/" or not
                (d==m.point or d.startswith(m.point+"/") or m.point.startswith(d+"/"))) for m in mounts),
            "ordinary temporary/fixture mount scope refused")
    bd=hashlib.sha256(canonical({"blocks":[{"name":b.name,"dev":b.device,"parent":b.parent,"partition":b.partition,
                            "size":b.size,"ro":b.ro,"serial":b.serial,"holders":b.holders,"target":b.target}
                          for b in blocks],"empty_loops":loops})).hexdigest()
    return RootFacts(boot_id,boot.device,root.device,root.mount_id,hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                     bd,expected.host_attestation_sha256,o["optical_serial"],loops)

def probe_metadata(expected,reader,trace):
    require(type(expected) is DiagnosticExpectation and type(trace) is Trace,"invalid diagnostic probe")
    expected.checked()
    a=_inspect(expected,reader,trace);first=dict(trace.observed)
    b=_inspect(expected,reader,trace)
    trace.enter("metadata_repeat")
    require(a==b and first==trace.observed,"diagnostic metadata changed")
    return a

def _receipt(expected,trace,exc=None):
    if not trace.safe_address:return None
    held=exc is not None or trace.primary_stage is not None
    status="HOLD" if held else "DIAGNOSTIC_ONLY"
    prefix=HOLD_PREFIX if held else DIAG_PREFIX
    require(exc is not None or (trace.stage=="diagnostic_complete" and trace.boot_id is not None),"diagnostic completion not proven")
    fields={"version":1,"status":status,"exit_code":78 if held else 0,
            "expectation_sha256":expected.sha256,"nonce":expected.nonce,"dmi_uuid":expected.dmi_uuid,
            "instance_id":expected.instance_id,"prior_success_boot_id":expected.prior_success_boot_id,
            "prior_success_receipt_sha256":expected.prior_success_receipt_sha256,"failed_run_sha256":expected.failed_run_sha256,
            "failed_serial_sha256":expected.failed_serial_sha256,"failed_boot_id":expected.failed_boot_id,
            "host_attestation_sha256":expected.host_attestation_sha256,"identity":"verified" if trace.boot_id else "unavailable",
            "observed_boot_id":trace.boot_id,"stage":trace.primary_stage or trace.stage,
            "category":"refused" if trace.primary_stage else (category(exc) if exc is not None else None),
            "association":trace.association,"observation_stage":trace.stage if trace.primary_stage else None,
            "observation_category":category(exc) if trace.primary_stage and exc is not None else None,
            "observed":trace.observed,"workload":"not_performed","authority":"unavailable"}
    checksum=hashlib.sha256(prefix+canonical(fields)).hexdigest()
    line=prefix+canonical(dict(fields,receipt_sha256=checksum))+b"\n"
    require(len(line)<=MAX_RECEIPT,"diagnostic receipt bound")
    return line

def parse_diagnostic(capture,expected):
    require(type(expected) is DiagnosticExpectation,"invalid diagnostic expectation");expected.checked()
    stems=(HOLD_PREFIX[:-1],DIAG_PREFIX[:-1])
    require(type(capture) is bytes and 0<len(capture)<=MAX_CAPTURE and capture.endswith(b"\n") and
            sum(capture.count(s) for s in stems)==1 and b"MOUNVIX_R1_INLINE_WORKLOAD" not in capture,
            "missing/duplicate/non-diagnostic capture")
    lines=[x for x in capture.split(b"\n") if any(s in x for s in stems)]
    require(len(lines)==1,"invalid diagnostic framing")
    line=lines[0].removesuffix(b"\r");prefix=next((p for p in (HOLD_PREFIX,DIAG_PREFIX) if line.startswith(p)),None)
    require(prefix is not None and len(line)+1<=MAX_RECEIPT,"invalid diagnostic prefix")
    try:f=json.loads(line[len(prefix):].decode("ascii"),object_pairs_hook=strict_pairs,parse_constant=invalid_constant)
    except (UnicodeError,json.JSONDecodeError):raise Refused("invalid diagnostic JSON") from None
    keys={"version","status","exit_code","expectation_sha256","nonce","dmi_uuid","instance_id","prior_success_boot_id",
          "prior_success_receipt_sha256","failed_run_sha256","failed_serial_sha256","failed_boot_id","host_attestation_sha256",
          "identity","observed_boot_id","stage","category","association","observation_stage","observation_category",
          "observed","workload","authority","receipt_sha256"}
    require(type(f) is dict and set(f)==keys and type(f["version"]) is int and f["version"]==1 and
            f["expectation_sha256"]==expected.sha256 and f["workload"]=="not_performed" and f["authority"]=="unavailable" and
            all(f[k]==expected.fields()[k] for k in ("nonce","dmi_uuid","instance_id","prior_success_boot_id",
                "prior_success_receipt_sha256","failed_run_sha256","failed_serial_sha256","failed_boot_id","host_attestation_sha256")),
            "diagnostic identity mismatch")
    require((f["identity"]=="verified" and exact(f["observed_boot_id"],UUID) and
             f["observed_boot_id"] not in (expected.prior_success_boot_id,expected.failed_boot_id)) or
            (f["identity"]=="unavailable" and f["observed_boot_id"] is None),"diagnostic observed identity mismatch")
    require(type(f["exit_code"]) is int and f["stage"] in DIAG_STAGES and
            f["association"] in ("unavailable","text_serial","cached_vpd_observation_only"),"invalid diagnostic stage")
    if f["association"]=="cached_vpd_observation_only":
        require(f["status"]=="HOLD" and f["stage"]=="metadata_serials" and f["category"]=="refused" and
                f["observation_stage"] in DIAG_STAGES and f["observation_category"] in (*CATEGORIES,None) and
                (f["observation_category"] is not None or f["observation_stage"]=="diagnostic_complete"),
                "invalid VPD observation-only HOLD")
    else:
        require(f["observation_stage"] is None and f["observation_category"] is None,"unexpected downstream observation")
    if prefix==HOLD_PREFIX:
        require(f["status"]=="HOLD" and f["exit_code"]==78 and f["category"] in CATEGORIES and
                f["stage"]!="diagnostic_complete","invalid HOLD")
    else:
        require(f["status"]=="DIAGNOSTIC_ONLY" and f["exit_code"]==0 and f["category"] is None and
                f["stage"]=="diagnostic_complete" and f["identity"]=="verified" and
                f["association"]=="text_serial","invalid diagnostic completion")
    o=f["observed"]
    require(type(o) is dict and set(o)==set(COUNT_KEYS+BOOL_KEYS+tuple(ENUM_KEYS)) and
            all(o[k] is None or integer(o[k],0,512 if k.endswith("mount_count") else 64) for k in COUNT_KEYS) and
            all(o[k] is None or type(o[k]) is bool for k in BOOL_KEYS) and
            all(o[k] is None or o[k] in ENUM_KEYS[k] for k in ENUM_KEYS),"invalid diagnostic observations")
    if f["identity"]=="unavailable":require(all(v is None for v in o.values()),"unverified diagnostic observations")
    if prefix==DIAG_PREFIX or (f["association"]=="cached_vpd_observation_only" and
                               f["observation_stage"]=="diagnostic_complete"):
        via=f["association"]=="cached_vpd_observation_only"
        require(all(o[k] is True for k in BOOL_KEYS if not k.startswith("vpd_")) and
                o["physical_count"]==3 and o["optical_count"]==1 and o["unknown_count"]==0 and
                integer(o["serial_match_count"],0,3) and integer(o["serial_missing_count"],0,3) and
                o["serial_match_count"]+o["serial_missing_count"]==3 and
                (o["serial_missing_count"]>0 if via else o["serial_match_count"]==3) and
                o["serial_invalid_count"]==0 and o["serial_other_count"]==0 and
                o["fixture_mount_count"]==o["optical_mount_count"]==o["loop_mount_count"]==0 and
                o["native_tools_verified"]==6 and all(type(o[k]) is bool for k in BOOL_KEYS if k.startswith("vpd_")) and
                o["vpd_ambiguous"] is False and all(integer(o[k],0,3) for k in
                    ("vpd_match_count","vpd_missing_count","vpd_invalid_count","vpd_other_count","vpd_conflict_count")) and
                sum(o[k] for k in ("vpd_match_count","vpd_missing_count","vpd_invalid_count","vpd_other_count"))==3 and
                (not via or (o["vpd_match_count"]==3 and all(o[k] is True for k in
                    ("vpd_boot_exact","vpd_state_exact","vpd_content_exact")))) and
                o["optical_serial"] in ("observed_exact","unavailable") and
                integer(o["partition_count"],0,12) and integer(o["loop_count"],0,12) and
                o["block_count"]==4+o["partition_count"]+o["loop_count"]<=inv.MAX_BLOCKS,
                "incomplete diagnostic gate observations")
    checksum=f.pop("receipt_sha256");wanted=hashlib.sha256(prefix+canonical(f)).hexdigest()
    require(exact(checksum,SHA) and hmac.compare_digest(checksum,wanted) and
            hmac.compare_digest(line,prefix+canonical(dict(f,receipt_sha256=wanted))),"diagnostic digest mismatch")
    return MappingProxyType({"status":f["status"],"observations":canonical(f),"receipt_sha256":checksum,
                             "acceptance":"requires_independent_host_verification_no_workload"})

def run_live(expected):
    """Future exact owned diagnostic guest only. Read-only metadata; tty receipt.
    No mkdir, chmod, artifact, mount, process launch, raw block or app path open.
    """
    trace=Trace();reader=None;pin=None;pins=None;failure=None
    try:
        require(os.geteuid()==0 and os.getegid()==0,"diagnostic root identity unavailable")
        reader=DiagnosticReader()
        facts=probe_metadata(expected,reader,trace)
        pin=RootPin(expected);pin.facts=facts
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        trace.enter("root_path_root")
        pin.fds.append(os.open("/",flags));pin._checked_dir(pin.fds[-1],facts)
        for name,stage in (("var","root_path_var"),("tmp","root_path_tmp")):
            trace.enter(stage)
            pin.fds.append(os.open(name,flags,dir_fd=pin.fds[-1]));pin._checked_dir(pin.fds[-1],facts,sticky=name=="tmp")
        trace.enter("root_temp_leaf")
        leaf=expected.directory.rsplit("/",1)[1]
        try:os.stat(leaf,dir_fd=pin.fds[-1],follow_symlinks=False)
        except FileNotFoundError:trace.observed["owned_path_absent"]=True
        else:trace.observed["owned_path_absent"]=False;require(False,"ordinary temp path already exists")
        trace.enter("root_rewalk");pin.rewalk()
        trace.enter("native_glibc");pins=NativePins(pin);pins.glibc=_glibc(os.confstr("CS_GNU_LIBC_VERSION"))
        trace.observed["glibc_compatible"]=True
        for path,stage in zip(TOOL_PATHS+(LOADER,LIBC),("native_setpriv","native_timeout","native_nice","native_python","native_loader","native_libc_file")):
            trace.enter(stage);pins.files.append(pins._open(path))
            trace.observed["native_tools_verified"]=len(pins.files)
        trace.enter("native_recheck");pins.verify()
        final=_inspect(expected,reader,trace)
        trace.enter("metadata_repeat")
        require(final==facts,"diagnostic topology changed after read-only preflight")
    except BaseException as e:failure=e
    finally:
        if failure is None:trace.enter("descriptor_closure")
        try:
            if pins is not None:pins.close()
        except BaseException as e:
            if failure is None:failure=e
        finally:
            try:
                if pin is not None:pin.__exit__(None,None,None)
            except BaseException as e:
                if failure is None:failure=e
    if failure is None:trace.enter("diagnostic_complete")
    line=_receipt(expected,trace,failure)
    if line is None:return 78
    parse_diagnostic(line,expected)
    code=78 if failure is not None or trace.primary_stage is not None else 0
    _emit(line,code)
    return code  # fake emitter only; actual emitter exits after full write.

def _emit(line,code):
    require(code in (0,78),"invalid diagnostic serial exit")
    fd=os.open("/dev/ttyS0",os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_NOCTTY|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        require(stat.S_ISCHR(s.st_mode) and (os.major(s.st_rdev),os.minor(s.st_rdev))==(4,64),"diagnostic serial identity")
        require(os.write(fd,line)==len(line),"partial diagnostic marker")
    except BaseException:
        os.close(fd);raise
    os._exit(code)
