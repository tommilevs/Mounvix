"""Source-only ordinary comparison plan. No live reader, mount, launch or seed ISO."""
from dataclasses import dataclass
import hashlib
import hmac
import json
from types import MappingProxyType
from bootstrap import (Manifest as BootstrapManifest, Receipt as BootstrapReceipt,
                       canonical, exact, require, integer, strict_pairs, invalid_constant,
                       NONCE, UUID, SHA, MAX_CAPTURE, MAX_RECEIPT, Refused, parse_receipt as parse_bootstrap)

PREFIX=b"MOUNVIX_R1_ORDINARY_RUNTIME_V1 "
STEM=PREFIX[:-1]
ARTIFACT_SHA="9391d5141f8d5b05901adfa6277f57414cae26fe0fa4925ba2f45419ae0ac6ac"
ARTIFACT_SIZE=20563309
SOURCE="7830cce"
GIB=1<<30
STEPS=("identity_and_loopback_before_block_metadata",
       "exact_host_attested_boot_fixture_and_optical_metadata",
       "private_boot_root_exec_and_no_nested_mounts",
       "pinned_readonly_optical_mount_and_exact_four_file_inventory",
       "copy_verify_binary_and_unmount_owned_optical",
       "loader_glibc_and_native_timeout_hard_kill_selftest",
       "history_absent_before_launch_port_unused",
       "exact_pid_exe_and_only_loopback_listener",
       "health_0_2_8_and_first_snapshot",
       "synthetic_admin_login_get200_post303",
       "stats200_disabled_no_history_selector",
       "diagnostics200_unavailable_current_null_checkpoint_unavailable",
       "history_absent_and_second_snapshot",
       "graceful_wait0_no_listener_children_history",
       "owned_tree_cleanup_and_identity_recheck")
WORKLOAD={"port":49283,"addr":"127.0.0.1:49283","version":"0.2.8",
          "gomaxprocs":1,"nice":19,"deadline_seconds":24,"kill_after_seconds":3,
          "health_limit":1024,"login_limit":16384,"stats_limit":262144,"diagnostic_limit":32768,
          "request_timeout_seconds":2,"steps":list(STEPS),
          "path_semantics":{"root":"empty-read-only","data":"private","plugin":"private","rclone":"private"},
          "config":{"lang":"en","feeds":{"enabled":False},"host_capacity_sampling_disabled":True,
                    "metrics_prometheus_enabled":False,"guarded_zip_enabled":False,
                    "guarded_rename_preview_enabled":False,"guarded_usage_map_enabled":False,
                    "guarded_metadata_search_enabled":False,"public_scheme":"http"}}
# Digest from stable private canonical bytes; callers never mutate the reference.
_WORKLOAD_BYTES=canonical(WORKLOAD)
WORKLOAD_SHA=hashlib.sha256(_WORKLOAD_BYTES).hexdigest()

@dataclass(frozen=True,slots=True)
class OrdinaryPlan:
    nonce:str
    dmi_uuid:str
    prior_boot_id:str
    bootstrap_receipt_sha256:str

    def checked(self):
        require(exact(self.nonce,NONCE) and exact(self.dmi_uuid,UUID) and
                exact(self.prior_boot_id,UUID) and exact(self.bootstrap_receipt_sha256,SHA),"invalid phase identity")
        return self

    @property
    def instance_id(self):
        return "mounvix-r1-plan-"+self.nonce+"-ordinary-7830-r1"

    @property
    def directory(self):
        return "/var/tmp/mounvix-r1-ordinary-"+self.nonce

    def fields(self):
        self.checked()
        return {"version":1,"phase":"ordinary-7830-r1","nonce":self.nonce,"dmi_uuid":self.dmi_uuid,
                "prior_boot_id":self.prior_boot_id,"bootstrap_receipt_sha256":self.bootstrap_receipt_sha256,
                "instance_id":self.instance_id,"artifact_sha256":ARTIFACT_SHA,"artifact_size":ARTIFACT_SIZE,
                "workload_sha256":WORKLOAD_SHA,"directory":self.directory,
                "adapter":"MISSING_HOLD","optical":{"label":"CIDATA","serial":"mvr1i-"+self.nonce[:12],
                    "readonly":True,"max_bytes":128<<20,"files":["meta-data","network-config","user-data","mounvix-server"]},
                "expected_disks":[{"role":r,"serial":"mvr1"+s+"-"+self.nonce[:12],"size":size}
                    for r,s,size in (("boot","b",8*GIB),("state","s",GIB),("content","c",GIB))]}

    @property
    def sha256(self):
        return hashlib.sha256(canonical(self.fields())).hexdigest()

def from_bootstrap(capture,bootstrap_manifest):
    """Requires an actual parsed BOOTSTRAP_ONLY marker, not a bare boot ID."""
    receipt=parse_bootstrap(capture,bootstrap_manifest)
    require(receipt.bootstrap_only,"first boot refused")
    return OrdinaryPlan(receipt.manifest.nonce,receipt.manifest.dmi_uuid,
                        receipt.boot_id,receipt.receipt_sha256).checked()

def generate(plan):
    """Returns inert declarative bytes only, deliberately no executable user-data."""
    require(type(plan) is OrdinaryPlan,"invalid plan")
    fields=plan.fields()
    cfg=json.loads(_WORKLOAD_BYTES)["config"]
    d=plan.directory
    cfg.update(port=49283,data_dir=d+"/data",roots=[{"name":"fixture","path":d+"/root","read_only":True}],
               plugin_dir=d+"/plugins",rclone_source_root=d+"/rclone-root")
    return MappingProxyType({"plan.json":canonical(fields)+b"\n","config.json":canonical(cfg)+b"\n",
                             "workload.json":_WORKLOAD_BYTES+b"\n"})

def parse_runtime(capture,plan,host_attestation_sha256):
    """Parse synthetic/actual-shaped observations only, never admission/authority.
    No live adapter exists: even a valid marker cannot establish execution.
    Independent host provenance/completed capture and future reviewed adapter required.
    """
    require(type(plan) is OrdinaryPlan and exact(host_attestation_sha256,SHA),"invalid host binding")
    plan.checked()
    require(type(capture) is bytes and 0<len(capture)<=MAX_CAPTURE and
            capture.endswith(b"\n") and capture.count(STEM)==1,"missing/duplicate/incomplete receipt")
    lines=[x for x in capture.split(b"\n") if STEM in x]
    require(len(lines)==1 and lines[0].startswith(PREFIX),"invalid serial framing")
    line=lines[0].removesuffix(b"\r")
    require(len(line)+1<=MAX_RECEIPT,"receipt too large")
    try:
        f=json.loads(line[len(PREFIX):].decode("ascii"),object_pairs_hook=strict_pairs,parse_constant=invalid_constant)
    except (UnicodeError,json.JSONDecodeError):
        raise Refused("invalid receipt JSON") from None
    keys={"version","phase","nonce","dmi_uuid","boot_id","prior_boot_id","instance_id","plan_sha256",
          "artifact_sha256","artifact_size","workload_sha256","host_attestation_sha256","authority","throughput",
          "status","exit_code","steps","candidate_pid","candidate_starttick","socket_inode","clk_tck",
          "elapsed_ms","memory_total_kib","memory_available_kib","online_cpus","before","after","receipt_sha256"}
    require(type(f) is dict and set(f)==keys,"unexpected runtime schema")
    require(type(f["version"]) is int and f["version"]==1 and f["phase"]=="ordinary-7830-r1" and
            f["nonce"]==plan.nonce and f["dmi_uuid"]==plan.dmi_uuid and
            exact(f["boot_id"],UUID) and f["boot_id"]!=plan.prior_boot_id and
            f["prior_boot_id"]==plan.prior_boot_id and f["instance_id"]==plan.instance_id and
            f["plan_sha256"]==plan.sha256 and f["artifact_sha256"]==ARTIFACT_SHA and
            type(f["artifact_size"]) is int and f["artifact_size"]==ARTIFACT_SIZE and
            f["workload_sha256"]==WORKLOAD_SHA and f["host_attestation_sha256"]==host_attestation_sha256 and
            f["authority"]=="unavailable" and f["throughput"]=="not_measured","runtime binding/claim mismatch")
    require(f["status"]=="ORDINARY_RUNTIME_ONLY" and type(f["exit_code"]) is int and f["exit_code"]==0 and
            f["steps"]==list(STEPS),"runtime incomplete")
    require(integer(f["candidate_pid"],2,1<<22) and integer(f["candidate_starttick"],1,1<<63) and
            integer(f["socket_inode"],1,1<<64) and integer(f["clk_tck"],1,10000) and
            integer(f["elapsed_ms"],1,24000) and integer(f["memory_total_kib"],1,1<<30) and
            integer(f["memory_available_kib"],0,f["memory_total_kib"]) and integer(f["online_cpus"],1,64),"invalid measurements")
    for x in (f["before"],f["after"]):
        require(type(x) is dict and set(x)=={"rss_kib","hwm_kib","threads","user_ticks","system_ticks"} and
                integer(x["rss_kib"],1,f["memory_total_kib"]) and integer(x["hwm_kib"],x["rss_kib"],f["memory_total_kib"]) and
                integer(x["threads"],1,1024) and integer(x["user_ticks"],0,1<<63) and
                integer(x["system_ticks"],0,1<<63),"invalid process snapshot")
    require(all(f["after"][k]>=f["before"][k] for k in ("hwm_kib","user_ticks","system_ticks")),"regressed counter")
    checksum=f.pop("receipt_sha256")
    expected=hashlib.sha256(PREFIX+canonical(f)).hexdigest()
    require(exact(checksum,SHA) and hmac.compare_digest(checksum,expected) and
            hmac.compare_digest(line,PREFIX+canonical(dict(f,receipt_sha256=expected))),"receipt digest/framing mismatch")
    return MappingProxyType({"parsed_observations":canonical(f),"receipt_sha256":checksum,
                             "admission":"MISSING_ADAPTER_HOLD"})
