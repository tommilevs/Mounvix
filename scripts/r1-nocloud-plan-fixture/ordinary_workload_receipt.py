"""Strict inline ordinary result parser; observations, not authority or admission."""
import hashlib
import hmac
import json
from types import MappingProxyType
from bootstrap import canonical, exact, require, integer, strict_pairs, invalid_constant, UUID,SHA,Refused,MAX_CAPTURE,MAX_RECEIPT
from ordinary import ARTIFACT_SHA,ARTIFACT_SIZE,_WORKLOAD_BYTES
from ordinary_boot_gate import BootExpectation

PREFIX=b"MOUNVIX_R1_INLINE_WORKLOAD_V1 "
STEM=b"MOUNVIX_R1_INLINE_WORKLOAD"
STEPS=("identity_before_metadata","exact_boot_root_disk_and_private_temp",
       "inline_decode_exact_sha_size","loader_glibc_and_timeout_hard_kill",
       "unprivileged_uid_gid20001_nnp_no_groups_caps",
       "history_absent_before_launch_port_unused","exact_pid_exe_only_loopback_listener",
       "sampled_tids_uid_caps_nnp_no_unknown_children","sampled_candidate_fds_no_raw_block_and_loopback_tcp",
       "health_0_2_8_and_first_snapshot","synthetic_admin_login_get200_post303",
       "stats200_disabled_no_history_selector","diagnostics200_unavailable_current_null_checkpoint_unavailable",
       "history_absent_and_second_snapshot","graceful_wait0_no_listener_children_history",
       "owned_tree_cleanup_and_identity_recheck")

# Distinct digest: reuse only previous router config/request semantics, not
# previous transport's optical mount steps or proof assertions.
_inline_semantics=json.loads(_WORKLOAD_BYTES)
_inline_semantics["steps"]=list(STEPS)
_inline_semantics["uid_gid"]=20001
_inline_semantics["transport"]="nocloud-inline-gzip-base64-v1"
INLINE_WORKLOAD_SHA=hashlib.sha256(canonical(_inline_semantics)).hexdigest()

def expected_digest(expectation):
    require(type(expectation) is BootExpectation,"invalid expectation")
    expectation.checked()
    return hashlib.sha256(canonical({"version":1,"transport":"nocloud-inline-gzip-base64-v1",
          "plan_sha256":expectation.plan.sha256,"host_attestation_sha256":expectation.host_attestation_sha256,
          "optical_bytes":expectation.optical_bytes,"workload_sha256":INLINE_WORKLOAD_SHA,"steps":list(STEPS)})).hexdigest()

def parse_workload(capture,expectation):
    """External completed serial capture/host checks required; no live adapter yet."""
    digest=expected_digest(expectation)
    p=expectation.plan
    require(type(capture) is bytes and 0<len(capture)<=MAX_CAPTURE and
            capture.endswith(b"\n") and capture.count(STEM)==1,"invalid or incomplete serial capture")
    lines=[x for x in capture.split(b"\n") if STEM in x]
    require(len(lines)==1 and lines[0].startswith(PREFIX),"invalid serial framing")
    line=lines[0].removesuffix(b"\r")
    require(len(line)+1<=MAX_RECEIPT,"receipt too large")
    try:
        f=json.loads(line[len(PREFIX):].decode("ascii"),object_pairs_hook=strict_pairs,parse_constant=invalid_constant)
    except (UnicodeError,json.JSONDecodeError):
        raise Refused("receipt JSON invalid") from None
    keys={"version","status","exit_code","nonce","dmi_uuid","boot_id","prior_boot_id","instance_id","expectation_sha256",
          "artifact_sha256","artifact_size","workload_sha256","host_attestation_sha256","root_mount_digest","block_digest","guest_optical_serial","empty_loop_count",
          "authority","throughput","steps","candidate_pid","candidate_starttick","socket_inode","clk_tck","elapsed_ms","candidate_lifetime_ms",
          "memory_total_kib","memory_available_kib","online_cpus","before","after","receipt_sha256"}
    require(type(f) is dict and set(f)==keys and type(f["version"]) is int and f["version"]==1 and
            f["status"]=="WORKLOAD_ONLY" and type(f["exit_code"]) is int and f["exit_code"]==0 and
            f["nonce"]==p.nonce and f["dmi_uuid"]==p.dmi_uuid and exact(f["boot_id"],UUID) and
            f["boot_id"]!=p.prior_boot_id and f["prior_boot_id"]==p.prior_boot_id and f["instance_id"]==p.instance_id and
            f["expectation_sha256"]==digest and f["artifact_sha256"]==ARTIFACT_SHA and
            type(f["artifact_size"]) is int and f["artifact_size"]==ARTIFACT_SIZE and f["workload_sha256"]==INLINE_WORKLOAD_SHA and
            f["host_attestation_sha256"]==expectation.host_attestation_sha256 and exact(f["root_mount_digest"],SHA) and
            exact(f["block_digest"],SHA) and f["guest_optical_serial"] in ("observed_exact","unavailable") and integer(f["empty_loop_count"],0,12) and f["authority"]=="unavailable" and f["throughput"]=="not_measured" and
            f["steps"]==list(STEPS),"workload binding/claim mismatch")
    require(integer(f["candidate_pid"],2,1<<22) and integer(f["candidate_starttick"],1,1<<63) and
            integer(f["socket_inode"],1,1<<64) and integer(f["clk_tck"],1,10000) and
            integer(f["elapsed_ms"],1,24000) and integer(f["candidate_lifetime_ms"],f["elapsed_ms"],27000) and integer(f["memory_total_kib"],1,1<<30) and
            integer(f["memory_available_kib"],0,f["memory_total_kib"]) and integer(f["online_cpus"],1,64),"invalid measurements")
    for x in (f["before"],f["after"]):
        require(type(x) is dict and set(x)=={"rss_kib","hwm_kib","threads","user_ticks","system_ticks"} and
                integer(x["rss_kib"],1,f["memory_total_kib"]) and integer(x["hwm_kib"],x["rss_kib"],f["memory_total_kib"]) and
                integer(x["threads"],1,1024) and integer(x["user_ticks"],0,1<<63) and
                integer(x["system_ticks"],0,1<<63),"invalid snapshot")
    require(all(f["after"][k]>=f["before"][k] for k in ("hwm_kib","user_ticks","system_ticks")),"counter regression")
    checksum=f.pop("receipt_sha256")
    expected=hashlib.sha256(PREFIX+canonical(f)).hexdigest()
    require(exact(checksum,SHA) and hmac.compare_digest(checksum,expected) and
            hmac.compare_digest(line,PREFIX+canonical(dict(f,receipt_sha256=expected))),"digest/framing mismatch")
    # Explicit status is parsed, NOT accepted as execution or security authority.
    return MappingProxyType({"observations":canonical(f),"receipt_sha256":checksum,
                             "acceptance":"requires_live_adapter_and_independent_host_verification"})
