"""Bounded in-memory transport codec and inert phase scaffold. No live guest I/O."""
import base64
import binascii
from dataclasses import dataclass
import gzip
import hashlib
from types import MappingProxyType
import zlib

from bootstrap import canonical, exact, require, UUID, SHA, Refused
from ordinary import OrdinaryPlan, ARTIFACT_SIZE, ARTIFACT_SHA, WORKLOAD_SHA

MAX_ENCODED=32<<20
MAX_RAW=ARTIFACT_SIZE
LINE=76

@dataclass(frozen=True,slots=True)
class Payload:
    encoded:bytes
    raw_size:int
    raw_sha256:str

def _encode(raw,expected_size,expected_sha):
    require(type(raw) is bytes and type(expected_size) is int and
            0<expected_size<=MAX_RAW and len(raw)==expected_size and
            exact(expected_sha,SHA) and hashlib.sha256(raw).hexdigest()==expected_sha,"artifact mismatch")
    # Normalize gzip OS header byte for cross-platform reproducibility.
    packed=gzip.compress(raw,compresslevel=6,mtime=0)
    require(packed[:10][:3]==b"\x1f\x8b\x08","gzip header")
    packed=packed[:9]+b"\xff"+packed[10:]
    encoded=base64.b64encode(packed)
    require(len(encoded)<=MAX_ENCODED,"encoded artifact too large")
    wrapped=b"\n".join(encoded[i:i+LINE] for i in range(0,len(encoded),LINE))+b"\n"
    require(len(wrapped)<=MAX_ENCODED,"wrapped artifact too large")
    return Payload(wrapped,expected_size,expected_sha)

def _decode(payload,expected_size,expected_sha):
    require(type(payload) is Payload and type(expected_size) is int and
            0<expected_size<=MAX_RAW and exact(expected_sha,SHA) and
            type(payload.raw_size) is int and payload.raw_size==expected_size and
            payload.raw_sha256==expected_sha,"artifact binding mismatch")
    e=payload.encoded
    require(type(e) is bytes and 0<len(e)<=MAX_ENCODED and e.endswith(b"\n"),"encoded framing")
    lines=e[:-1].split(b"\n")
    require(all(len(x)==LINE for x in lines[:-1]) and 0<len(lines[-1])<=LINE,"encoded line width")
    joined=b"".join(lines)
    try:
        packed=base64.b64decode(joined,validate=True)
        require(base64.b64encode(packed)==joined and packed[:10]==b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff",
                "noncanonical encoded header")
        d=zlib.decompressobj(wbits=31)
        # One bounded decode; reject concatenated streams, trailing bytes, and
        # oversized expansion without flush() or an unbounded allocation.
        raw=d.decompress(packed,expected_size+1)
        require(d.eof and not d.unused_data and not d.unconsumed_tail and
                len(raw)==expected_size and hashlib.sha256(raw).hexdigest()==expected_sha,"decoded artifact mismatch")
    except (binascii.Error,zlib.error):
        raise Refused("invalid encoded artifact") from None
    return raw

def encode_artifact(raw):
    """Only public production artifact identity; no arbitrary executable input."""
    return _encode(raw,ARTIFACT_SIZE,ARTIFACT_SHA)

@dataclass(frozen=True,slots=True)
class GuestIdentity:
    dmi_uuid:str
    boot_id:str
    instance_id:str
    vendor:str
    interfaces:tuple
    loopback_type:int

def identity_gate(plan,observation):
    """Pure test seam; caller must later supply bounded actual guest observations."""
    require(type(plan) is OrdinaryPlan and type(observation) is GuestIdentity,"invalid guest identity")
    plan.checked()
    require(observation.dmi_uuid==plan.dmi_uuid and exact(observation.boot_id,UUID) and
            observation.boot_id!=plan.prior_boot_id and observation.instance_id==plan.instance_id and
            observation.vendor=="QEMU" and type(observation.interfaces) is tuple and observation.interfaces==("lo",) and
            type(observation.loopback_type) is int and observation.loopback_type==772,"guest identity refused")
    return observation.boot_id

def decoded_artifact(plan,observation,payload):
    # No decompression/write before exact lab identity gate.
    identity_gate(plan,observation)
    return _decode(payload,ARTIFACT_SIZE,ARTIFACT_SHA)

def transport_plan(plan):
    """Inert alternative: don't reuse old optical-mount receipt as an assertion."""
    require(type(plan) is OrdinaryPlan,"invalid plan")
    plan.checked()
    return MappingProxyType({"transport.json":canonical({
        "version":1,"transport":"nocloud-inline-gzip-base64-v1","ordinary_plan_sha256":plan.sha256,
        "workload_sha256":WORKLOAD_SHA,"artifact_sha256":ARTIFACT_SHA,"artifact_size":ARTIFACT_SIZE,
        "max_encoded_bytes":MAX_ENCODED,"line_bytes":LINE,"instance_id":plan.instance_id,
        "custom_optical_mount":False,"custom_raw_disk_access":False,"seed_files":["meta-data","network-config","user-data"],
        "adapter":"MISSING_HOLD","receipt_parser":"future_transport_specific_required"
    })+b"\n"})
