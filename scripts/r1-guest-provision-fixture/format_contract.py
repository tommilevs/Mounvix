"""Inert review contract for the two initial ext4 intents; no executor.

Call only on an active OneShotGate permit, with independent post-intent
evidence. The returned vector describes a proposed tool invocation, NOT
an executable authorization. There deliberately is no subprocess/OS I/O here.
"""
from dataclasses import dataclass

from one_shot_gate import OneShotGate, StageSnapshot, StepPermit, RawNode, _fresh
from provision import Action, Role, SHA, UUID, Refused, ZeroProof, digest, exact_hex, number, require

TOOL = "/usr/sbin/mkfs.ext4"


@dataclass(frozen=True)
class FormatEvidence:
    snapshot: StageSnapshot
    intent_digest: str
    observed_ns: int
    # Exact current private raw path and held device pin; no ambient alias.
    raw: RawNode
    pin: str
    tool_sha: str
    tool_inode: int
    tool_device: tuple
    # Independently reviewed immutable tool, pinned path and exclusive policy.
    tool_identity_verified: bool
    tool_options_verified: bool
    tool_dependencies_immutable: bool
    path_bound_to_pin: bool
    namespace_retained: bool
    exclusive_writer_held: bool
    hard_watchdog_armed: bool


@dataclass(frozen=True)
class FormatReview:
    plan_digest: str
    intent_digest: str
    index: int
    hold_id: str
    role: Role
    raw: RawNode
    pin: str
    original_blank: tuple
    tool_sha: str
    tool_inode: int
    tool_device: tuple
    reviewed_ns: int
    deadline_ns: int
    argv: tuple
    @property
    def executable(self):
        return False


class FormatContract:
    """Single-use typed review vectors; all uncertainty quarantines the gate.

    Keep both original blank proofs, even after state is formatted. The
    second format cannot pretend state is still blank. No resume/retry.
    """
    def __init__(self, gate):
        require(type(gate) is OneShotGate and gate.state=="admitted" and gate.index==0)
        self.gate=gate
        self.original=None
        self.tool_identity=None
        self.reviewed=[]
        self.failed=False

    def review(self, permit, evidence):
        g=self.gate
        try:
            require(not self.failed and type(permit) is StepPermit and permit is g.active
                    and g.state=="intent" and permit.index==g.index
                    and permit.plan_digest==digest(g.plan)
                    and permit.step_digest==digest(g.plan.steps[g.index])
                    and permit.step is g.plan.steps[g.index]
                    and permit.step.action is Action.INITIAL_EXT4
                    and permit.index not in self.reviewed
                    and type(evidence) is FormatEvidence
                    and evidence.intent_digest==permit.intent_digest)
            s=evidence.snapshot
            require(type(s) is StageSnapshot and s.observed_ns>permit.issued_ns
                    and evidence.observed_ns==s.observed_ns)
            # Revalidate *after* durable intent, not the pre-intent sample.
            g._snapshot(s,g.index)
            now=g.clock()
            _fresh(evidence.observed_ns,now)
            require(number(now) and now>=g.last_now and now<g.host.hard_deadline_ns)
            require(all(x is True for x in (evidence.tool_identity_verified,evidence.tool_options_verified,
                    evidence.tool_dependencies_immutable,evidence.path_bound_to_pin,evidence.namespace_retained,
                    evidence.exclusive_writer_held,evidence.hard_watchdog_armed))
                    and exact_hex(evidence.tool_sha,SHA) and number(evidence.tool_inode)
                    and type(evidence.tool_device) is tuple and len(evidence.tool_device)==2
                    and all(number(x,0,(1<<32)-1) for x in evidence.tool_device)
                    and evidence.tool_device not in tuple(d.device for d in g.plan.expected.disks[1:]))
            v=permit.step.volume
            require(v is g.plan.state or v is g.plan.content)
            target=s.devices[0 if v is g.plan.state else 1]
            require(type(evidence.raw) is RawNode and evidence.raw==target.raw
                    and evidence.pin==target.pin==v.pin and target.block_ro is False
                    and target.signatures==target.mounts==()
                    and target.filesystem_uuid is None and target.zero is not None
                    and target.raw.path=="/dev/mounvix-r1-"+v.role.value
                    and target.raw.uid==target.raw.gid==0 and target.raw.mode==0o600
                    and exact_hex(v.uuid,UUID))
            if v is g.plan.state:
                require(self.original is None and self.reviewed==[])
                blank=tuple(w.zero for w in s.devices)
                require(all(type(z) is ZeroProof for z in blank)
                        and blank[0].pin!=blank[1].pin
                        and all(z.completed_ns>g.initial.disks[i+1].zero.completed_ns
                                for i,z in enumerate(blank)))
                self.original=blank
                self.tool_identity=(evidence.tool_sha,evidence.tool_inode,evidence.tool_device)
            else:
                require(self.original is not None and len(self.reviewed)==1
                        and self.tool_identity==(evidence.tool_sha,evidence.tool_inode,evidence.tool_device)
                        and s.devices[0].final_verified is True and s.devices[0].block_ro is True
                        and s.devices[0].mount.mount_ro is s.devices[0].mount.superblock_ro is True
                        and s.devices[0].zero is None and target.zero==self.original[1])
            # This vector is intentionally inert; no -F, shell, ambient path,
            # configurable options, or arbitrary command. Actual executor must
            # independently enforce pinned executable/path and hard deadline.
            argv=(TOOL,"-U",v.uuid,"-m","0","-E",
                  "nodiscard,lazy_itable_init=0,lazy_journal_init=0",v.raw)
            self.reviewed.append(permit.index)
            return FormatReview(permit.plan_digest,permit.intent_digest,permit.index,g.host.hold_id,
                    v.role,target.raw,v.pin,self.original,evidence.tool_sha,evidence.tool_inode,
                    evidence.tool_device,now,g.host.hard_deadline_ns,argv)
        except BaseException:
            self.failed=True
            g.hold()
            raise Refused("format review uncertain; retain, no execution") from None
