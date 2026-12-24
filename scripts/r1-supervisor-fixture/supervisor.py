"""Independent, synthetic-only R1 wire fixture. Never provisions or releases a fence."""
import hashlib
import hmac
import json
import posixpath
import re
import socket
import time

PACKET_MAX = 4096
MAX_MESSAGES = 4096
RPC_NS = 750_000_000
TTL_MS = 3000
TTL_NS = TTL_MS * 1_000_000
MAX_U64 = (1 << 64) - 1
MESSAGE_FIELDS = (
    "version", "kind", "sequence", "challenge", "binding",
    "ok", "ttl_ms", "uncertain",
)
IDENTITY_FIELDS = ("mount_point", "uuid", "marker")
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
MARKER = re.compile(r"[0-9a-f]{32,64}\Z")


class Rejected(ValueError):
    """Fixed diagnostic. Never includes packets, keys or provider details."""


def reject():
    raise Rejected("synthetic lease rejected")


def canonical(value):
    """Go encoding/json compact UTF-8 with its default HTML escaping."""
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for char, escape in (
        ("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
        ("\u2028", "\\u2028"), ("\u2029", "\\u2029"),
    ):
        raw = raw.replace(char, escape)
    return raw.encode("utf-8", "strict")


def exact_fields(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        reject()
    return {key: value[key] for key in fields}


def identity(value):
    obj = exact_fields(value, IDENTITY_FIELDS)
    path, uuid, marker = (obj[k] for k in IDENTITY_FIELDS)
    if (
        type(path) is not str or not 1 < len(path) <= 4096
        or not path.startswith("/") or path.startswith("//") or "\0" in path
        or posixpath.normpath(path) != path
        or type(uuid) is not str or UUID.fullmatch(uuid) is None
        or type(marker) is not str or MARKER.fullmatch(marker) is None
    ):
        reject()
    return obj


def binding_digest(state, content):
    """Wire digest only. No boot, device, inode or mount/cgroup proof implied."""
    if type(content) not in (list, tuple) or not 1 <= len(content) <= 32:
        reject()
    state = identity(state)
    roots = [identity(x) for x in content]
    all_roots = [state, *roots]
    for key in ("uuid", "mount_point"):
        if len({x[key] for x in all_roots}) != len(all_roots):
            reject()
    try:
        raw = canonical({"state": state, "content": roots})
    except (UnicodeError, ValueError):
        reject()
    if len(raw) > 32 << 10:
        reject()
    return hashlib.sha256(raw).hexdigest()


def unique_object(items):
    result = {}
    for key, value in items:
        if not key.isascii() or key in result or len(result) >= 64:
            reject()
        result[key] = value
    return result


def decode_request(raw, key):
    """Parse only bounded scalar request schema and verify canonical MAC."""
    if type(raw) is not bytes or not 0 < len(raw) <= PACKET_MAX:
        reject()
    try:
        env = json.loads(raw.decode("utf-8", "strict"),
                         object_pairs_hook=unique_object, parse_constant=lambda _: reject())
        env = exact_fields(env, ("message", "mac"))
        msg = exact_fields(env["message"], MESSAGE_FIELDS)
        mac = env["mac"]
        if (
            type(msg["version"]) is not int or msg["version"] != 1
            or type(msg["kind"]) is not str or msg["kind"] not in ("acquire", "verify", "drain")
            or type(msg["sequence"]) is not int or not 1 <= msg["sequence"] <= MAX_U64
            or type(msg["challenge"]) is not str or HEX32.fullmatch(msg["challenge"]) is None
            or type(msg["binding"]) is not str or HEX64.fullmatch(msg["binding"]) is None
            or msg["ok"] is not False
            or type(msg["ttl_ms"]) is not int or msg["ttl_ms"] != 0
            or type(msg["uncertain"]) is not bool
            or (msg["uncertain"] and msg["kind"] != "drain")
            or type(mac) is not str or HEX64.fullmatch(mac) is None
        ):
            reject()
        expected = hmac.new(key, canonical(msg), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            reject()
        return msg
    except (ValueError, UnicodeError, RecursionError, TypeError):
        reject()


def envelope(key, message):
    """Encode an exact ordered message (also useful for synthetic test vectors)."""
    msg = exact_fields(message, MESSAGE_FIELDS)
    mac = hmac.new(key, canonical(msg), hashlib.sha256).hexdigest()
    raw = canonical({"message": msg, "mac": mac})
    if len(raw) > PACKET_MAX:
        reject()
    return raw


class SyntheticLease:
    """Single serialized, bounded wire session. No real fence release API.

    observation() is an explicitly synthetic callback, NOT a host proof.
    A clean wire receipt changes only protocol_state, never fence_held.
    """
    def __init__(self, *, fixture=False, key, binding, observation=None,
                 operation_observation=None, clock=time.monotonic_ns):
        if (
            fixture is not True or type(key) is not bytes or len(key) != 32 or not any(key)
            or type(binding) is not str or HEX64.fullmatch(binding) is None
            or not ((callable(observation) and operation_observation is None)
                    or (observation is None and callable(operation_observation)))
            or not callable(clock)
        ):
            reject()
        self._key = key
        self._binding = binding
        self._observe = operation_observation if operation_observation is not None else lambda _kind: observation()
        self._clock = clock
        self._last = -1
        self._sequence = 0
        self._nonces = set()
        self._expiry = None
        self._state = "awaiting-acquire"
        self._clean_receipt = False
        self._send_until = None

    @property
    def protocol_state(self):
        return self._state

    @property
    def fence_held(self):
        # This pure fixture cannot provision, release or reconcile a real fence.
        return True

    @property
    def clean_receipt(self):
        return self._clean_receipt

    def _now(self):
        now = self._clock()
        if type(now) is not int or now < 0 or now < self._last:
            reject()
        self._last = now
        return now

    def fail(self):
        self._state = "reconcile-required"
        self._expiry = None
        self._clean_receipt = False
        self._send_until = None

    def disconnect(self):
        if self._state != "drained-wire-only":
            self.fail()

    def check_expiry(self):
        try:
            if self._state == "active" and self._now() >= self._expiry:
                self.fail()
        except Exception:
            self.fail()

    def send_budget(self):
        if self._send_until is None:
            reject()
        remaining = self._send_until - self._now()
        if remaining <= 0:
            reject()
        return remaining

    def respond(self, raw):
        if self._state not in ("awaiting-acquire", "active"):
            if self._state == "drained-wire-only":
                self.fail()  # unexpected post-drain request is uncertainty, not another grant
            return None
        try:
            received = self._now()
            msg = decode_request(raw, self._key)
            kind = msg["kind"]
            if (
                msg["binding"] != self._binding
                or msg["sequence"] != self._sequence + 1
                or msg["sequence"] > MAX_MESSAGES
                or msg["challenge"] in self._nonces
                or (self._state == "awaiting-acquire" and kind != "acquire")
                or (self._state == "active" and (kind == "acquire" or received >= self._expiry))
                or self._observe(kind) is not True
            ):
                reject()
            now = self._now()
            if now >= received + RPC_NS or (self._state == "active" and now >= self._expiry):
                reject()
            reply = dict(msg)
            reply.update(kind=kind + "_ack", ok=True, ttl_ms=0 if kind == "drain" else TTL_MS)
            response = envelope(self._key, reply)
            # Signing also falls inside the independent processing budget.
            now = self._now()
            if now >= received + RPC_NS or (self._state == "active" and now >= self._expiry):
                reject()
            self._send_until = received + RPC_NS
            if self._state == "active":
                self._send_until = min(self._send_until, self._expiry)
            self._sequence = msg["sequence"]
            self._nonces.add(msg["challenge"])
            if kind == "drain":
                self._expiry = None
                self._clean_receipt = not msg["uncertain"]
                self._state = "drained-wire-only" if self._clean_receipt else "reconcile-required"
            else:
                self._expiry = received + TTL_NS
                self._state = "active"
            return response
        except Exception:
            # Unknown observation or malformed transport always sticky, no ACK.
            self.fail()
            return None


def serve_one(sock, lease):
    """One bounded local AF_UNIX packet exchange on an existing socket.

    No listen/dial, privileged operations, subprocesses or external endpoints.
    Caller must serialize the wire loop. On failure it owns socket closure.
    """
    try:
        if sock.family != socket.AF_UNIX or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET:
            reject()
        lease.check_expiry()
        if lease.protocol_state not in ("active", "awaiting-acquire"):
            return False
        sock.settimeout(RPC_NS / 1e9)
        raw, ancillary, flags, _ = sock.recvmsg(PACKET_MAX + 1, 0)
        if not raw:
            lease.disconnect()
            return False
        if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(raw) > PACKET_MAX:
            reject()
        send_deadline = time.monotonic_ns() + RPC_NS
        reply = lease.respond(raw)
        if reply is None:
            return False
        remaining = min(send_deadline - time.monotonic_ns(), lease.send_budget())
        if remaining <= 0:
            reject()
        sock.settimeout(remaining / 1e9)
        if sock.send(reply) != len(reply):
            reject()
        # Never retain a renewal/clean ACK on late or uncertain transport.
        lease.send_budget()
        lease._send_until = None
        return True
    except Exception:
        lease.fail()
        return False
