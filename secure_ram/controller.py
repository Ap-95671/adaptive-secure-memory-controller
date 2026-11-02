"""Serialized page-granular model. This does not protect the host's physical RAM."""
from collections import Counter
from dataclasses import dataclass, replace
import math
import random
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AccessDenied(Exception):
    pass


class IntegrityViolation(Exception):
    pass


class PageUnavailable(Exception):
    pass


class TransactionFailure(RuntimeError):
    """Explicit volatile commit outcome; inspect outcome before retrying an operation."""
    def __init__(self, outcome, primary, cleanup_errors=(), page_id=None):
        self.page_id = page_id
        self.outcome = outcome
        self.primary = primary
        self.cleanup_errors = tuple(cleanup_errors)
        super().__init__(f"{outcome}: {primary}; cleanup errors: {len(cleanup_errors)}")


def _integer(name, value, minimum=0, maximum=None):
    """Reject coercible values, including bool, before touching controller state."""
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        limit = f" through {maximum}" if maximum is not None else " or greater"
        raise ValueError(f"{name} must be an integer {minimum}{limit}")
    return value


def _context(value):
    # Context is intentionally a flag, so True/False are supported here only.
    if type(value) is bool:
        return int(value)
    return _integer("Context", value, maximum=1)


def _payload(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{name} must be bytes, bytearray, or memoryview")
    return bytes(value)


@dataclass(frozen=True)
class Costs:
    """Assumed serialized cycles, not calibrated to a CPU or AES implementation."""
    memory: int = 40             # per 64 bytes
    crypto: int = 12             # per 64 bytes, either encrypt or decrypt
    integrity: int = 8           # per 64 bytes, generate or verify
    metadata: int = 2            # per request
    risk: int = 3                # per request, adaptive only
    key: int = 30                # per creation
    mapping: int = 10            # per migration
    transition: int = 20         # per migration, abstraction of drain/commit

    def __post_init__(self):
        for name, value in vars(self).items():
            _integer(f"{name} cost", value)


@dataclass(frozen=True)
class RiskConfig:
    """Configurable policy inputs. Defaults preserve the reference benchmark."""
    sensitivity_base: tuple = (15, 38, 67, 91)
    thresholds: tuple = (25, 50, 80)
    probe_weight: int = 15
    probe_cap: int = 45
    context_weight: int = 20
    lifetime_weight: int = 0
    frequency_weight: int = 0
    anomaly_weight: int = 0

    def __post_init__(self):
        if type(self.sensitivity_base) is not tuple or len(self.sensitivity_base) != 4:
            raise ValueError("Sensitivity base must be a four-item tuple")
        for value in self.sensitivity_base:
            _integer("Sensitivity base", value, maximum=100)
        if type(self.thresholds) is not tuple or len(self.thresholds) != 3:
            raise ValueError("Thresholds must be a three-item tuple")
        for value in self.thresholds:
            _integer("Risk threshold", value, minimum=1, maximum=100)
        if not self.thresholds[0] < self.thresholds[1] < self.thresholds[2]:
            raise ValueError("Risk thresholds must be strictly increasing")
        for name in ("probe_weight", "probe_cap", "context_weight", "lifetime_weight",
                     "frequency_weight", "anomaly_weight"):
            _integer(name.replace("_", " ").title(), getattr(self, name), maximum=100)


@dataclass
class Page:
    pid: int
    owner: int
    sensitivity: int
    level: int
    slot: int
    version: int = 0
    epoch: int = 0
    nonce_sequence: int = 0
    key: bytes | None = None
    key_id: int | None = None
    probes: int = 0
    context: int = 0
    accesses: int = 0
    changed: int = 0
    expires: int | None = None
    state: str = "ACTIVE"
    previous_level: int = 0
    transition_count: int = 0
    allocated_tick: int = 0
    lifetime_ticks: int | None = None
    last_access_tick: int | None = None
    last_access_kind: str | None = None
    last_actor: int | None = None
    last_risk: int | None = 0
    last_reason: str = "allocation"


BASE = RiskConfig().sensitivity_base


def risk_score(sensitivity, probes=0, context=0, lifetime=0, frequency=0,
               anomaly=0, config=None):
    """Return a bounded 0-100 score from trusted policy inputs."""
    _integer("Sensitivity", sensitivity, maximum=3)
    _integer("Probes", probes)
    context = _context(context)
    _integer("Lifetime pressure", lifetime, maximum=100)
    _integer("Access frequency", frequency, maximum=100)
    _integer("Anomaly score", anomaly, maximum=100)
    if config is None:
        config = RiskConfig()
    if not isinstance(config, RiskConfig):
        raise ValueError("Risk config must be a RiskConfig instance or None")
    score = (config.sensitivity_base[sensitivity]
             + min(config.probe_cap, config.probe_weight * probes)
             + config.context_weight * context
             + round(config.lifetime_weight * lifetime / 100)
             + round(config.frequency_weight * frequency / 100)
             + round(config.anomaly_weight * anomaly / 100))
    return min(100, score)


def risk_level(score, thresholds=(25, 50, 80)):
    """Map a validated score to protection levels 0 through 3."""
    _integer("Risk", score, maximum=100)
    if type(thresholds) is not tuple or len(thresholds) != 3:
        raise ValueError("Thresholds must be a three-item tuple")
    for value in thresholds:
        _integer("Risk threshold", value, minimum=1, maximum=100)
    if not thresholds[0] < thresholds[1] < thresholds[2]:
        raise ValueError("Risk thresholds must be strictly increasing")
    return (0 if score < thresholds[0] else 1 if score < thresholds[1]
            else 2 if score < thresholds[2] else 3)


class Controller:
    def __init__(self, mode="adaptive", page_size=4096, capacity=65, seed=7,
                 rotation_interval=16, cooldown=8, costs=None, risk_config=None):
        if mode not in ("normal", "full", "adaptive", "static_tier"):
            raise ValueError("Unknown controller mode")
        _integer("Page size", page_size, minimum=1, maximum=2**36 - 32)
        _integer("Capacity", capacity, minimum=2)
        _integer("Rotation interval", rotation_interval, minimum=1)
        _integer("Cooldown", cooldown)
        _integer("Seed", seed)
        if costs is not None and not isinstance(costs, Costs):
            raise ValueError("Costs must be a Costs instance or None")
        if risk_config is not None and not isinstance(risk_config, RiskConfig):
            raise ValueError("Risk config must be a RiskConfig instance or None")
        self.mode, self.page_size, self.capacity = mode, page_size, capacity
        self.rotation_interval, self.cooldown = rotation_interval, cooldown
        self.costs = Costs() if costs is None else costs
        self.risk_config = RiskConfig() if risk_config is None else risk_config
        self.pages, self.ram = {}, {}
        self.metrics = Counter()
        self.audit_metrics = Counter()
        self.events = []
        self.key_registry = {}
        self.security_metrics = Counter()
        self._failed_writes = set()
        self._pending_cleanup = None
        self._stopped = None
        self.clock = 0
        self._next_pid = 0
        self._next_key_id = 1
        # Seed controls workload/layout reproducibility, NEVER cryptographic keys.
        self._rng = random.Random(seed)

    def _event(self, name, p, **fields):
        self.events.append(dict(tick=self.clock, event=name, page=p.pid, **fields))

    def _system_event(self, name, **fields):
        self.events.append(dict(tick=self.clock, event=name, page=None, **fields))

    def _charge(self, name, count=1):
        self.metrics[name + "_operations"] += count
        self.metrics["cycles"] += getattr(self.costs, name) * count

    def _memory(self):
        self._charge("memory", math.ceil(self.page_size / 64))

    def _new_key(self, reason):
        key = secrets.token_bytes(32)
        key_id = self._next_key_id
        self._next_key_id += 1
        self.key_registry[key_id] = dict(status="ACTIVE", created_tick=self.clock,
                                         retired_tick=None, reason=reason, nonce_high_water=-1)
        self.audit_metrics["keys_created"] += 1
        if reason == "epoch_rotation":
            self.audit_metrics["key_rotations"] += 1
        return key, key_id

    def _retire_key(self, p, status="RETIRED"):
        if p.key_id is not None and p.key_id in self.key_registry:
            record = self.key_registry[p.key_id]
            record["status"] = status
            record["retired_tick"] = self.clock
        if p.key is not None:
            self.metrics["keys_retired"] += 1
            self.audit_metrics["keys_retired"] += 1
        p.key = None

    def _nonce(self, p):
        return p.nonce_sequence.to_bytes(12, "big")

    def _reserve_nonce(self, p):
        record = self.key_registry[p.key_id]
        if record["status"] != "ACTIVE":
            raise PageUnavailable("Encryption requires an active key generation")
        sequence = record["nonce_high_water"] + 1
        if sequence >= 2**64:
            raise OverflowError("Nonce exhausted: renew the key generation")
        record["nonce_high_water"] = sequence  # trusted monotonic consumption
        p.nonce_sequence = sequence
        self.security_metrics["nonce_reservations"] += 1

    def _aad(self, p):
        # Trusted identity, destination and generation prevent splice/rollback.
        return struct.pack(">QQQQQQ", p.pid, p.owner, p.slot, p.level, p.epoch, p.version)

    def _encode(self, p, plain):
        if len(plain) != self.page_size:
            raise ValueError("Plaintext must fill exactly one simulated page")
        if p.level == 0:
            return bytes(plain)
        self._reserve_nonce(p)
        blocks = math.ceil(self.page_size / 64)
        self._charge("crypto", blocks)
        self.audit_metrics["encryption_operations"] += blocks
        self.security_metrics["encryptions_started"] += 1
        if p.level == 1:
            enc = Cipher(algorithms.AES(p.key), modes.CTR(self._nonce(p) + b"\0" * 4)).encryptor()
            raw = enc.update(plain) + enc.finalize()
            self.security_metrics["encryptions_completed"] += 1
            return raw
        self._charge("integrity", blocks)
        self.audit_metrics["integrity_generation_operations"] += blocks
        raw = AESGCM(p.key).encrypt(self._nonce(p), plain, self._aad(p))
        self.security_metrics["encryptions_completed"] += 1
        return raw

    def _decode(self, p):
        raw = self.ram[p.slot]
        if len(raw) != self._record_size(p):
            raise ValueError("Malformed simulated RAM record length")
        self._memory()
        if p.level == 0:
            return raw
        blocks = math.ceil(self.page_size / 64)
        self._charge("crypto", blocks)
        self.audit_metrics["decryption_operations"] += blocks
        if p.level == 1:
            dec = Cipher(algorithms.AES(p.key), modes.CTR(self._nonce(p) + b"\0" * 4)).decryptor()
            return dec.update(raw) + dec.finalize()
        self._charge("integrity", blocks)
        self.audit_metrics["integrity_verification_operations"] += blocks
        try:
            return AESGCM(p.key).decrypt(self._nonce(p), raw, self._aad(p))
        except InvalidTag as exc:
            p.state = "QUARANTINED"
            self.metrics["integrity_violations"] += 1
            self.audit_metrics["anomaly_events"] += 1
            self._event("quarantine", p)
            raise IntegrityViolation("Authentication failed; page quarantined") from exc

    def _slot(self):
        self._ensure_available()
        occupied = {p.slot for p in self.pages.values()}
        free = sorted(set(range(self.capacity)) - occupied)
        if not free:
            raise MemoryError("No spare frame for atomic migration")
        return self._rng.choice(free)

    def allocate(self, owner=1, sensitivity=0, data=b"", lifetime=None):
        """Trusted supervisor API. Keep one physical frame reserved for migration."""
        _integer("Sensitivity", sensitivity, maximum=3)
        _integer("Owner", owner, maximum=2**64 - 1)
        data = _payload("Data", data)
        if lifetime is not None:
            _integer("Lifetime", lifetime, minimum=1)
        if len(data) > self.page_size:
            raise ValueError("Data exceeds page size")
        self._ensure_available()
        if len(self.pages) >= self.capacity - 1:
            raise MemoryError("Allocation would consume the migration reserve")
        _integer("Next page ID", self._next_pid, maximum=2**64 - 1)
        level = 0 if self.mode == "normal" else 3 if self.mode == "full" else sensitivity
        p = Page(self._next_pid, owner, sensitivity, level, self._slot(), changed=self.clock,
                 expires=None if lifetime is None else self.clock + lifetime,
                 previous_level=level, allocated_tick=self.clock, lifetime_ticks=lifetime)
        self._next_pid += 1
        first_key = self._next_key_id
        try:
            if level:
                p.key, p.key_id = self._new_key("allocation")
                self._charge("key")
            p.last_risk = (None if self.mode == "static_tier"
                           else self._evaluate_risk(p, emit=False)["score"])
            raw = self._encode(p, data.ljust(self.page_size, b"\0"))
            self._memory()
            self.ram[p.slot] = raw
            self.pages[p.pid] = p
        except Exception as exc:
            outcome = self._publication_outcome(p.pid, None, p)
            if outcome == "NOT_PUBLISHED":
                self._abort_preparation(p.slot, first_key, p, exc)
                raise
            if outcome == "COMMITTED" and self._published_record_matches(p.slot, raw):
                self.metrics["allocations"] += 1
                raise TransactionFailure("COMMITTED", exc, page_id=p.pid) from exc
            self._stop_unknown(exc)
        self.metrics["allocations"] += 1
        self._event("allocate", p, level=level, slot=p.slot)
        return p.pid

    def _get(self, pid):
        self._ensure_available()
        _integer("Page ID", pid, maximum=2**64 - 1)
        if pid not in self.pages:
            raise PageUnavailable("Unknown, expired, or released page")
        p = self.pages[pid]
        if p.state != "ACTIVE":
            raise PageUnavailable("Page is quarantined")
        return p

    def advance(self, ticks=1):
        """Explicit logical time, also advanced once by each valid memory request."""
        _integer("Ticks", ticks)
        self._ensure_available()
        self.clock += ticks
        for pid, p in list(self.pages.items()):
            if p.expires is not None and self.clock >= p.expires:
                self.release(pid, reason="expiry")

    def _request(self, pid, actor):
        _integer("Page ID", pid, maximum=2**64 - 1)
        _integer("Actor", actor, maximum=2**64 - 1)
        self.advance()
        self.metrics["requests"] += 1
        self._charge("metadata")
        try:
            p = self._get(pid)
        except PageUnavailable:
            self.audit_metrics["invalid_requests"] += 1
            self.audit_metrics["anomaly_events"] += 1
            self._system_event("invalid_request", requested_page=pid, actor=actor)
            raise
        if self.mode == "adaptive":
            self._charge("risk")
        if actor != p.owner:
            self.metrics["unauthorized_detections"] += 1
            self.audit_metrics["unauthorized_access_events"] += 1
            self.audit_metrics["anomaly_events"] += 1
            p.probes = min(3, p.probes + 1)
            assessment = (None if self.mode == "static_tier"
                          else self._evaluate_risk(p))
            self._event("access_denied", p, actor=actor, owner=p.owner,
                        risk=None if assessment is None else assessment["score"],
                        reason="owner_mismatch")
            # Access remains denied even if migration encounters corrupted data.
            try:
                self._promote(p)
            except IntegrityViolation:
                pass
            raise AccessDenied("Actor does not own this page")
        self._promote(p)
        p = self._get(pid)
        if p.level == 3 and p.accesses >= self.rotation_interval:
            self._migrate(p, 3, "epoch_rotation")
            p = self._get(pid)
        return p

    def _risk_inputs(self, p, probes=None):
        probes = p.probes if probes is None else probes
        if p.lifetime_ticks is None or p.expires is None:
            lifetime = 0
        else:
            remaining = max(0, p.expires - self.clock)
            lifetime = min(100, round(100 * (1 - remaining / p.lifetime_ticks)))
        age = max(1, self.clock - p.allocated_tick + 1)
        frequency = min(100, round(100 * p.accesses / age))
        anomaly = min(100, probes * 25)
        return dict(sensitivity=p.sensitivity, probes=probes, context=p.context,
                    lifetime=lifetime, frequency=frequency, anomaly=anomaly)

    def _evaluate_risk(self, p, emit=True, probes=None):
        inputs = self._risk_inputs(p, probes=probes)
        score = risk_score(**inputs, config=self.risk_config)
        target = risk_level(score, self.risk_config.thresholds)
        p.last_risk = score
        assessment = dict(inputs, score=score, target_level=target)
        if emit:
            self._event("risk_evaluation", p, **assessment)
        return assessment

    def _promote(self, p):
        if self.mode != "adaptive":
            return
        assessment = self._evaluate_risk(p)
        target = max(p.sensitivity, assessment["target_level"])
        if target > p.level:
            self._migrate(p, target, "risk_escalation", risk=assessment["score"])

    def _ensure_available(self):
        if self._stopped is not None:
            raise PageUnavailable(f"Controller fail-stop: {self._stopped}")
        if self._pending_cleanup is not None:
            raise PageUnavailable("Committed generation cleanup pending; supervisor retry required")

    def _publication_outcome(self, pid, old, new):
        try:
            active = self.pages.get(pid)
        except Exception:
            return "UNKNOWN"
        if active is new:
            return "COMMITTED"
        if active is old:
            return "NOT_PUBLISHED"
        return "UNKNOWN"

    def _published_record_matches(self, slot, raw):
        try:
            return self.ram.get(slot) == raw
        except Exception:
            return False

    def _finish_write(self, new, actor, primary=None):
        self._failed_writes.discard(new.pid)
        self.security_metrics["writes_committed"] += 1
        try:
            self._record(new, "writes", actor)
        except Exception as exc:
            # Partial accounting cannot be retried exactly once; data is committed.
            self._stopped = "committed write accounting failed"
            raise TransactionFailure("COMMITTED", primary or exc,
                                     [exc] if primary is not None else []) from exc

    def _stop_unknown(self, exc):
        self._stopped = "UNKNOWN publication outcome"
        raise TransactionFailure("UNKNOWN", exc) from exc

    def _abort_preparation(self, slot, first_key, staged, primary):
        errors = []
        try:
            if slot in self.ram:
                self.ram[slot] = b"\0" * len(self.ram[slot])
                self._memory()
        except Exception as exc:
            errors.append(exc)
        # Serialized ownership interval includes generator side effects even
        # when no key identifier was returned. Never touches earlier IDs.
        for key_id in list(self.key_registry):
            if key_id >= first_key:
                try:
                    self.key_registry[key_id]["status"] = "ABORTED"
                    self.key_registry[key_id]["retired_tick"] = self.clock
                except Exception as exc:
                    errors.append(exc)
        if staged is not None:
            staged.key = None
        if errors:
            self._stopped = "prepublication cleanup failed"
            raise TransactionFailure("NOT_PUBLISHED", primary, errors) from primary

    def _finish_cleanup(self, job):
        old, new = job["old"], job["new"]
        if not job["frame_done"]:
            self.ram[old.slot] = b"\0" * len(self.ram[old.slot])
            self._memory()
            job["frame_done"] = True
        if not job["key_done"]:
            self._retire_key(old)
            job["key_done"] = True
        if not job["accounted"]:
            self.metrics["remaps"] += 1
            self.metrics["level_transitions"] += int(old.level != new.level)
            self.audit_metrics["remaps"] += 1
            self.audit_metrics["protection_level_changes"] += int(old.level != new.level)
            job["accounted"] = True
        if not job["event_done"]:
            self._event(job["reason"], new, old_level=old.level, new_level=new.level,
                        old_slot=old.slot, new_slot=new.slot,
                        risk=new.last_risk if job["risk"] is None else job["risk"],
                        reason=job["reason"])
            job["event_done"] = True

    def retry_cleanup(self):
        """Trusted supervisor API; at most three retries, never republishes data."""
        if self._stopped is not None:
            raise PageUnavailable(f"Controller fail-stop: {self._stopped}")
        job = self._pending_cleanup
        if job is None:
            return False
        job["retries"] += 1
        self.security_metrics["cleanup_retries"] += 1
        try:
            self._finish_cleanup(job)
        except Exception as exc:
            if job["retries"] >= 3:
                self._stopped = "cleanup retry budget exhausted"
            raise TransactionFailure("COMMITTED_CLEANUP_PENDING", exc) from exc
        self._pending_cleanup = None
        self.security_metrics["cleanup_recoveries"] += 1
        return True

    def hardening_summary(self):
        """Additional state is not priced by historical modeled cycle weights."""
        return dict(counters=dict(self.security_metrics), stopped=self._stopped,
                    cleanup_pending=self._pending_cleanup is not None,
                    pending_retries=0 if self._pending_cleanup is None else self._pending_cleanup["retries"],
                    committed_nonce_bytes=8 * len(self.pages),
                    registry_high_water_bytes=8 * len(self.key_registry),
                    metadata_estimate_excludes_python_overhead=True)

    def _migrate(self, p, level, reason, fail_before_commit=False, risk=None):
        self._ensure_available()
        _integer("Protection level", level, maximum=3)
        if self.pages.get(p.pid) is not p:
            raise PageUnavailable("Stale generation")
        if p.epoch >= 2**64 - 1:
            raise OverflowError("Epoch exhausted: release and reallocate")
        plain = self._decode(p)
        slot = self._slot()
        first_key = self._next_key_id
        new = None
        job = None
        try:
            key, key_id = self._new_key(reason) if level else (None, None)
            new = replace(p, level=level, slot=slot, epoch=p.epoch + 1, version=0,
                          nonce_sequence=0, accesses=0, changed=self.clock, previous_level=p.level,
                          transition_count=p.transition_count + 1, last_reason=reason,
                          key=key, key_id=key_id)
            if level:
                self._charge("key")
            raw = self._encode(new, plain)
            self._memory()
            self.ram[slot] = raw
            if fail_before_commit:
                raise RuntimeError("Injected failure before metadata commit")
            self._charge("transition")
            self._charge("mapping")
            job = dict(old=p, new=new, reason=reason, risk=risk, frame_done=False,
                       key_done=False, accounted=False, event_done=False, retries=0)
            self.pages[p.pid] = new
            self._finish_cleanup(job)
        except Exception as exc:
            outcome = self._publication_outcome(p.pid, p, new)
            if outcome == "NOT_PUBLISHED":
                self.metrics["aborted_transitions"] += 1
                self.audit_metrics["aborted_transitions"] += 1
                self._abort_preparation(slot, first_key, new, exc)
                raise
            if outcome == "COMMITTED" and job is not None:
                self._pending_cleanup = job
                self.security_metrics["cleanup_pending_events"] += 1
                errors = []
                try:
                    if p.key_id is not None and p.key is not None:
                        self.key_registry[p.key_id]["status"] = "RETIRE_PENDING"
                except Exception as cleanup_exc:
                    errors.append(cleanup_exc)
                    self._stopped = "pending key classification failed"
                raise TransactionFailure("COMMITTED_CLEANUP_PENDING", exc, errors) from exc
            self._stop_unknown(exc)

    def read(self, pid, actor=1, offset=0, length=None):
        _integer("Offset", offset, maximum=self.page_size)
        length = self.page_size - offset if length is None else length
        self._bounds(offset, length)
        p = self._request(pid, actor)
        plain = self._decode(p)
        self._record(p, "reads", actor)
        return plain[offset:offset + length]

    def write(self, pid, data, actor=1, offset=0):
        data = _payload("Data", data)
        self._bounds(offset, len(data))
        p = self._request(pid, actor)
        # Even a full overwrite verifies the current authenticated version first.
        plain = self._decode(p)
        plain = plain[:offset] + data + plain[offset + len(data):]
        if p.version >= 2**64 - 1:
            raise OverflowError("Version exhausted: renew the generation or reallocate")
        new = replace(p, version=p.version + 1)
        old_raw = self.ram[p.slot]
        self.security_metrics["write_attempts"] += 1
        if pid in self._failed_writes:
            self.security_metrics["write_retries"] += 1
        try:
            raw = self._encode(new, plain)
            self._memory()
            self.ram[p.slot] = raw
            self.pages[p.pid] = new
        except Exception as exc:
            outcome = self._publication_outcome(pid, p, new)
            if outcome == "NOT_PUBLISHED":
                self._failed_writes.add(pid)
                self.security_metrics["writes_aborted"] += 1
                try:
                    if self.ram.get(p.slot) != old_raw:
                        self.ram[p.slot] = old_raw
                        self._memory()
                except Exception as restore_exc:
                    self._stopped = "write restoration failed"
                    raise TransactionFailure("NOT_PUBLISHED", exc, [restore_exc]) from exc
                raise
            if outcome == "COMMITTED" and self._published_record_matches(p.slot, raw):
                self.security_metrics["committed_write_exceptions"] += 1
                self._finish_write(new, actor, exc)
                raise TransactionFailure("COMMITTED", exc) from exc
            self._stop_unknown(exc)
        self._finish_write(new, actor)

    def _record(self, p, kind, actor):
        p.accesses += 1
        p.last_access_tick = self.clock
        p.last_access_kind = kind[:-1]
        p.last_actor = actor
        self.metrics[kind] += 1
        self.metrics["protected_accesses"] += int(p.level > 0)
        self.metrics[f"level_{p.level}_accesses"] += 1

    def _bounds(self, offset, length):
        _integer("Offset", offset, maximum=self.page_size)
        _integer("Length", length, maximum=self.page_size)
        if offset + length > self.page_size:
            raise ValueError("Access must lie within a single page")

    def set_context(self, pid, elevated):
        """Trusted supervisor signal, never a caller-supplied privilege override."""
        elevated = _context(elevated)
        p = self._get(pid)
        p.context = int(elevated)
        self._event("context_update", p, elevated=p.context)
        if self.mode == "adaptive":
            self._charge("risk")
        self._promote(p)

    def settle(self, pid):
        """Trusted clean-window certification. No automatic downgrade by attackers."""
        p = self._get(pid)
        if self.mode != "adaptive" or self.clock - p.changed < self.cooldown:
            return False
        # Remove probe contribution only after a supervisor-certified clean window.
        assessment = self._evaluate_risk(p, probes=0)
        target = max(p.sensitivity, assessment["target_level"])
        self._charge("risk")
        if target < p.level:
            self._migrate(p, target, "certified_downgrade", risk=assessment["score"])
        self.pages[pid].probes = 0
        return True

    def release(self, pid, reason="release"):
        """Trusted lifecycle API. Logical key retirement, not Python zeroization."""
        self._ensure_available()
        _integer("Page ID", pid, maximum=2**64 - 1)
        if pid not in self.pages:
            raise PageUnavailable("Already released")
        p = self.pages.pop(pid)
        self.ram[p.slot] = b"\0" * len(self.ram[p.slot])
        self._memory()
        self._retire_key(p)
        p.state = "RELEASED"
        self.metrics["releases"] += 1
        self._event(reason, p)

    def raw_dump(self):
        """Adversarial DRAM view excludes controller metadata and keys."""
        # Fail-stop cannot suppress the external DRAM adversary's view.
        return dict(self.ram)

    def tamper(self, pid, byte=0):
        p = self._get(pid)
        _integer("Raw byte offset", byte, maximum=len(self.ram[p.slot]) - 1)
        raw = bytearray(self.ram[p.slot])
        raw[byte] ^= 1
        self.ram[p.slot] = bytes(raw)
        self.audit_metrics["tamper_events_injected"] += 1
        if p.level >= 2:
            self.audit_metrics["unusual_protected_page_events"] += 1
        self._event("tamper_injected", p, byte=byte, protected=p.level >= 2)

    def replay(self, pid, saved_record):
        """Replace one fixed-size RAM record; malformed inputs are model errors."""
        p = self._get(pid)
        raw = _payload("Saved record", saved_record)
        if len(raw) != self._record_size(p):
            raise ValueError(f"Saved record must contain exactly {self._record_size(p)} bytes")
        self.ram[p.slot] = raw
        self.audit_metrics["replay_events_injected"] += 1
        self._event("replay_injected", p, record_bytes=len(raw))

    def _record_size(self, p):
        return self.page_size + (16 if p.level >= 2 else 0)

    def summary(self):
        # Stable reference summary. Extended metadata is in detailed_summary().
        active = list(self.pages.values())
        return dict(mode=self.mode, tick=self.clock, **dict(self.metrics),
                    live_pages=len(active), page_size=self.page_size,
                    trusted_metadata_bytes=64 * len(active),
                    trusted_key_bytes=32 * sum(p.key is not None for p in active),
                    authentication_tag_bytes=16 * sum(p.level >= 2 for p in active),
                    migration_reserve_bytes=self.page_size + 16,
                    data_bytes=len(active) * self.page_size)

    def page_metadata(self, pid):
        """Return a safe PSMT view without exposing cryptographic key bytes."""
        p = self._get(pid)
        return dict(page_id=p.pid, physical_frame=p.slot, owner=p.owner,
                    sensitivity=p.sensitivity, protection_level=p.level,
                    previous_level=p.previous_level, risk_score=p.last_risk,
                    denied_probe_count=p.probes, access_count=p.accesses,
                    last_access_tick=p.last_access_tick,
                    last_access_kind=p.last_access_kind, last_actor=p.last_actor,
                    context_flag=p.context, key_id=p.key_id, key_epoch=p.epoch,
                    version=p.version, nonce_sequence=p.nonce_sequence, expires_tick=p.expires, state=p.state,
                    transition_count=p.transition_count,
                    last_transition_reason=p.last_reason)

    def key_lifecycle(self):
        """Return key identifiers and lifecycle states, never key material."""
        return {key_id: dict(record) for key_id, record in sorted(self.key_registry.items())}

    def detailed_summary(self):
        """Extended audit view used by the teacher-package experiments."""
        result = self.summary()
        result.update({name: value for name, value in sorted(self.audit_metrics.items())})
        result.update(active_key_records=sum(r["status"] == "ACTIVE"
                                             for r in self.key_registry.values()),
                      psmt_extended_bytes=112 * len(self.pages),
                      physical_capacity_bytes=self.capacity * self.page_size,
                      risk_threshold_0_to_1=self.risk_config.thresholds[0],
                      risk_threshold_1_to_2=self.risk_config.thresholds[1],
                      risk_threshold_2_to_3=self.risk_config.thresholds[2])
        return result
