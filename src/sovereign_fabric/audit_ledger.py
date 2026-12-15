"""Hash-Chained SHA-256 Tamper-Evident Agent Execution Audit Ledger.

Records every multi-agent transition, MCP tool invocation, and guardrail check
into an append-only SHA-256 hash chain with RFC 6962 domain-separated Merkle roots
and NIST FIPS 203 (ML-KEM-768) post-quantum envelope sealing.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from .pqc_envelope import HybridPQCEnvelope, KEMKeyPair, PQCSealedPayload

GENESIS_PREV_HASH = "0" * 64


class LedgerTamperError(ValueError):
    """Raised when audit chain hash linkage or Merkle verification fails."""


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(slots=True)
class AuditEntry:
    """Single hash-chained audit record in an agent execution ledger."""

    index: int
    timestamp_utc: str
    trace_id: str
    agent_id: str
    action: str
    payload: dict[str, Any]
    payload_sha256: str
    prev_hash: str
    entry_hash: str

    def compute_expected_payload_hash(self) -> str:
        return _sha256_hex(_canonical_json_bytes(self.payload))

    def compute_expected_entry_hash(self) -> str:
        header = {
            "index": self.index,
            "timestamp_utc": self.timestamp_utc,
            "trace_id": self.trace_id,
            "agent_id": self.agent_id,
            "action": self.action,
            "payload_sha256": self.payload_sha256,
            "prev_hash": self.prev_hash,
        }
        return _sha256_hex(b"AUDIT-ENTRY-V1:" + _canonical_json_bytes(header))

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp_utc": self.timestamp_utc,
            "trace_id": self.trace_id,
            "agent_id": self.agent_id,
            "action": self.action,
            "payload": copy.deepcopy(self.payload),
            "payload_sha256": self.payload_sha256,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AuditEntry":
        return cls(
            index=int(raw["index"]),
            timestamp_utc=str(raw["timestamp_utc"]),
            trace_id=str(raw["trace_id"]),
            agent_id=str(raw["agent_id"]),
            action=str(raw["action"]),
            payload=dict(raw["payload"]),
            payload_sha256=str(raw["payload_sha256"]),
            prev_hash=str(raw["prev_hash"]),
            entry_hash=str(raw["entry_hash"]),
        )


@dataclass(frozen=True, slots=True)
class LedgerVerificationReport:
    """Structured result of audit chain and Merkle tree verification."""

    valid: bool
    entry_count: int
    head_hash: str
    merkle_root: str
    corrupted_index: int | None = None
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entry_count": self.entry_count,
            "head_hash": self.head_hash,
            "merkle_root": self.merkle_root,
            "corrupted_index": self.corrupted_index,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True, slots=True)
class SealedAuditBundle:
    """Post-quantum sealed container holding a tamper-evident audit ledger."""

    ledger_id: str
    entry_count: int
    head_hash: str
    merkle_root: str
    pqc_envelope: PQCSealedPayload

    def to_dict(self) -> dict[str, Any]:
        return {
            "ledger_id": self.ledger_id,
            "entry_count": self.entry_count,
            "head_hash": self.head_hash,
            "merkle_root": self.merkle_root,
            "pqc_envelope": self.pqc_envelope.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SealedAuditBundle":
        return cls(
            ledger_id=str(raw["ledger_id"]),
            entry_count=int(raw["entry_count"]),
            head_hash=str(raw["head_hash"]),
            merkle_root=str(raw["merkle_root"]),
            pqc_envelope=PQCSealedPayload.from_dict(raw["pqc_envelope"]),
        )


@dataclass(slots=True)
class AuditLedger:
    """Append-only SHA-256 hash-chained ledger with Merkle & PQC sealing support."""

    ledger_id: str = "sovereign-audit-ledger"
    _entries: list[AuditEntry] = field(default_factory=list, init=False)

    @property
    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def head_hash(self) -> str:
        return self._entries[-1].entry_hash if self._entries else GENESIS_PREV_HASH

    def append(
        self,
        *,
        trace_id: str,
        agent_id: str,
        action: str,
        payload: dict[str, Any],
        timestamp_utc: str | None = None,
    ) -> AuditEntry:
        """Append a new canonically hashed record linked to the previous head hash."""
        idx = len(self._entries)
        prev = self.head_hash
        ts = timestamp_utc or dt.datetime.now(dt.timezone.utc).isoformat()
        clean_payload = copy.deepcopy(payload)
        payload_digest = _sha256_hex(_canonical_json_bytes(clean_payload))

        provisional = AuditEntry(
            index=idx,
            timestamp_utc=ts,
            trace_id=trace_id,
            agent_id=agent_id,
            action=action,
            payload=clean_payload,
            payload_sha256=payload_digest,
            prev_hash=prev,
            entry_hash="",
        )
        entry_digest = provisional.compute_expected_entry_hash()
        final_entry = AuditEntry(
            index=idx,
            timestamp_utc=ts,
            trace_id=trace_id,
            agent_id=agent_id,
            action=action,
            payload=clean_payload,
            payload_sha256=payload_digest,
            prev_hash=prev,
            entry_hash=entry_digest,
        )
        self._entries.append(final_entry)
        return final_entry

    def compute_merkle_root(self) -> str:
        """Compute RFC 6962 domain-separated binary SHA-256 Merkle root."""
        if not self._entries:
            return _sha256_hex(b"EMPTY-MERKLE-TREE-V1")

        level: list[bytes] = [
            hashlib.sha256(b"\x00" + bytes.fromhex(e.entry_hash)).digest()
            for e in self._entries
        ]
        while len(level) > 1:
            next_level: list[bytes] = []
            for i in range(0, len(level), 2):
                left = level[i]
                if i + 1 < len(level):
                    right = level[i + 1]
                    combined = hashlib.sha256(b"\x01" + left + right).digest()
                else:
                    combined = left
                next_level.append(combined)
            level = next_level
        return level[0].hex()

    def verify_integrity(self, *, strict: bool = False) -> LedgerVerificationReport:
        """Verify every link, payload digest, and entry hash across the chain."""
        expected_prev = GENESIS_PREV_HASH
        for idx, entry in enumerate(self._entries):
            if entry.index != idx:
                report = LedgerVerificationReport(
                    valid=False,
                    entry_count=len(self._entries),
                    head_hash=self.head_hash,
                    merkle_root=self.compute_merkle_root(),
                    corrupted_index=idx,
                    failure_reason=f"Non-sequential entry index {entry.index} at position {idx}.",
                )
                if strict:
                    raise LedgerTamperError(report.failure_reason)
                return report

            if not hmac.compare_digest(entry.prev_hash, expected_prev):
                report = LedgerVerificationReport(
                    valid=False,
                    entry_count=len(self._entries),
                    head_hash=self.head_hash,
                    merkle_root=self.compute_merkle_root(),
                    corrupted_index=idx,
                    failure_reason=f"Broken prev_hash chain link at entry {idx}.",
                )
                if strict:
                    raise LedgerTamperError(report.failure_reason)
                return report

            recomputed_payload_hash = entry.compute_expected_payload_hash()
            if not hmac.compare_digest(entry.payload_sha256, recomputed_payload_hash):
                report = LedgerVerificationReport(
                    valid=False,
                    entry_count=len(self._entries),
                    head_hash=self.head_hash,
                    merkle_root=self.compute_merkle_root(),
                    corrupted_index=idx,
                    failure_reason=f"Payload SHA-256 mismatch (tampered payload) at entry {idx}.",
                )
                if strict:
                    raise LedgerTamperError(report.failure_reason)
                return report

            recomputed_entry_hash = entry.compute_expected_entry_hash()
            if not hmac.compare_digest(entry.entry_hash, recomputed_entry_hash):
                report = LedgerVerificationReport(
                    valid=False,
                    entry_count=len(self._entries),
                    head_hash=self.head_hash,
                    merkle_root=self.compute_merkle_root(),
                    corrupted_index=idx,
                    failure_reason=f"Entry SHA-256 signature mismatch at entry {idx}.",
                )
                if strict:
                    raise LedgerTamperError(report.failure_reason)
                return report

            expected_prev = entry.entry_hash

        return LedgerVerificationReport(
            valid=True,
            entry_count=len(self._entries),
            head_hash=self.head_hash,
            merkle_root=self.compute_merkle_root(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ledger_id": self.ledger_id,
            "entry_count": len(self._entries),
            "head_hash": self.head_hash,
            "merkle_root": self.compute_merkle_root(),
            "entries": [e.to_dict() for e in self._entries],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AuditLedger":
        ledger = cls(ledger_id=str(raw.get("ledger_id", "sovereign-audit-ledger")))
        ledger._entries = [AuditEntry.from_dict(item) for item in raw.get("entries", [])]
        return ledger

    def seal_to_pqc_bundle(
        self,
        envelope: HybridPQCEnvelope,
        keypair: KEMKeyPair,
    ) -> SealedAuditBundle:
        """Verify ledger integrity and seal inside a NIST FIPS 203 ML-KEM-768 envelope."""
        report = self.verify_integrity(strict=True)
        aad = _canonical_json_bytes(
            {
                "ledger_id": self.ledger_id,
                "entry_count": report.entry_count,
                "head_hash": report.head_hash,
                "merkle_root": report.merkle_root,
            }
        )
        plaintext = _canonical_json_bytes(self.to_dict())
        sealed = envelope.seal(
            plaintext,
            recipient_public_key=keypair.public_key,
            key_id=keypair.key_id,
            aad=aad,
        )
        return SealedAuditBundle(
            ledger_id=self.ledger_id,
            entry_count=report.entry_count,
            head_hash=report.head_hash,
            merkle_root=report.merkle_root,
            pqc_envelope=sealed,
        )

    @classmethod
    def open_and_verify_pqc_bundle(
        cls,
        bundle: SealedAuditBundle,
        envelope: HybridPQCEnvelope,
        keypair: KEMKeyPair,
    ) -> tuple["AuditLedger", LedgerVerificationReport]:
        """Decapsulate PQC bundle, verify AAD + HMAC, and re-verify hash chain & Merkle root."""
        expected_aad = _canonical_json_bytes(
            {
                "ledger_id": bundle.ledger_id,
                "entry_count": bundle.entry_count,
                "head_hash": bundle.head_hash,
                "merkle_root": bundle.merkle_root,
            }
        )
        plaintext = envelope.open(
            bundle.pqc_envelope,
            recipient_secret_key=keypair.secret_key,
            recipient_public_key=keypair.public_key,
            expected_aad=expected_aad,
        )
        decoded = json.loads(plaintext.decode("utf-8"))
        ledger = cls.from_dict(decoded)
        report = ledger.verify_integrity(strict=True)
        if not hmac.compare_digest(report.merkle_root, bundle.merkle_root):
            raise LedgerTamperError(
                "Decrypted ledger Merkle root does not match bundle header commitment."
            )
        if not hmac.compare_digest(report.head_hash, bundle.head_hash):
            raise LedgerTamperError(
                "Decrypted ledger head hash does not match bundle header commitment."
            )
        return ledger, report
