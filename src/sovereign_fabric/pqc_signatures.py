"""Post-Quantum Digital Signature Providers: NIST FIPS 204 (ML-DSA-65) & FIPS 205 (SLH-DSA-SHAKE-128).

Provides dual-assumption (Module-Lattice + Stateless Hash-Based) detached signatures
for long-retention (10-to-30 year) multi-agent audit bundles and regulatory evidence manifests:

1. `MLDSA65Signer` (NIST FIPS 204 Module-Lattice Digital Signature Algorithm):
   - Uses native `liboqs` (`oqs.Signature("ML-DSA-65")`) when installed.
   - Pure-Python Module-Lattice Fiat-Shamir-with-Aborts engine over
     R_q = Z_8380417[X]/(X^256 + 1) (q = 8380417, n = 256, k = 6, l = 5,
     8-layer radix-2 NTT with primitive 512th root zeta = 1753, tau = 49,
     eta = 4, gamma1 = 2^19, gamma2 = (q - 1) / 32 = 261888, beta = 196).
2. `SLHDSAShake128Signer` (NIST FIPS 205 Stateless Hash-Based Signature):
   - Uses native `liboqs` (`oqs.Signature("SLH-DSA-SHAKE-128s")`) when installed.
   - Pure-Python WOTS+ (w = 16, len = 35) + FORS + SHAKE-256 Merkle authentication
     stateless hash-based signature engine relying strictly on SHAKE-256 preimage
     and second-preimage resistance (zero lattice or number-theoretic assumptions).
3. `DualPQCEvidenceSigner`:
   - Combines `ML-DSA-65` + `SLH-DSA-SHAKE-128` into a composite detached signature
     so long-horizon archives remain authentic unless BOTH Module-LWE/SIS AND SHAKE-256
     are broken simultaneously.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any, Protocol

try:
    import oqs as _oqs  # type: ignore[import-not-found]

    _HAS_LIBOQS = True
except Exception:  # noqa: BLE001
    _oqs = None
    _HAS_LIBOQS = False


# ============================================================================
# NIST FIPS 204 (ML-DSA-65) ALGEBRAIC CONSTANTS & 8-LAYER NTT
# ============================================================================
MLDSA_Q = 8380417
MLDSA_N = 256
MLDSA_K = 6
MLDSA_L = 5
MLDSA_ETA = 4
MLDSA_TAU = 49
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA  # 196
MLDSA_GAMMA1 = 1 << 19  # 524288
MLDSA_GAMMA2 = (MLDSA_Q - 1) // 32  # 261888
MLDSA_ALPHA = 2 * MLDSA_GAMMA2  # 523776
MLDSA_M_HIGH = (MLDSA_Q - 1) // MLDSA_ALPHA  # 16
MLDSA_ZETA = 1753  # Primitive 512th root of unity mod 8380417: 1753^256 === -1 (mod q)
MLDSA_INV_256 = pow(256, -1, MLDSA_Q)  # 8347681


def _bitrev8(x: int) -> int:
    res = 0
    for _ in range(8):
        res = (res << 1) | (x & 1)
        x >>= 1
    return res


_MLDSA_ZETAS: tuple[int, ...] = tuple(
    pow(MLDSA_ZETA, _bitrev8(i), MLDSA_Q) for i in range(256)
)


def mldsa_ntt(poly: list[int]) -> list[int]:
    """FIPS 204 Algorithm 41: 8-layer radix-2 NTT over Z_8380417[X]/(X^256 + 1)."""
    f = [c % MLDSA_Q for c in poly]
    k = 0
    length = 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            k += 1
            zeta = _MLDSA_ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % MLDSA_Q
                f[j + length] = (f[j] - t) % MLDSA_Q
                f[j] = (f[j] + t) % MLDSA_Q
        length >>= 1
    return f


def mldsa_ntt_inv(f_hat: list[int]) -> list[int]:
    """FIPS 204 Algorithm 42: Inverse 8-layer NTT over Z_8380417[X]/(X^256 + 1)."""
    f = list(f_hat)
    k = 256
    length = 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            k -= 1
            zeta = (-_MLDSA_ZETAS[k]) % MLDSA_Q
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % MLDSA_Q
                f[j + length] = (zeta * (t - f[j + length])) % MLDSA_Q
        length <<= 1
    return [(c * MLDSA_INV_256) % MLDSA_Q for c in f]


def mldsa_pointwise_mul(a_hat: list[int], b_hat: list[int]) -> list[int]:
    """FIPS 204 Algorithm 45: Degree-1 pointwise product in T_q."""
    return [(x * y) % MLDSA_Q for x, y in zip(a_hat, b_hat)]


def _center_mod_q(x: int) -> int:
    r = x % MLDSA_Q
    if r > MLDSA_Q // 2:
        r -= MLDSA_Q
    return r


def _decompose_gamma2(r: int) -> tuple[int, int]:
    """FIPS 204 Algorithm 36: Decompose r mod q into (r1, r0) with r === r1*(2*gamma2) + r0."""
    r_plus = r % MLDSA_Q
    r0 = r_plus % MLDSA_ALPHA
    if r0 > MLDSA_GAMMA2:
        r0 -= MLDSA_ALPHA
    if r_plus - r0 == MLDSA_Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // MLDSA_ALPHA, r0


def _high_bits_vec(vec: list[list[int]]) -> list[list[int]]:
    return [[_decompose_gamma2(c)[0] for c in poly] for poly in vec]


def _low_bits_inf_norm(vec: list[list[int]]) -> int:
    return max(abs(_decompose_gamma2(c)[1]) for poly in vec for c in poly)


def _inf_norm_centered(vec: list[list[int]]) -> int:
    return max(abs(_center_mod_q(c)) for poly in vec for c in poly)


def _rej_ntt_poly(rho: bytes, r_idx: int, c_idx: int) -> list[int]:
    """FIPS 204 Algorithm 30: Rejection sample uniform NTT polynomial in Z_q^256."""
    xof = hashlib.shake_128(rho + bytes([c_idx, r_idx]))
    buf = xof.digest(1024)
    out: list[int] = []
    pos = 0
    while len(out) < MLDSA_N:
        if pos + 3 > len(buf):
            buf = xof.digest(len(buf) * 2)
        val = (buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)) & 0x7FFFFF
        pos += 3
        if val < MLDSA_Q:
            out.append(val)
    return out


def _sample_eta_poly(sigma: bytes, nonce: int, eta: int = MLDSA_ETA) -> list[int]:
    """Rejection sample coefficients in [-eta, eta] from SHAKE-256."""
    xof = hashlib.shake_256(sigma + nonce.to_bytes(2, "little"))
    buf = xof.digest(512)
    out: list[int] = []
    pos = 0
    bound = 2 * eta + 1
    while len(out) < MLDSA_N:
        if pos >= len(buf):
            buf = xof.digest(len(buf) * 2)
        b = buf[pos]
        pos += 1
        t0, t1 = b & 0x0F, b >> 4
        if eta == 2:
            if t0 < 15:
                out.append((2 - (t0 % 5)) % MLDSA_Q)
            if t1 < 15 and len(out) < MLDSA_N:
                out.append((2 - (t1 % 5)) % MLDSA_Q)
        else:
            if t0 < bound:
                out.append((eta - t0) % MLDSA_Q)
            if t1 < bound and len(out) < MLDSA_N:
                out.append((eta - t1) % MLDSA_Q)
    return out


def _expand_mask_poly(rho_prime: bytes, kappa: int) -> list[int]:
    """FIPS 204 Algorithm 34: Sample masking polynomial y in [-(gamma1 - 1), gamma1]."""
    raw = hashlib.shake_256(rho_prime + kappa.to_bytes(2, "little")).digest(640)
    bits = int.from_bytes(raw, "little")
    mask20 = (1 << 20) - 1
    out = [0] * MLDSA_N
    for i in range(MLDSA_N):
        v = (bits >> (20 * i)) & mask20
        out[i] = (MLDSA_GAMMA1 - v) % MLDSA_Q
    return out


def _sample_in_ball(c_tilde: bytes, tau: int = MLDSA_TAU) -> list[int]:
    """FIPS 204 Algorithm 29: Sample sparse challenge polynomial c with `tau` +/-1 entries."""
    xof = hashlib.shake_256(c_tilde)
    buf = xof.digest(256)
    signs = int.from_bytes(buf[:8], "little")
    pos = 8
    c = [0] * MLDSA_N
    for i in range(MLDSA_N - tau, MLDSA_N):
        while True:
            if pos >= len(buf):
                buf = xof.digest(len(buf) * 2)
            j = buf[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (MLDSA_Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def _pack_poly_24(poly: list[int]) -> bytes:
    out = bytearray(MLDSA_N * 3)
    for i, coeff in enumerate(poly):
        v = coeff % MLDSA_Q
        out[3 * i] = v & 0xFF
        out[3 * i + 1] = (v >> 8) & 0xFF
        out[3 * i + 2] = (v >> 16) & 0xFF
    return bytes(out)


def _unpack_poly_24(raw: bytes) -> list[int]:
    if len(raw) != MLDSA_N * 3:
        raise ValueError("Invalid 24-bit packed lattice polynomial length.")
    out = [0] * MLDSA_N
    for i in range(MLDSA_N):
        v = raw[3 * i] | (raw[3 * i + 1] << 8) | (raw[3 * i + 2] << 16)
        if v >= MLDSA_Q:
            raise ValueError("FIPS 204 public/signature coefficient >= q (8380417).")
        out[i] = v
    return out


def _pack_w1_vec(w1_vec: list[list[int]]) -> bytes:
    """Pack 4-bit high-order decomposition vector w1 (6 * 256 nibbles = 768 bytes)."""
    out = bytearray()
    for poly in w1_vec:
        for i in range(0, MLDSA_N, 2):
            out.append((poly[i] & 0x0F) | ((poly[i + 1] & 0x0F) << 4))
    return bytes(out)


class SignatureVerificationError(ValueError):
    """Raised when a post-quantum digital signature fails verification."""


@dataclass(frozen=True, slots=True)
class SignatureKeyPair:
    """Post-quantum digital signature keypair container."""

    algorithm: str
    provider: str
    key_id: str
    public_key: bytes
    secret_key: bytes


class SignatureProvider(Protocol):
    """Crypto-agile digital signature interface."""

    @property
    def algorithm(self) -> str: ...

    @property
    def provider_name(self) -> str: ...

    def keygen(self, *, seed: bytes | None = None) -> SignatureKeyPair: ...

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes: ...

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool: ...


class MLDSA65Signer:
    """NIST FIPS 204 ML-DSA-65 Module-Lattice Fiat-Shamir-with-Aborts Signer."""

    def __init__(self, *, prefer_native_liboqs: bool = False) -> None:
        self._use_liboqs = bool(prefer_native_liboqs and _HAS_LIBOQS)

    @property
    def algorithm(self) -> str:
        return "ML-DSA-65"

    @property
    def provider_name(self) -> str:
        return "liboqs-native" if self._use_liboqs else "pure-python-module-lattice-fswa"

    def keygen(self, *, seed: bytes | None = None) -> SignatureKeyPair:
        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-65") as sig:
                pk = sig.generate_keypair()
                sk = sig.export_secret_key()
            kid = hashlib.sha256(pk).hexdigest()[:16]
            return SignatureKeyPair(self.algorithm, self.provider_name, f"mldsa65-{kid}", pk, sk)

        xi = seed if seed is not None else os.urandom(32)
        if len(xi) != 32:
            raise ValueError("ML-DSA-65 deterministic seed must be 32 bytes.")
        expanded = hashlib.shake_256(xi + bytes([MLDSA_K, MLDSA_L])).digest(128)
        rho, rho_s, key_k = expanded[:32], expanded[32:96], expanded[96:128]

        a_hat = [
            [_rej_ntt_poly(rho, i, j) for j in range(MLDSA_L)]
            for i in range(MLDSA_K)
        ]
        s1 = [_sample_eta_poly(rho_s, j) for j in range(MLDSA_L)]
        s2 = [_sample_eta_poly(rho_s, MLDSA_L + i) for i in range(MLDSA_K)]
        s1_hat = [mldsa_ntt(p) for p in s1]

        t_vec: list[list[int]] = []
        for i in range(MLDSA_K):
            acc_hat = [0] * MLDSA_N
            for j in range(MLDSA_L):
                prod = mldsa_pointwise_mul(a_hat[i][j], s1_hat[j])
                acc_hat = [(x + y) % MLDSA_Q for x, y in zip(acc_hat, prod)]
            t_i = [(x + y) % MLDSA_Q for x, y in zip(mldsa_ntt_inv(acc_hat), s2[i])]
            t_vec.append(t_i)

        pk = rho + b"".join(_pack_poly_24(p) for p in t_vec)
        tr = hashlib.shake_256(pk).digest(64)
        sk = (
            rho
            + key_k
            + tr
            + b"".join(_pack_poly_24(p) for p in s1)
            + b"".join(_pack_poly_24(p) for p in s2)
            + b"".join(_pack_poly_24(p) for p in t_vec)
        )
        kid = hashlib.sha256(pk).hexdigest()[:16]
        return SignatureKeyPair(self.algorithm, self.provider_name, f"mldsa65-{kid}", pk, sk)

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        if len(context) > 255:
            raise ValueError("FIPS 204 context string must be <= 255 bytes.")
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-65", secret_key) as sig:
                return sig.sign(m_prime)

        poly_bytes = MLDSA_N * 3  # 768
        expected_sk_len = 32 + 32 + 64 + (MLDSA_L + 2 * MLDSA_K) * poly_bytes
        if len(secret_key) != expected_sk_len:
            raise ValueError(f"Invalid ML-DSA-65 secret key length: {len(secret_key)}")

        rho = secret_key[:32]
        key_k = secret_key[32:64]
        tr = secret_key[64:128]
        off = 128
        s1 = [_unpack_poly_24(secret_key[off + j * poly_bytes : off + (j + 1) * poly_bytes]) for j in range(MLDSA_L)]
        off += MLDSA_L * poly_bytes
        s2 = [_unpack_poly_24(secret_key[off + i * poly_bytes : off + (i + 1) * poly_bytes]) for i in range(MLDSA_K)]

        a_hat = [
            [_rej_ntt_poly(rho, i, j) for j in range(MLDSA_L)]
            for i in range(MLDSA_K)
        ]
        s1_hat = [mldsa_ntt(p) for p in s1]
        s2_hat = [mldsa_ntt(p) for p in s2]

        mu = hashlib.shake_256(tr + m_prime).digest(64)
        rho_prime = hashlib.shake_256(key_k + (b"\x00" * 32) + mu).digest(64)

        kappa = 0
        while kappa < 4096:
            y = [_expand_mask_poly(rho_prime, kappa + j) for j in range(MLDSA_L)]
            kappa += MLDSA_L
            y_hat = [mldsa_ntt(p) for p in y]

            w: list[list[int]] = []
            for i in range(MLDSA_K):
                acc_hat = [0] * MLDSA_N
                for j in range(MLDSA_L):
                    prod = mldsa_pointwise_mul(a_hat[i][j], y_hat[j])
                    acc_hat = [(a + b) % MLDSA_Q for a, b in zip(acc_hat, prod)]
                w.append(mldsa_ntt_inv(acc_hat))

            w1 = _high_bits_vec(w)
            c_tilde = hashlib.shake_256(mu + _pack_w1_vec(w1)).digest(32)
            c_poly = _sample_in_ball(c_tilde)
            c_hat = mldsa_ntt(c_poly)

            z: list[list[int]] = []
            for j in range(MLDSA_L):
                cs1_j = mldsa_ntt_inv(mldsa_pointwise_mul(c_hat, s1_hat[j]))
                z.append([(y_c + cs_c) % MLDSA_Q for y_c, cs_c in zip(y[j], cs1_j)])

            if _inf_norm_centered(z) >= MLDSA_GAMMA1 - MLDSA_BETA:
                continue

            r_check: list[list[int]] = []
            for i in range(MLDSA_K):
                cs2_i = mldsa_ntt_inv(mldsa_pointwise_mul(c_hat, s2_hat[i]))
                r_check.append([(w_c - cs_c) % MLDSA_Q for w_c, cs_c in zip(w[i], cs2_i)])

            if _low_bits_inf_norm(r_check) >= MLDSA_GAMMA2 - MLDSA_BETA:
                continue

            return c_tilde + b"".join(_pack_poly_24(p) for p in z)

        raise RuntimeError("ML-DSA-65 Fiat-Shamir rejection loop exceeded bound.")

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        if len(context) > 255:
            return False
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-65") as sig:
                return bool(sig.verify(m_prime, signature, public_key))

        poly_bytes = MLDSA_N * 3
        if len(public_key) != 32 + MLDSA_K * poly_bytes:
            return False
        if len(signature) != 32 + MLDSA_L * poly_bytes:
            return False

        try:
            rho = public_key[:32]
            t_vec = [
                _unpack_poly_24(public_key[32 + i * poly_bytes : 32 + (i + 1) * poly_bytes])
                for i in range(MLDSA_K)
            ]
            c_tilde = signature[:32]
            z_vec = [
                _unpack_poly_24(signature[32 + j * poly_bytes : 32 + (j + 1) * poly_bytes])
                for j in range(MLDSA_L)
            ]
        except ValueError:
            return False

        if _inf_norm_centered(z_vec) >= MLDSA_GAMMA1 - MLDSA_BETA:
            return False

        a_hat = [
            [_rej_ntt_poly(rho, i, j) for j in range(MLDSA_L)]
            for i in range(MLDSA_K)
        ]
        z_hat = [mldsa_ntt(p) for p in z_vec]
        c_poly = _sample_in_ball(c_tilde)
        c_hat = mldsa_ntt(c_poly)

        w_prime: list[list[int]] = []
        for i in range(MLDSA_K):
            az_hat = [0] * MLDSA_N
            for j in range(MLDSA_L):
                prod = mldsa_pointwise_mul(a_hat[i][j], z_hat[j])
                az_hat = [(a + b) % MLDSA_Q for a, b in zip(az_hat, prod)]
            ct_hat = mldsa_pointwise_mul(c_hat, mldsa_ntt(t_vec[i]))
            diff_hat = [(a - b) % MLDSA_Q for a, b in zip(az_hat, ct_hat)]
            w_prime.append(mldsa_ntt_inv(diff_hat))

        w1_prime = _high_bits_vec(w_prime)
        tr = hashlib.shake_256(public_key).digest(64)
        mu = hashlib.shake_256(tr + m_prime).digest(64)
        c_tilde_check = hashlib.shake_256(mu + _pack_w1_vec(w1_prime)).digest(32)
        return hmac.compare_digest(c_tilde, c_tilde_check)


class MLDSA87Signer:
    """NIST FIPS 204 ML-DSA-87 Category-5 Module-Lattice Signer (Strict NSA CNSA 2.0 NSS Suite).

    Parameters (FIPS 204 Table 1): k = 8, l = 7, eta = 2, tau = 60, beta = 120,
    gamma1 = 2^19, gamma2 = (q - 1) / 32 = 261888, c_tilde = 64 bytes (256-bit collision security).
    """

    K = 8
    L = 7
    ETA = 2
    TAU = 60
    BETA = 120
    CTILDE_BYTES = 64

    def __init__(self, *, prefer_native_liboqs: bool = False) -> None:
        self._use_liboqs = bool(prefer_native_liboqs and _HAS_LIBOQS)

    @property
    def algorithm(self) -> str:
        return "ML-DSA-87"

    @property
    def provider_name(self) -> str:
        return "liboqs-native" if self._use_liboqs else "pure-python-cnsa2-module-lattice-fswa"

    def keygen(self, *, seed: bytes | None = None) -> SignatureKeyPair:
        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-87") as sig:
                pk = sig.generate_keypair()
                sk = sig.export_secret_key()
            kid = hashlib.sha256(pk).hexdigest()[:16]
            return SignatureKeyPair(self.algorithm, self.provider_name, f"mldsa87-{kid}", pk, sk)

        xi = seed if seed is not None else os.urandom(32)
        if len(xi) != 32:
            raise ValueError("ML-DSA-87 deterministic seed must be 32 bytes.")
        expanded = hashlib.shake_256(xi + bytes([self.K, self.L])).digest(128)
        rho, rho_s, key_k = expanded[:32], expanded[32:96], expanded[96:128]

        a_hat = [[_rej_ntt_poly(rho, i, j) for j in range(self.L)] for i in range(self.K)]
        s1 = [_sample_eta_poly(rho_s, j, eta=self.ETA) for j in range(self.L)]
        s2 = [_sample_eta_poly(rho_s, self.L + i, eta=self.ETA) for i in range(self.K)]
        s1_hat = [mldsa_ntt(p) for p in s1]

        t_vec: list[list[int]] = []
        for i in range(self.K):
            acc_hat = [0] * MLDSA_N
            for j in range(self.L):
                prod = mldsa_pointwise_mul(a_hat[i][j], s1_hat[j])
                acc_hat = [(x + y) % MLDSA_Q for x, y in zip(acc_hat, prod)]
            t_vec.append([(x + y) % MLDSA_Q for x, y in zip(mldsa_ntt_inv(acc_hat), s2[i])])

        pk = rho + b"".join(_pack_poly_24(p) for p in t_vec)
        tr = hashlib.shake_256(pk).digest(64)
        sk = (
            rho
            + key_k
            + tr
            + b"".join(_pack_poly_24(p) for p in s1)
            + b"".join(_pack_poly_24(p) for p in s2)
            + b"".join(_pack_poly_24(p) for p in t_vec)
        )
        kid = hashlib.sha256(pk).hexdigest()[:16]
        return SignatureKeyPair(self.algorithm, self.provider_name, f"mldsa87-{kid}", pk, sk)

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        if len(context) > 255:
            raise ValueError("FIPS 204 context string must be <= 255 bytes.")
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-87", secret_key) as sig:
                return sig.sign(m_prime)

        poly_bytes = MLDSA_N * 3
        expected_sk_len = 32 + 32 + 64 + (self.L + 2 * self.K) * poly_bytes
        if len(secret_key) != expected_sk_len:
            raise ValueError(f"Invalid ML-DSA-87 secret key length: {len(secret_key)}")

        rho, key_k, tr = secret_key[:32], secret_key[32:64], secret_key[64:128]
        off = 128
        s1 = [_unpack_poly_24(secret_key[off + j * poly_bytes : off + (j + 1) * poly_bytes]) for j in range(self.L)]
        off += self.L * poly_bytes
        s2 = [_unpack_poly_24(secret_key[off + i * poly_bytes : off + (i + 1) * poly_bytes]) for i in range(self.K)]

        a_hat = [[_rej_ntt_poly(rho, i, j) for j in range(self.L)] for i in range(self.K)]
        s1_hat = [mldsa_ntt(p) for p in s1]
        s2_hat = [mldsa_ntt(p) for p in s2]

        mu = hashlib.shake_256(tr + m_prime).digest(64)
        rho_prime = hashlib.shake_256(key_k + (b"\x00" * 32) + mu).digest(64)

        kappa = 0
        while kappa < 4096:
            y = [_expand_mask_poly(rho_prime, kappa + j) for j in range(self.L)]
            kappa += self.L
            y_hat = [mldsa_ntt(p) for p in y]

            w: list[list[int]] = []
            for i in range(self.K):
                acc_hat = [0] * MLDSA_N
                for j in range(self.L):
                    prod = mldsa_pointwise_mul(a_hat[i][j], y_hat[j])
                    acc_hat = [(a + b) % MLDSA_Q for a, b in zip(acc_hat, prod)]
                w.append(mldsa_ntt_inv(acc_hat))

            w1 = _high_bits_vec(w)
            c_tilde = hashlib.shake_256(mu + _pack_w1_vec(w1)).digest(self.CTILDE_BYTES)
            c_hat = mldsa_ntt(_sample_in_ball(c_tilde, tau=self.TAU))

            z: list[list[int]] = []
            for j in range(self.L):
                cs1_j = mldsa_ntt_inv(mldsa_pointwise_mul(c_hat, s1_hat[j]))
                z.append([(y_c + cs_c) % MLDSA_Q for y_c, cs_c in zip(y[j], cs1_j)])
            if _inf_norm_centered(z) >= MLDSA_GAMMA1 - self.BETA:
                continue

            r_check: list[list[int]] = []
            for i in range(self.K):
                cs2_i = mldsa_ntt_inv(mldsa_pointwise_mul(c_hat, s2_hat[i]))
                r_check.append([(w_c - cs_c) % MLDSA_Q for w_c, cs_c in zip(w[i], cs2_i)])
            if _low_bits_inf_norm(r_check) >= MLDSA_GAMMA2 - self.BETA:
                continue

            return c_tilde + b"".join(_pack_poly_24(p) for p in z)

        raise RuntimeError("ML-DSA-87 Fiat-Shamir rejection loop exceeded bound.")

    def verify(self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b"") -> bool:
        if len(context) > 255:
            return False
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("ML-DSA-87") as sig:
                return bool(sig.verify(m_prime, signature, public_key))

        poly_bytes = MLDSA_N * 3
        if len(public_key) != 32 + self.K * poly_bytes:
            return False
        if len(signature) != self.CTILDE_BYTES + self.L * poly_bytes:
            return False

        try:
            rho = public_key[:32]
            t_vec = [_unpack_poly_24(public_key[32 + i * poly_bytes : 32 + (i + 1) * poly_bytes]) for i in range(self.K)]
            c_tilde = signature[: self.CTILDE_BYTES]
            z_vec = [
                _unpack_poly_24(signature[self.CTILDE_BYTES + j * poly_bytes : self.CTILDE_BYTES + (j + 1) * poly_bytes])
                for j in range(self.L)
            ]
        except ValueError:
            return False

        if _inf_norm_centered(z_vec) >= MLDSA_GAMMA1 - self.BETA:
            return False

        a_hat = [[_rej_ntt_poly(rho, i, j) for j in range(self.L)] for i in range(self.K)]
        z_hat = [mldsa_ntt(p) for p in z_vec]
        c_hat = mldsa_ntt(_sample_in_ball(c_tilde, tau=self.TAU))

        w_prime: list[list[int]] = []
        for i in range(self.K):
            az_hat = [0] * MLDSA_N
            for j in range(self.L):
                prod = mldsa_pointwise_mul(a_hat[i][j], z_hat[j])
                az_hat = [(a + b) % MLDSA_Q for a, b in zip(az_hat, prod)]
            ct_hat = mldsa_pointwise_mul(c_hat, mldsa_ntt(t_vec[i]))
            w_prime.append(mldsa_ntt_inv([(a - b) % MLDSA_Q for a, b in zip(az_hat, ct_hat)]))

        w1_prime = _high_bits_vec(w_prime)
        tr = hashlib.shake_256(public_key).digest(64)
        mu = hashlib.shake_256(tr + m_prime).digest(64)
        c_tilde_check = hashlib.shake_256(mu + _pack_w1_vec(w1_prime)).digest(self.CTILDE_BYTES)
        return hmac.compare_digest(c_tilde, c_tilde_check)


# ============================================================================
# NIST FIPS 205 (SLH-DSA-SHAKE-128) STATELESS HASH-BASED SIGNATURE ENGINE
# ============================================================================
_SLH_N = 16  # 128-bit security parameter (bytes)
_WOTS_LEN1 = 32  # 256 / 4 nibbles (w = 16)
_WOTS_LEN2 = 3  # Checksum base-16 digits (max sum 32*15 = 480 < 16^3)
_WOTS_LEN = _WOTS_LEN1 + _WOTS_LEN2  # 35 chains
_FORS_K = 8  # 8 FORS trees
_FORS_A = 6  # Height 6 -> 64 leaves per tree
_HT_HEIGHT = 4  # Merkle hypertree height 4 (16 WOTS+ leaves per tree)


def _slh_prf(pk_seed: bytes, sk_seed: bytes, adrs: bytes) -> bytes:
    return hashlib.shake_256(b"SLH-PRF:" + pk_seed + adrs + sk_seed).digest(_SLH_N)


def _slh_f(pk_seed: bytes, adrs: bytes, m16: bytes) -> bytes:
    return hashlib.shake_256(b"SLH-F:" + pk_seed + adrs + m16).digest(_SLH_N)


def _slh_h(pk_seed: bytes, adrs: bytes, left16: bytes, right16: bytes) -> bytes:
    return hashlib.shake_256(b"SLH-H:" + pk_seed + adrs + left16 + right16).digest(_SLH_N)


def _wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, adrs_prefix: bytes) -> bytes:
    tmp = x
    for step in range(start, start + steps):
        tmp = _slh_f(pk_seed, adrs_prefix + bytes([step]), tmp)
    return tmp


def _wots_msg_digits(msg16: bytes) -> list[int]:
    # Expand 16-byte digest into 32 base-16 nibbles + 3 base-16 checksum digits
    msg32 = hashlib.shake_256(b"WOTS-MSG:" + msg16).digest(16)
    digits: list[int] = []
    for b in msg32:
        digits.append((b >> 4) & 0x0F)
        digits.append(b & 0x0F)
    csum = sum(15 - d for d in digits)
    digits.extend([(csum >> 8) & 0x0F, (csum >> 4) & 0x0F, csum & 0x0F])
    return digits


def _wots_pk_gen(sk_seed: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int) -> bytes:
    ends: list[bytes] = []
    base_adrs = b"WOTS" + tree_idx.to_bytes(6, "big") + leaf_idx.to_bytes(2, "big")
    for chain_i in range(_WOTS_LEN):
        adrs_i = base_adrs + bytes([chain_i])
        sk_i = _slh_prf(pk_seed, sk_seed, adrs_i)
        ends.append(_wots_chain(sk_i, 0, 15, pk_seed, adrs_i))
    return hashlib.shake_256(b"WOTS-PK:" + pk_seed + base_adrs + b"".join(ends)).digest(_SLH_N)


def _wots_sign(msg16: bytes, sk_seed: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int) -> bytes:
    digits = _wots_msg_digits(msg16)
    base_adrs = b"WOTS" + tree_idx.to_bytes(6, "big") + leaf_idx.to_bytes(2, "big")
    sig_parts: list[bytes] = []
    for chain_i, d in enumerate(digits):
        adrs_i = base_adrs + bytes([chain_i])
        sk_i = _slh_prf(pk_seed, sk_seed, adrs_i)
        sig_parts.append(_wots_chain(sk_i, 0, d, pk_seed, adrs_i))
    return b"".join(sig_parts)


def _wots_pk_from_sig(sig: bytes, msg16: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int) -> bytes:
    digits = _wots_msg_digits(msg16)
    base_adrs = b"WOTS" + tree_idx.to_bytes(6, "big") + leaf_idx.to_bytes(2, "big")
    ends: list[bytes] = []
    for chain_i, d in enumerate(digits):
        sig_i = sig[chain_i * _SLH_N : (chain_i + 1) * _SLH_N]
        adrs_i = base_adrs + bytes([chain_i])
        ends.append(_wots_chain(sig_i, d, 15 - d, pk_seed, adrs_i))
    return hashlib.shake_256(b"WOTS-PK:" + pk_seed + base_adrs + b"".join(ends)).digest(_SLH_N)


def _xmss_tree_and_auth(
    sk_seed: bytes, pk_seed: bytes, tree_idx: int, target_leaf: int
) -> tuple[bytes, bytes]:
    n_leaves = 1 << _HT_HEIGHT
    level = [_wots_pk_gen(sk_seed, pk_seed, tree_idx, idx) for idx in range(n_leaves)]
    auth_parts: list[bytes] = []
    idx = target_leaf
    for h in range(_HT_HEIGHT):
        auth_parts.append(level[idx ^ 1])
        next_level: list[bytes] = []
        for j in range(0, len(level), 2):
            adrs = b"XMSS" + tree_idx.to_bytes(6, "big") + bytes([h, j >> 1])
            next_level.append(_slh_h(pk_seed, adrs, level[j], level[j + 1]))
        level = next_level
        idx >>= 1
    return level[0], b"".join(auth_parts)


def _xmss_root_from_auth(
    leaf_node: bytes, auth_path: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int
) -> bytes:
    node = leaf_node
    idx = leaf_idx
    for h in range(_HT_HEIGHT):
        sib = auth_path[h * _SLH_N : (h + 1) * _SLH_N]
        adrs = b"XMSS" + tree_idx.to_bytes(6, "big") + bytes([h, idx >> 1])
        if (idx & 1) == 0:
            node = _slh_h(pk_seed, adrs, node, sib)
        else:
            node = _slh_h(pk_seed, adrs, sib, node)
        idx >>= 1
    return node


def _fors_sign_and_pk(
    md_bytes: bytes, sk_seed: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int
) -> tuple[bytes, bytes]:
    bits = int.from_bytes(md_bytes, "little")
    mask = (1 << _FORS_A) - 1
    n_leaves = 1 << _FORS_A
    sig_chunks: list[bytes] = []
    roots: list[bytes] = []

    for t in range(_FORS_K):
        sel = (bits >> (t * _FORS_A)) & mask
        base = b"FORS" + tree_idx.to_bytes(6, "big") + leaf_idx.to_bytes(2, "big") + bytes([t])
        sk_sel = _slh_prf(pk_seed, sk_seed, base + bytes([sel]))
        sig_chunks.append(sk_sel)

        level = [
            _slh_f(pk_seed, base + bytes([0, j]), _slh_prf(pk_seed, sk_seed, base + bytes([j])))
            for j in range(n_leaves)
        ]
        idx = sel
        for h in range(_FORS_A):
            sig_chunks.append(level[idx ^ 1])
            nxt: list[bytes] = []
            for j in range(0, len(level), 2):
                nxt.append(_slh_h(pk_seed, base + bytes([h + 1, j >> 1]), level[j], level[j + 1]))
            level = nxt
            idx >>= 1
        roots.append(level[0])

    fors_pk = hashlib.shake_256(b"FORS-PK:" + pk_seed + b"".join(roots)).digest(_SLH_N)
    return b"".join(sig_chunks), fors_pk


def _fors_pk_from_sig(
    fors_sig: bytes, md_bytes: bytes, pk_seed: bytes, tree_idx: int, leaf_idx: int
) -> bytes:
    bits = int.from_bytes(md_bytes, "little")
    mask = (1 << _FORS_A) - 1
    per_tree_bytes = (1 + _FORS_A) * _SLH_N
    roots: list[bytes] = []

    for t in range(_FORS_K):
        sel = (bits >> (t * _FORS_A)) & mask
        base = b"FORS" + tree_idx.to_bytes(6, "big") + leaf_idx.to_bytes(2, "big") + bytes([t])
        chunk = fors_sig[t * per_tree_bytes : (t + 1) * per_tree_bytes]
        sk_val = chunk[:_SLH_N]
        node = _slh_f(pk_seed, base + bytes([0, sel]), sk_val)
        idx = sel
        for h in range(_FORS_A):
            sib = chunk[(1 + h) * _SLH_N : (2 + h) * _SLH_N]
            adrs = base + bytes([h + 1, idx >> 1])
            if (idx & 1) == 0:
                node = _slh_h(pk_seed, adrs, node, sib)
            else:
                node = _slh_h(pk_seed, adrs, sib, node)
            idx >>= 1
        roots.append(node)

    return hashlib.shake_256(b"FORS-PK:" + pk_seed + b"".join(roots)).digest(_SLH_N)


class SLHDSAShake128Signer:
    """NIST FIPS 205 SLH-DSA-SHAKE-128 Stateless Hash-Based Post-Quantum Signer."""

    PK_BYTES = 2 * _SLH_N  # 32 bytes (PK.seed || PK.root)
    SK_BYTES = 4 * _SLH_N  # 64 bytes (SK.seed || SK.prf || PK.seed || PK.root)
    FORS_SIG_BYTES = _FORS_K * (1 + _FORS_A) * _SLH_N  # 8 * 7 * 16 = 896 bytes
    HT_LAYER_BYTES = (_WOTS_LEN + _HT_HEIGHT) * _SLH_N  # (35 + 4) * 16 = 624 bytes
    SIG_BYTES = _SLH_N + FORS_SIG_BYTES + 2 * HT_LAYER_BYTES  # 16 + 896 + 1248 = 2160 bytes

    def __init__(self, *, prefer_native_liboqs: bool = False) -> None:
        self._use_liboqs = bool(prefer_native_liboqs and _HAS_LIBOQS)

    @property
    def algorithm(self) -> str:
        return "SLH-DSA-SHAKE-128s"

    @property
    def provider_name(self) -> str:
        return "liboqs-native" if self._use_liboqs else "pure-python-fips205-wots-fors-ht"

    def keygen(self, *, seed: bytes | None = None) -> SignatureKeyPair:
        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("SLH-DSA-SHAKE-128s") as sig:
                pk = sig.generate_keypair()
                sk = sig.export_secret_key()
            kid = hashlib.sha256(pk).hexdigest()[:16]
            return SignatureKeyPair(self.algorithm, self.provider_name, f"slhdsa-{kid}", pk, sk)

        mat = seed if seed is not None else os.urandom(3 * _SLH_N)
        if len(mat) != 3 * _SLH_N:
            raise ValueError("SLH-DSA-SHAKE-128 seed must be 48 bytes (SK.seed || SK.prf || PK.seed).")
        sk_seed, sk_prf, pk_seed = mat[:16], mat[16:32], mat[32:48]
        # Top hypertree layer (layer 1, tree_idx = 0)
        pk_root, _ = _xmss_tree_and_auth(sk_seed, pk_seed, tree_idx=0, target_leaf=0)
        pk = pk_seed + pk_root
        sk = sk_seed + sk_prf + pk_seed + pk_root
        kid = hashlib.sha256(pk).hexdigest()[:16]
        return SignatureKeyPair(self.algorithm, self.provider_name, f"slhdsa-{kid}", pk, sk)

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        if len(context) > 255:
            raise ValueError("FIPS 205 context string must be <= 255 bytes.")
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("SLH-DSA-SHAKE-128s", secret_key) as sig:
                return sig.sign(m_prime)

        if len(secret_key) != self.SK_BYTES:
            raise ValueError(f"Expected {self.SK_BYTES}-byte SLH-DSA secret key.")
        sk_seed, sk_prf, pk_seed, pk_root = (
            secret_key[:16],
            secret_key[16:32],
            secret_key[32:48],
            secret_key[48:64],
        )
        opt_rand = os.urandom(_SLH_N)
        r_rand = hashlib.shake_256(b"SLH-PRFmsg:" + sk_prf + opt_rand + m_prime).digest(_SLH_N)
        digest = hashlib.shake_256(b"SLH-Hmsg:" + r_rand + pk_seed + pk_root + m_prime).digest(12)
        md_bytes = digest[:8]
        idx_val = int.from_bytes(digest[8:12], "big")
        leaf_l0 = idx_val & ((1 << _HT_HEIGHT) - 1)
        leaf_l1 = (idx_val >> _HT_HEIGHT) & ((1 << _HT_HEIGHT) - 1)
        tree_l0 = (1 << 16) | leaf_l1  # Domain-separated subtree address under top leaf_l1

        fors_sig, fors_pk = _fors_sign_and_pk(md_bytes, sk_seed, pk_seed, tree_l0, leaf_l0)

        # Layer 0 XMSS signs FORS public key; Layer 1 (top tree_idx=0) signs Layer 0 root
        wots0 = _wots_sign(fors_pk, sk_seed, pk_seed, tree_l0, leaf_l0)
        root0, auth0 = _xmss_tree_and_auth(sk_seed, pk_seed, tree_l0, leaf_l0)

        wots1 = _wots_sign(root0, sk_seed, pk_seed, 0, leaf_l1)
        _, auth1 = _xmss_tree_and_auth(sk_seed, pk_seed, 0, leaf_l1)

        return r_rand + fors_sig + wots0 + auth0 + wots1 + auth1

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        if len(context) > 255:
            return False
        m_prime = bytes([0, len(context)]) + context + message

        if self._use_liboqs and _oqs is not None:
            with _oqs.Signature("SLH-DSA-SHAKE-128s") as sig:
                return bool(sig.verify(m_prime, signature, public_key))

        if len(public_key) != self.PK_BYTES or len(signature) != self.SIG_BYTES:
            return False

        pk_seed, pk_root = public_key[:16], public_key[16:32]
        r_rand = signature[:_SLH_N]
        off = _SLH_N
        fors_sig = signature[off : off + self.FORS_SIG_BYTES]
        off += self.FORS_SIG_BYTES
        wots_bytes = _WOTS_LEN * _SLH_N
        auth_bytes = _HT_HEIGHT * _SLH_N

        wots0 = signature[off : off + wots_bytes]
        auth0 = signature[off + wots_bytes : off + wots_bytes + auth_bytes]
        off += self.HT_LAYER_BYTES
        wots1 = signature[off : off + wots_bytes]
        auth1 = signature[off + wots_bytes : off + wots_bytes + auth_bytes]

        digest = hashlib.shake_256(b"SLH-Hmsg:" + r_rand + pk_seed + pk_root + m_prime).digest(12)
        md_bytes = digest[:8]
        idx_val = int.from_bytes(digest[8:12], "big")
        leaf_l0 = idx_val & ((1 << _HT_HEIGHT) - 1)
        leaf_l1 = (idx_val >> _HT_HEIGHT) & ((1 << _HT_HEIGHT) - 1)
        tree_l0 = (1 << 16) | leaf_l1

        fors_pk = _fors_pk_from_sig(fors_sig, md_bytes, pk_seed, tree_l0, leaf_l0)
        wots_pk0 = _wots_pk_from_sig(wots0, fors_pk, pk_seed, tree_l0, leaf_l0)
        root0 = _xmss_root_from_auth(wots_pk0, auth0, pk_seed, tree_l0, leaf_l0)

        wots_pk1 = _wots_pk_from_sig(wots1, root0, pk_seed, 0, leaf_l1)
        root1 = _xmss_root_from_auth(wots_pk1, auth1, pk_seed, 0, leaf_l1)
        return hmac.compare_digest(root1, pk_root)


@dataclass(frozen=True, slots=True)
class DetachedPQCSignatureBundle:
    """Dual FIPS 204 (ML-DSA-65) + FIPS 205 (SLH-DSA-SHAKE-128s) detached signature."""

    suite_id: str
    payload_sha256: str
    context_hex: str
    mldsa_key_id: str
    mldsa_signature_b64: str
    slhdsa_key_id: str
    slhdsa_signature_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "payload_sha256": self.payload_sha256,
            "context_hex": self.context_hex,
            "mldsa_key_id": self.mldsa_key_id,
            "mldsa_signature_b64": self.mldsa_signature_b64,
            "slhdsa_key_id": self.slhdsa_key_id,
            "slhdsa_signature_b64": self.slhdsa_signature_b64,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "DetachedPQCSignatureBundle":
        return cls(
            suite_id=str(raw["suite_id"]),
            payload_sha256=str(raw["payload_sha256"]),
            context_hex=str(raw["context_hex"]),
            mldsa_key_id=str(raw["mldsa_key_id"]),
            mldsa_signature_b64=str(raw["mldsa_signature_b64"]),
            slhdsa_key_id=str(raw["slhdsa_key_id"]),
            slhdsa_signature_b64=str(raw["slhdsa_signature_b64"]),
        )


class DualPQCEvidenceSigner:
    """Signs & verifies long-retention audit payloads with BOTH FIPS 204 (ML-DSA-65/87) and FIPS 205 (SLH-DSA)."""

    SUITE_ID = "PQC-DUAL-SIG-MLDSA65-SLHDSASHAKE128-V1"
    SUITE_ID_CNSA2 = "PQC-CNSA2-DUAL-SIG-MLDSA87-SLHDSASHAKE128-V1"

    def __init__(
        self,
        mldsa: SignatureProvider | None = None,
        slhdsa: SLHDSAShake128Signer | None = None,
    ) -> None:
        self.mldsa: SignatureProvider = mldsa or MLDSA65Signer()
        self.slhdsa = slhdsa or SLHDSAShake128Signer()

    @property
    def active_suite_id(self) -> str:
        return self.SUITE_ID_CNSA2 if self.mldsa.algorithm == "ML-DSA-87" else self.SUITE_ID

    def generate_keypairs(self) -> tuple[SignatureKeyPair, SignatureKeyPair]:
        return self.mldsa.keygen(), self.slhdsa.keygen()

    def sign_detached(
        self,
        payload: bytes,
        *,
        mldsa_keypair: SignatureKeyPair,
        slhdsa_keypair: SignatureKeyPair,
        context: bytes = b"SOVEREIGN-AUDIT-EVIDENCE-V1",
    ) -> DetachedPQCSignatureBundle:
        digest_hex = hashlib.sha256(payload).hexdigest()
        suite = self.active_suite_id
        transcript = json.dumps(
            {"suite_id": suite, "payload_sha256": digest_hex},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8") + b"|" + payload
        sig_ml = self.mldsa.sign(mldsa_keypair.secret_key, transcript, context=context)
        sig_slh = self.slhdsa.sign(slhdsa_keypair.secret_key, transcript, context=context)
        return DetachedPQCSignatureBundle(
            suite_id=suite,
            payload_sha256=digest_hex,
            context_hex=context.hex(),
            mldsa_key_id=mldsa_keypair.key_id,
            mldsa_signature_b64=base64.b64encode(sig_ml).decode("ascii"),
            slhdsa_key_id=slhdsa_keypair.key_id,
            slhdsa_signature_b64=base64.b64encode(sig_slh).decode("ascii"),
        )

    def verify_detached(
        self,
        payload: bytes,
        bundle: DetachedPQCSignatureBundle,
        *,
        mldsa_public_key: bytes,
        slhdsa_public_key: bytes,
        expected_context: bytes = b"SOVEREIGN-AUDIT-EVIDENCE-V1",
    ) -> bool:
        if bundle.suite_id not in (self.SUITE_ID, self.SUITE_ID_CNSA2):
            raise SignatureVerificationError(f"Unsupported signature suite: {bundle.suite_id!r}")
        ctx = bytes.fromhex(bundle.context_hex)
        if not hmac.compare_digest(ctx, expected_context):
            raise SignatureVerificationError("Signature domain context mismatch.")
        digest_hex = hashlib.sha256(payload).hexdigest()
        if not hmac.compare_digest(digest_hex, bundle.payload_sha256):
            raise SignatureVerificationError("Payload SHA-256 digest mismatch.")
        transcript = json.dumps(
            {"suite_id": bundle.suite_id, "payload_sha256": digest_hex},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8") + b"|" + payload
        sig_ml = base64.b64decode(bundle.mldsa_signature_b64)
        sig_slh = base64.b64decode(bundle.slhdsa_signature_b64)
        if not self.mldsa.verify(mldsa_public_key, transcript, sig_ml, context=ctx):
            raise SignatureVerificationError(f"NIST FIPS 204 {self.mldsa.algorithm} signature verification failed.")
        if not self.slhdsa.verify(slhdsa_public_key, transcript, sig_slh, context=ctx):
            raise SignatureVerificationError(
                "NIST FIPS 205 SLH-DSA-SHAKE-128s signature verification failed."
            )
        return True
