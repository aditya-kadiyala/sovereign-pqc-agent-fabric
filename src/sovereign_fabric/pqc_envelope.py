"""Post-Quantum Crypto-Agile Hybrid Envelope (NIST FIPS 203 ML-KEM-768 + HKDF-SHA256).

Defends sovereign multi-agent audit trails and inter-agent payloads against
Harvest-Now-Decrypt-Later (HNDL) adversaries through cryptographic agility:

1. Pluggable KEM Backend:
   - Native C/HSM provider (`liboqs` / `oqs.KeyEncapsulation("ML-KEM-768")`) when installed.
   - Pure-Python NIST FIPS 203 Module-LWE Lattice KEM engine (`q=3329, n=256, k=3`,
     7-layer radix-2 NTT over Z_3329[X]/(X^256 + 1), CBD_2 noise, Compress/Decompress
     (d_u=10, d_v=4), and Fujisaki-Okamoto implicit-rejection IND-CCA2 transform).
2. Hybrid Key Schedule (RFC 5869 HKDF-SHA256):
   - Combines PQC KEM shared secret with classical ephemeral entropy and domain-separated
     context binding to derive independent 256-bit encryption and MAC subkeys.
3. Authenticated Payload Sealing (Encrypt-then-MAC):
   - SHAKE-256 CTR stream encryption + constant-time HMAC-SHA256 over
     (AAD || suite_id || nonce || kem_ciphertext || payload_ciphertext).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any, Protocol

# Optional native liboqs provider detection
try:
    import oqs as _oqs  # type: ignore[import-not-found]

    _HAS_LIBOQS = True
except Exception:  # noqa: BLE001
    _oqs = None
    _HAS_LIBOQS = False


# NIST FIPS 203 ML-KEM-768 algebraic constants
MLKEM_Q = 3329
MLKEM_N = 256
MLKEM_K = 3
MLKEM_ETA1 = 2
MLKEM_ETA2 = 2
MLKEM_DU = 10
MLKEM_DV = 4
MLKEM_ZETA = 17  # Primitive 256th root of unity in Z_3329: 17^128 === 3328 === -1 (mod 3329)
MLKEM_INV_128 = pow(128, -1, MLKEM_Q)  # 3303 in Z_3329

SUITE_ID_HYBRID_MLKEM768 = "PQC-HYBRID-ML-KEM-768-HKDF-SHA256-ETM-V1"
SUITE_ID_CNSA2_MLKEM1024 = "PQC-CNSA2-ML-KEM-1024-HKDF-SHA256-ETM-V1"
MLKEM1024_K = 4
MLKEM1024_DU = 11
MLKEM1024_DV = 5


def _bitrev7(x: int) -> int:
    result = 0
    for _ in range(7):
        result = (result << 1) | (x & 1)
        x >>= 1
    return result


# Precomputed FIPS 203 NTT twiddle tables
_ZETAS: tuple[int, ...] = tuple(
    pow(MLKEM_ZETA, _bitrev7(i), MLKEM_Q) for i in range(128)
)
_GAMMAS: tuple[int, ...] = tuple(
    pow(MLKEM_ZETA, 2 * _bitrev7(i) + 1, MLKEM_Q) for i in range(128)
)


def ntt_forward(poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9: Number-Theoretic Transform over Z_3329[X]/(X^256+1)."""
    f = list(poly)
    idx = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % MLKEM_Q
                f[j + length] = (f[j] - t) % MLKEM_Q
                f[j] = (f[j] + t) % MLKEM_Q
        length >>= 1
    return f


def ntt_inverse(f_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10: Inverse NTT over Z_3329[X]/(X^256+1)."""
    f = list(f_hat)
    idx = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[idx]
            idx -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % MLKEM_Q
                f[j + length] = (zeta * (f[j + length] - t)) % MLKEM_Q
        length <<= 1
    return [(coeff * MLKEM_INV_128) % MLKEM_Q for coeff in f]


def ntt_base_mul(a_hat: list[int], b_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithm 11: Multiply two degree-1 residue arrays in T_q."""
    out = [0] * 256
    for i in range(128):
        a0, a1 = a_hat[2 * i], a_hat[2 * i + 1]
        b0, b1 = b_hat[2 * i], b_hat[2 * i + 1]
        gamma = _GAMMAS[i]
        out[2 * i] = (a0 * b0 + a1 * b1 * gamma) % MLKEM_Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % MLKEM_Q
    return out


def poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % MLKEM_Q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % MLKEM_Q for x, y in zip(a, b)]


def _sample_ntt(rho: bytes, i: int, j: int) -> list[int]:
    """FIPS 203 Algorithm 7: Rejection-sample uniform NTT polynomial from SHAKE-128."""
    stream = hashlib.shake_128(rho + bytes([i, j])).digest(840)
    coeffs: list[int] = []
    pos = 0
    while len(coeffs) < MLKEM_N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(rho + bytes([i, j])).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < MLKEM_Q:
            coeffs.append(d1)
        if d2 < MLKEM_Q and len(coeffs) < MLKEM_N:
            coeffs.append(d2)
    return coeffs


def _sample_cbd(seed: bytes, nonce: int, eta: int) -> list[int]:
    """FIPS 203 Algorithm 8: Sample polynomial from Centered Binomial Distribution CBD_eta."""
    raw = hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)
    bits = int.from_bytes(raw, "little")
    coeffs = [0] * MLKEM_N
    mask = (1 << eta) - 1
    step = 2 * eta
    for idx in range(MLKEM_N):
        chunk = (bits >> (idx * step)) & ((1 << step) - 1)
        x = (chunk & mask).bit_count()
        y = ((chunk >> eta) & mask).bit_count()
        coeffs[idx] = (x - y) % MLKEM_Q
    return coeffs


def _compress_poly(poly: list[int], d: int) -> list[int]:
    mod_mask = (1 << d) - 1
    half_q = MLKEM_Q // 2
    return [(((c << d) + half_q) // MLKEM_Q) & mod_mask for c in poly]


def _decompress_poly(comp: list[int], d: int) -> list[int]:
    round_bias = 1 << (d - 1)
    return [((y * MLKEM_Q) + round_bias) >> d for y in comp]


def _pack_bits(values: list[int], width: int) -> bytes:
    acc = 0
    bit_len = 0
    out = bytearray()
    mask = (1 << width) - 1
    for v in values:
        acc |= (v & mask) << bit_len
        bit_len += width
        while bit_len >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bit_len -= 8
    if bit_len > 0:
        out.append(acc & 0xFF)
    return bytes(out)


def _unpack_bits(data: bytes, count: int, width: int) -> list[int]:
    acc = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(acc >> (i * width)) & mask for i in range(count)]


def _encode_message_to_poly(msg32: bytes) -> list[int]:
    if len(msg32) != 32:
        raise ValueError("Message seed must be 32 bytes.")
    bits = int.from_bytes(msg32, "little")
    half_q_ceil = (MLKEM_Q + 1) // 2  # 1665
    return [half_q_ceil if ((bits >> i) & 1) else 0 for i in range(MLKEM_N)]


def validate_mlkem768_encapsulation_key(ek: bytes) -> list[list[int]]:
    """FIPS 203 Section 7.2 Encapsulation Key Check (ByteDecode_12 modulus check < q=3329)."""
    if len(ek) != 1184:
        raise ValueError(f"Invalid ML-KEM-768 public key length: {len(ek)} (expected 1184).")
    t_hat: list[list[int]] = []
    for i in range(MLKEM_K):
        chunk = ek[i * 384 : (i + 1) * 384]
        poly = _unpack_bits(chunk, MLKEM_N, 12)
        if any(coeff >= MLKEM_Q for coeff in poly):
            raise ValueError(
                "FIPS 203 §7.2 encapsulation key modulus check failed: ByteDecode_12 coefficient >= 3329."
            )
        if _pack_bits(poly, 12) != chunk:
            raise ValueError("FIPS 203 §7.2 ByteEncode_12 roundtrip check failed.")
        t_hat.append(poly)
    return t_hat


def validate_mlkem1024_encapsulation_key(ek: bytes) -> list[list[int]]:
    """FIPS 203 Section 7.2 Encapsulation Key Check for Category-5 ML-KEM-1024 (k=4, 1568 bytes)."""
    if len(ek) != 1568:
        raise ValueError(f"Invalid ML-KEM-1024 public key length: {len(ek)} (expected 1568).")
    t_hat: list[list[int]] = []
    for i in range(MLKEM1024_K):
        chunk = ek[i * 384 : (i + 1) * 384]
        poly = _unpack_bits(chunk, MLKEM_N, 12)
        if any(coeff >= MLKEM_Q for coeff in poly):
            raise ValueError(
                "FIPS 203 §7.2 ML-KEM-1024 modulus check failed: ByteDecode_12 coefficient >= 3329."
            )
        if _pack_bits(poly, 12) != chunk:
            raise ValueError("FIPS 203 §7.2 ML-KEM-1024 ByteEncode_12 roundtrip check failed.")
        t_hat.append(poly)
    return t_hat


# ============================================================================
# RFC 7748 X25519 ELLIPTIC-CURVE DIFFIE-HELLMAN (GF(2^255 - 19), a24 = 121665)
# ============================================================================
_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665


def _x25519_clamp_scalar(k_bytes: bytes) -> int:
    if len(k_bytes) != 32:
        raise ValueError("X25519 scalar must be 32 bytes.")
    b = bytearray(k_bytes)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _x25519_decode_u(u_bytes: bytes) -> int:
    if len(u_bytes) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes.")
    b = bytearray(u_bytes)
    b[31] &= 127
    return int.from_bytes(b, "little")


def _x25519_cswap(swap: int, x2: int, x3: int) -> tuple[int, int]:
    mask = -swap
    dummy = mask & (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519_scalar_mult(scalar32: bytes, u_point32: bytes) -> bytes:
    """RFC 7748 Section 5 constant-structure Montgomery ladder on Curve25519."""
    k = _x25519_clamp_scalar(scalar32)
    x_1 = _x25519_decode_u(u_point32)
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    p = _X25519_P

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _x25519_cswap(swap, x_2, x_3)
        z_2, z_3 = _x25519_cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow(da + cb, 2, p)
        z_3 = (x_1 * pow(da - cb, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _X25519_A24 * e)) % p

    x_2, x_3 = _x25519_cswap(swap, x_2, x_3)
    z_2, z_3 = _x25519_cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, p - 2, p)) % p
    return res.to_bytes(32, "little")


def x25519_keygen(*, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate RFC 7748 X25519 (public_key_32, secret_key_32) pair."""
    sk = seed if seed is not None else os.urandom(32)
    if len(sk) != 32:
        raise ValueError("X25519 secret key seed must be 32 bytes.")
    base_point = (9).to_bytes(32, "little")
    pk = x25519_scalar_mult(sk, base_point)
    return pk, sk


def x25519_shared_secret(secret_key32: bytes, peer_public_key32: bytes) -> bytes:
    """Compute X25519 shared secret and reject all-zero low-order output per RFC 7748 §6.1."""
    ss = x25519_scalar_mult(secret_key32, peer_public_key32)
    if hmac.compare_digest(ss, b"\x00" * 32):
        raise ValueError("RFC 7748 §6.1: Rejected all-zero low-order X25519 shared secret.")
    return ss


def _decode_poly_to_message(poly: list[int]) -> bytes:
    comp = _compress_poly(poly, 1)
    acc = 0
    for i, bit in enumerate(comp):
        if bit & 1:
            acc |= 1 << i
    return acc.to_bytes(32, "little")


class EnvelopeAuthenticationError(ValueError):
    """Raised when PQC envelope MAC or AAD authentication fails."""


@dataclass(frozen=True, slots=True)
class KEMKeyPair:
    """Post-Quantum KEM keypair container with crypto-agility provider tag."""

    algorithm: str
    provider: str
    key_id: str
    public_key: bytes
    secret_key: bytes


class KEMProvider(Protocol):
    """Crypto-agile KEM interface allowing zero-code swaps across PQC standards."""

    @property
    def algorithm(self) -> str: ...

    @property
    def provider_name(self) -> str: ...

    def keygen(self, *, seed: bytes | None = None) -> KEMKeyPair: ...

    def encapsulate(
        self, public_key: bytes, *, randomness: bytes | None = None
    ) -> tuple[bytes, bytes]: ...

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes: ...


class MLKEM768Engine:
    """NIST FIPS 203 ML-KEM-768 Engine (Pure-Python Lattice KEM or liboqs native)."""

    # Encoded byte sizes matching FIPS 203 ML-KEM-768 geometry:
    # pk = 3 * (256 * 12 / 8) + 32 = 1152 + 32 = 1184 bytes
    # ct = 3 * (256 * 10 / 8) + (256 * 4 / 8) = 960 + 128 = 1088 bytes
    # sk = 3 * 384 (s_hat) + 1184 (pk) + 32 (H(pk)) + 32 (z) = 2400 bytes
    PK_BYTES = 1184
    CT_BYTES = 1088
    SK_BYTES = 2400
    SS_BYTES = 32

    def __init__(self, *, prefer_native_liboqs: bool = False) -> None:
        self._use_liboqs = bool(prefer_native_liboqs and _HAS_LIBOQS)

    @property
    def algorithm(self) -> str:
        return "ML-KEM-768"

    @property
    def provider_name(self) -> str:
        return "liboqs-native" if self._use_liboqs else "pure-python-module-lwe-ntt"

    def _pke_keygen(self, d_seed: bytes) -> tuple[bytes, bytes]:
        expanded = hashlib.sha3_512(d_seed + bytes([MLKEM_K])).digest()
        rho, sigma = expanded[:32], expanded[32:]

        a_hat = [
            [_sample_ntt(rho, j, i) for j in range(MLKEM_K)]
            for i in range(MLKEM_K)
        ]
        s_vec = [ntt_forward(_sample_cbd(sigma, i, MLKEM_ETA1)) for i in range(MLKEM_K)]
        e_vec = [
            ntt_forward(_sample_cbd(sigma, MLKEM_K + i, MLKEM_ETA1))
            for i in range(MLKEM_K)
        ]

        t_hat: list[list[int]] = []
        for i in range(MLKEM_K):
            acc = [0] * MLKEM_N
            for j in range(MLKEM_K):
                acc = poly_add(acc, ntt_base_mul(a_hat[i][j], s_vec[j]))
            t_hat.append(poly_add(acc, e_vec[i]))

        ek_bytes = b"".join(_pack_bits(poly, 12) for poly in t_hat) + rho
        dk_bytes = b"".join(_pack_bits(poly, 12) for poly in s_vec)
        return ek_bytes, dk_bytes

    def _pke_encrypt(self, ek: bytes, msg32: bytes, coins32: bytes) -> bytes:
        t_hat = validate_mlkem768_encapsulation_key(ek)
        rho = ek[1152:1184]
        a_hat = [
            [_sample_ntt(rho, j, i) for j in range(MLKEM_K)]
            for i in range(MLKEM_K)
        ]

        r_hat = [
            ntt_forward(_sample_cbd(coins32, i, MLKEM_ETA1)) for i in range(MLKEM_K)
        ]
        e1 = [_sample_cbd(coins32, MLKEM_K + i, MLKEM_ETA2) for i in range(MLKEM_K)]
        e2 = _sample_cbd(coins32, 2 * MLKEM_K, MLKEM_ETA2)

        u_polys: list[list[int]] = []
        for i in range(MLKEM_K):
            acc_hat = [0] * MLKEM_N
            for j in range(MLKEM_K):
                # Transpose A^T[i][j] = A[j][i]
                acc_hat = poly_add(acc_hat, ntt_base_mul(a_hat[j][i], r_hat[j]))
            u_polys.append(poly_add(ntt_inverse(acc_hat), e1[i]))

        v_hat = [0] * MLKEM_N
        for j in range(MLKEM_K):
            v_hat = poly_add(v_hat, ntt_base_mul(t_hat[j], r_hat[j]))
        v_poly = poly_add(
            poly_add(ntt_inverse(v_hat), e2), _encode_message_to_poly(msg32)
        )

        c1 = b"".join(
            _pack_bits(_compress_poly(u, MLKEM_DU), MLKEM_DU) for u in u_polys
        )
        c2 = _pack_bits(_compress_poly(v_poly, MLKEM_DV), MLKEM_DV)
        return c1 + c2

    def _pke_decrypt(self, dk_pke: bytes, ct: bytes) -> bytes:
        if len(ct) != self.CT_BYTES:
            raise ValueError(f"Invalid ML-KEM-768 ciphertext length: {len(ct)}")
        s_hat = [
            _unpack_bits(dk_pke[i * 384 : (i + 1) * 384], MLKEM_N, 12)
            for i in range(MLKEM_K)
        ]
        u_polys = [
            _decompress_poly(
                _unpack_bits(ct[i * 320 : (i + 1) * 320], MLKEM_N, MLKEM_DU),
                MLKEM_DU,
            )
            for i in range(MLKEM_K)
        ]
        v_poly = _decompress_poly(
            _unpack_bits(ct[960:1088], MLKEM_N, MLKEM_DV), MLKEM_DV
        )

        su_hat = [0] * MLKEM_N
        for j in range(MLKEM_K):
            su_hat = poly_add(su_hat, ntt_base_mul(s_hat[j], ntt_forward(u_polys[j])))
        w_poly = poly_sub(v_poly, ntt_inverse(su_hat))
        return _decode_poly_to_message(w_poly)

    def keygen(self, *, seed: bytes | None = None) -> KEMKeyPair:
        """FIPS 203 Algorithm 16: ML-KEM.KeyGen."""
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-768") as kem:
                pk = kem.generate_keypair()
                sk = kem.export_secret_key()
            kid = hashlib.sha256(pk).hexdigest()[:16]
            return KEMKeyPair(
                algorithm=self.algorithm,
                provider=self.provider_name,
                key_id=f"mlkem768-{kid}",
                public_key=pk,
                secret_key=sk,
            )

        if seed is not None and len(seed) != 64:
            raise ValueError("Optional deterministic keygen seed must be 64 bytes (d || z).")
        material = seed if seed is not None else os.urandom(64)
        d_seed, z_seed = material[:32], material[32:]

        ek, dk_pke = self._pke_keygen(d_seed)
        h_ek = hashlib.sha3_256(ek).digest()
        dk = dk_pke + ek + h_ek + z_seed
        kid = hashlib.sha256(ek).hexdigest()[:16]
        return KEMKeyPair(
            algorithm=self.algorithm,
            provider=self.provider_name,
            key_id=f"mlkem768-{kid}",
            public_key=ek,
            secret_key=dk,
        )

    def encapsulate(
        self, public_key: bytes, *, randomness: bytes | None = None
    ) -> tuple[bytes, bytes]:
        """FIPS 203 Algorithm 17: ML-KEM.Encaps -> (ciphertext, shared_secret)."""
        validate_mlkem768_encapsulation_key(public_key)
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-768") as kem:
                ct, ss = kem.encap_secret(public_key)
            return ct, ss

        m = randomness if randomness is not None else os.urandom(32)
        if len(m) != 32:
            raise ValueError("Encapsulation randomness must be 32 bytes.")

        h_ek = hashlib.sha3_256(public_key).digest()
        kr = hashlib.sha3_512(m + h_ek).digest()
        shared_secret, r_coins = kr[:32], kr[32:]
        ciphertext = self._pke_encrypt(public_key, m, r_coins)
        return ciphertext, shared_secret

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """FIPS 203 Algorithm 18: ML-KEM.Decaps with Fujisaki-Okamoto implicit rejection."""
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-768", secret_key) as kem:
                return kem.decap_secret(ciphertext)

        if len(secret_key) != self.SK_BYTES:
            raise ValueError(f"Expected {self.SK_BYTES}-byte ML-KEM-768 secret key.")
        if len(ciphertext) != self.CT_BYTES:
            raise ValueError(f"Expected {self.CT_BYTES}-byte ML-KEM-768 ciphertext.")

        dk_pke = secret_key[:1152]
        ek = secret_key[1152:2336]
        h_ek = secret_key[2336:2368]
        z_seed = secret_key[2368:2400]

        m_prime = self._pke_decrypt(dk_pke, ciphertext)
        kr_prime = hashlib.sha3_512(m_prime + h_ek).digest()
        k_prime, r_prime = kr_prime[:32], kr_prime[32:]

        # Implicit rejection key K_bar = J(z || c) via SHAKE-256
        k_bar = hashlib.shake_256(z_seed + ciphertext).digest(32)
        c_prime = self._pke_encrypt(ek, m_prime, r_prime)

        # Constant-time comparison via hmac.compare_digest
        if hmac.compare_digest(ciphertext, c_prime):
            return k_prime
        return k_bar


class MLKEM1024Engine:
    """NIST FIPS 203 ML-KEM-1024 Category-5 Engine (Strict NSA CNSA 2.0 NSS Suite: k=4, du=11, dv=5)."""

    # FIPS 203 Table 2 & 3 exact ML-KEM-1024 byte geometry:
    # pk (ek) = 384 * 4 + 32 = 1568 bytes
    # sk (dk) = 768 * 4 + 96 = 3168 bytes (1536 dk_pke + 1568 ek + 32 H(ek) + 32 z)
    # ct      = 32 * (11 * 4 + 5) = 1408 + 160 = 1568 bytes
    PK_BYTES = 1568
    CT_BYTES = 1568
    SK_BYTES = 3168
    SS_BYTES = 32

    def __init__(self, *, prefer_native_liboqs: bool = False) -> None:
        self._use_liboqs = bool(prefer_native_liboqs and _HAS_LIBOQS)

    @property
    def algorithm(self) -> str:
        return "ML-KEM-1024"

    @property
    def provider_name(self) -> str:
        return "liboqs-native" if self._use_liboqs else "pure-python-cnsa2-module-lwe-ntt"

    def _pke_keygen(self, d_seed: bytes) -> tuple[bytes, bytes]:
        expanded = hashlib.sha3_512(d_seed + bytes([MLKEM1024_K])).digest()
        rho, sigma = expanded[:32], expanded[32:]
        a_hat = [[_sample_ntt(rho, j, i) for j in range(MLKEM1024_K)] for i in range(MLKEM1024_K)]
        s_vec = [ntt_forward(_sample_cbd(sigma, i, MLKEM_ETA1)) for i in range(MLKEM1024_K)]
        e_vec = [ntt_forward(_sample_cbd(sigma, MLKEM1024_K + i, MLKEM_ETA1)) for i in range(MLKEM1024_K)]

        t_hat: list[list[int]] = []
        for i in range(MLKEM1024_K):
            acc = [0] * MLKEM_N
            for j in range(MLKEM1024_K):
                acc = poly_add(acc, ntt_base_mul(a_hat[i][j], s_vec[j]))
            t_hat.append(poly_add(acc, e_vec[i]))

        ek_bytes = b"".join(_pack_bits(poly, 12) for poly in t_hat) + rho
        dk_bytes = b"".join(_pack_bits(poly, 12) for poly in s_vec)
        return ek_bytes, dk_bytes

    def _pke_encrypt(self, ek: bytes, msg32: bytes, coins32: bytes) -> bytes:
        t_hat = validate_mlkem1024_encapsulation_key(ek)
        rho = ek[1536:1568]
        a_hat = [[_sample_ntt(rho, j, i) for j in range(MLKEM1024_K)] for i in range(MLKEM1024_K)]
        r_hat = [ntt_forward(_sample_cbd(coins32, i, MLKEM_ETA1)) for i in range(MLKEM1024_K)]
        e1 = [_sample_cbd(coins32, MLKEM1024_K + i, MLKEM_ETA2) for i in range(MLKEM1024_K)]
        e2 = _sample_cbd(coins32, 2 * MLKEM1024_K, MLKEM_ETA2)

        u_polys: list[list[int]] = []
        for i in range(MLKEM1024_K):
            acc_hat = [0] * MLKEM_N
            for j in range(MLKEM1024_K):
                acc_hat = poly_add(acc_hat, ntt_base_mul(a_hat[j][i], r_hat[j]))
            u_polys.append(poly_add(ntt_inverse(acc_hat), e1[i]))

        v_hat = [0] * MLKEM_N
        for j in range(MLKEM1024_K):
            v_hat = poly_add(v_hat, ntt_base_mul(t_hat[j], r_hat[j]))
        v_poly = poly_add(poly_add(ntt_inverse(v_hat), e2), _encode_message_to_poly(msg32))

        c1 = b"".join(_pack_bits(_compress_poly(u, MLKEM1024_DU), MLKEM1024_DU) for u in u_polys)
        c2 = _pack_bits(_compress_poly(v_poly, MLKEM1024_DV), MLKEM1024_DV)
        return c1 + c2

    def _pke_decrypt(self, dk_pke: bytes, ct: bytes) -> bytes:
        if len(ct) != self.CT_BYTES:
            raise ValueError(f"Invalid ML-KEM-1024 ciphertext length: {len(ct)}")
        s_hat = [_unpack_bits(dk_pke[i * 384 : (i + 1) * 384], MLKEM_N, 12) for i in range(MLKEM1024_K)]
        # Each u_i compressed at du=11 bits occupies 256 * 11 / 8 = 352 bytes (4 * 352 = 1408 bytes)
        u_polys = [
            _decompress_poly(_unpack_bits(ct[i * 352 : (i + 1) * 352], MLKEM_N, MLKEM1024_DU), MLKEM1024_DU)
            for i in range(MLKEM1024_K)
        ]
        v_poly = _decompress_poly(_unpack_bits(ct[1408:1568], MLKEM_N, MLKEM1024_DV), MLKEM1024_DV)

        su_hat = [0] * MLKEM_N
        for j in range(MLKEM1024_K):
            su_hat = poly_add(su_hat, ntt_base_mul(s_hat[j], ntt_forward(u_polys[j])))
        w_poly = poly_sub(v_poly, ntt_inverse(su_hat))
        return _decode_poly_to_message(w_poly)

    def keygen(self, *, seed: bytes | None = None) -> KEMKeyPair:
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-1024") as kem:
                pk = kem.generate_keypair()
                sk = kem.export_secret_key()
            kid = hashlib.sha256(pk).hexdigest()[:16]
            return KEMKeyPair(self.algorithm, self.provider_name, f"mlkem1024-{kid}", pk, sk)

        if seed is not None and len(seed) != 64:
            raise ValueError("Optional deterministic ML-KEM-1024 seed must be 64 bytes (d || z).")
        material = seed if seed is not None else os.urandom(64)
        d_seed, z_seed = material[:32], material[32:]
        ek, dk_pke = self._pke_keygen(d_seed)
        h_ek = hashlib.sha3_256(ek).digest()
        dk = dk_pke + ek + h_ek + z_seed
        kid = hashlib.sha256(ek).hexdigest()[:16]
        return KEMKeyPair(self.algorithm, self.provider_name, f"mlkem1024-{kid}", ek, dk)

    def encapsulate(self, public_key: bytes, *, randomness: bytes | None = None) -> tuple[bytes, bytes]:
        validate_mlkem1024_encapsulation_key(public_key)
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-1024") as kem:
                ct, ss = kem.encap_secret(public_key)
            return ct, ss

        m = randomness if randomness is not None else os.urandom(32)
        if len(m) != 32:
            raise ValueError("ML-KEM-1024 encapsulation randomness must be 32 bytes.")
        h_ek = hashlib.sha3_256(public_key).digest()
        kr = hashlib.sha3_512(m + h_ek).digest()
        shared_secret, r_coins = kr[:32], kr[32:]
        ciphertext = self._pke_encrypt(public_key, m, r_coins)
        return ciphertext, shared_secret

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if self._use_liboqs and _oqs is not None:
            with _oqs.KeyEncapsulation("ML-KEM-1024", secret_key) as kem:
                return kem.decap_secret(ciphertext)

        if len(secret_key) != self.SK_BYTES:
            raise ValueError(f"Expected {self.SK_BYTES}-byte ML-KEM-1024 secret key.")
        if len(ciphertext) != self.CT_BYTES:
            raise ValueError(f"Expected {self.CT_BYTES}-byte ML-KEM-1024 ciphertext.")

        dk_pke = secret_key[:1536]
        ek = secret_key[1536:3104]
        h_ek = secret_key[3104:3136]
        z_seed = secret_key[3136:3168]

        m_prime = self._pke_decrypt(dk_pke, ciphertext)
        kr_prime = hashlib.sha3_512(m_prime + h_ek).digest()
        k_prime, r_prime = kr_prime[:32], kr_prime[32:]
        k_bar = hashlib.shake_256(z_seed + ciphertext).digest(32)
        c_prime = self._pke_encrypt(ek, m_prime, r_prime)
        if hmac.compare_digest(ciphertext, c_prime):
            return k_prime
        return k_bar


class X25519MLKEM768HybridKEM:
    """IETF X25519 + NIST FIPS 203 ML-KEM-768 Composite Hybrid KEM (X-Wing / TLS 1.3 combiner).

    Geometry:
    - Public key : 32B X25519_pk || 1184B ML-KEM-768_ek = 1216 bytes
    - Secret key : 32B X25519_sk || 32B X25519_pk || 2400B ML-KEM-768_dk = 2464 bytes
    - Ciphertext : 32B X25519_eph_pk || 1088B ML-KEM-768_ct = 1120 bytes
    - Shared key : SHA3-256("X25519-MLKEM768-HYBRID-V1" || mlkem_ss || x25519_ss || eph_pk || rec_x25519_pk)
    """

    PK_BYTES = 32 + MLKEM768Engine.PK_BYTES  # 1216
    SK_BYTES = 64 + MLKEM768Engine.SK_BYTES  # 2464
    CT_BYTES = 32 + MLKEM768Engine.CT_BYTES  # 1120
    SS_BYTES = 32

    def __init__(self, mlkem: MLKEM768Engine | None = None) -> None:
        self._mlkem = mlkem or MLKEM768Engine()

    @property
    def algorithm(self) -> str:
        return "X25519-ML-KEM-768"

    @property
    def provider_name(self) -> str:
        return f"rfc7748-x25519+{self._mlkem.provider_name}"

    def keygen(self, *, seed: bytes | None = None) -> KEMKeyPair:
        if seed is not None and len(seed) != 96:
            raise ValueError("X25519-ML-KEM-768 deterministic seed must be 96 bytes (32B X25519 || 64B ML-KEM).")
        mat = seed if seed is not None else os.urandom(96)
        x_pk, x_sk = x25519_keygen(seed=mat[:32])
        pq_kp = self._mlkem.keygen(seed=mat[32:96])
        pk = x_pk + pq_kp.public_key
        sk = x_sk + x_pk + pq_kp.secret_key
        kid = hashlib.sha256(pk).hexdigest()[:16]
        return KEMKeyPair(
            algorithm=self.algorithm,
            provider=self.provider_name,
            key_id=f"x25519-mlkem768-{kid}",
            public_key=pk,
            secret_key=sk,
        )

    def encapsulate(
        self, public_key: bytes, *, randomness: bytes | None = None
    ) -> tuple[bytes, bytes]:
        if len(public_key) != self.PK_BYTES:
            raise ValueError(f"Expected {self.PK_BYTES}-byte X25519-ML-KEM-768 public key.")
        rec_x_pk, rec_pq_ek = public_key[:32], public_key[32:]
        if randomness is not None and len(randomness) != 64:
            raise ValueError("Hybrid encapsulation randomness must be 64 bytes (32B X25519 || 32B ML-KEM).")
        coins = randomness if randomness is not None else os.urandom(64)
        eph_x_pk, eph_x_sk = x25519_keygen(seed=coins[:32])
        x_ss = x25519_shared_secret(eph_x_sk, rec_x_pk)
        pq_ct, pq_ss = self._mlkem.encapsulate(rec_pq_ek, randomness=coins[32:64])
        combined_ss = hashlib.sha3_256(
            b"X25519-MLKEM768-HYBRID-V1" + pq_ss + x_ss + eph_x_pk + rec_x_pk
        ).digest()
        return eph_x_pk + pq_ct, combined_ss

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self.SK_BYTES:
            raise ValueError(f"Expected {self.SK_BYTES}-byte X25519-ML-KEM-768 secret key.")
        if len(ciphertext) != self.CT_BYTES:
            raise ValueError(f"Expected {self.CT_BYTES}-byte X25519-ML-KEM-768 ciphertext.")
        rec_x_sk, rec_x_pk, rec_pq_dk = secret_key[:32], secret_key[32:64], secret_key[64:]
        eph_x_pk, pq_ct = ciphertext[:32], ciphertext[32:]
        x_ss = x25519_shared_secret(rec_x_sk, eph_x_pk)
        pq_ss = self._mlkem.decapsulate(rec_pq_dk, pq_ct)
        return hashlib.sha3_256(
            b"X25519-MLKEM768-HYBRID-V1" + pq_ss + x_ss + eph_x_pk + rec_x_pk
        ).digest()


def hkdf_sha256(
    *,
    ikm: bytes,
    salt: bytes,
    info: bytes,
    length: int = 64,
) -> bytes:
    """RFC 5869 HKDF-Extract + HKDF-Expand using HMAC-SHA256."""
    if length < 1 or length > 255 * 32:
        raise ValueError("Invalid HKDF output length.")
    effective_salt = salt if salt else (b"\x00" * 32)
    prk = hmac.new(effective_salt, ikm, hashlib.sha256).digest()

    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def _xor_shake256_stream(key32: bytes, nonce16: bytes, data: bytes) -> bytes:
    """XOR data against a domain-separated SHAKE-256 keystream."""
    if len(key32) != 32 or len(nonce16) != 16:
        raise ValueError("Stream cipher requires 32-byte key and 16-byte nonce.")
    keystream = hashlib.shake_256(
        b"SOVEREIGN-PQC-STREAM-V1:" + key32 + nonce16
    ).digest(len(data))
    data_int = int.from_bytes(data, "big")
    ks_int = int.from_bytes(keystream, "big")
    return (data_int ^ ks_int).to_bytes(len(data), "big") if data else b""


@dataclass(frozen=True, slots=True)
class PQCSealedPayload:
    """Serializable hybrid PQC sealed envelope defending against HNDL attacks."""

    suite_id: str
    key_id: str
    kem_algorithm: str
    kem_provider: str
    nonce_b64: str
    classical_salt_b64: str
    kem_ciphertext_b64: str
    ciphertext_b64: str
    aad_b64: str
    mac_tag_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "key_id": self.key_id,
            "kem_algorithm": self.kem_algorithm,
            "kem_provider": self.kem_provider,
            "nonce_b64": self.nonce_b64,
            "classical_salt_b64": self.classical_salt_b64,
            "kem_ciphertext_b64": self.kem_ciphertext_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "aad_b64": self.aad_b64,
            "mac_tag_hex": self.mac_tag_hex,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PQCSealedPayload":
        return cls(
            suite_id=str(raw["suite_id"]),
            key_id=str(raw["key_id"]),
            kem_algorithm=str(raw["kem_algorithm"]),
            kem_provider=str(raw["kem_provider"]),
            nonce_b64=str(raw["nonce_b64"]),
            classical_salt_b64=str(raw["classical_salt_b64"]),
            kem_ciphertext_b64=str(raw["kem_ciphertext_b64"]),
            ciphertext_b64=str(raw["ciphertext_b64"]),
            aad_b64=str(raw["aad_b64"]),
            mac_tag_hex=str(raw["mac_tag_hex"]),
        )


class HybridPQCEnvelope:
    """High-level crypto-agile envelope combining ML-KEM-768 + HKDF-SHA256 + EtM."""

    def __init__(self, kem: KEMProvider | None = None) -> None:
        self.kem: KEMProvider = kem or MLKEM768Engine()

    def generate_keypair(self, *, seed: bytes | None = None) -> KEMKeyPair:
        return self.kem.keygen(seed=seed)

    @staticmethod
    def _build_mac_transcript(
        *,
        suite_id: str,
        key_id: str,
        nonce: bytes,
        classical_salt: bytes,
        kem_ct: bytes,
        ciphertext: bytes,
        aad: bytes,
    ) -> bytes:
        header = json.dumps(
            {"suite_id": suite_id, "key_id": key_id, "aad_len": len(aad)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return (
            len(header).to_bytes(4, "big")
            + header
            + nonce
            + classical_salt
            + len(kem_ct).to_bytes(4, "big")
            + kem_ct
            + len(aad).to_bytes(4, "big")
            + aad
            + ciphertext
        )

    @property
    def suite_id(self) -> str:
        return (
            SUITE_ID_CNSA2_MLKEM1024
            if self.kem.algorithm == "ML-KEM-1024"
            else SUITE_ID_HYBRID_MLKEM768
        )

    def seal(
        self,
        plaintext: bytes,
        *,
        recipient_public_key: bytes,
        key_id: str = "default",
        aad: bytes = b"",
    ) -> PQCSealedPayload:
        """Encapsulate a PQC shared secret and seal plaintext with Encrypt-then-MAC."""
        kem_ct, pqc_ss = self.kem.encapsulate(recipient_public_key)
        nonce = os.urandom(16)
        classical_salt = os.urandom(32)
        active_suite = self.suite_id

        # Classical binding secret mixed into HKDF IKM alongside ML-KEM shared secret
        classical_binding = hashlib.sha256(
            classical_salt + hashlib.sha256(recipient_public_key).digest() + nonce
        ).digest()

        info = (
            f"{active_suite}|kid={key_id}|alg={self.kem.algorithm}".encode(
                "utf-8"
            )
        )
        key_material = hkdf_sha256(
            ikm=pqc_ss + classical_binding,
            salt=classical_salt,
            info=info,
            length=64,
        )
        enc_key, mac_key = key_material[:32], key_material[32:64]

        ciphertext = _xor_shake256_stream(enc_key, nonce, plaintext)
        transcript = self._build_mac_transcript(
            suite_id=active_suite,
            key_id=key_id,
            nonce=nonce,
            classical_salt=classical_salt,
            kem_ct=kem_ct,
            ciphertext=ciphertext,
            aad=aad,
        )
        mac_tag = hmac.new(mac_key, transcript, hashlib.sha256).hexdigest()

        return PQCSealedPayload(
            suite_id=active_suite,
            key_id=key_id,
            kem_algorithm=self.kem.algorithm,
            kem_provider=self.kem.provider_name,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            classical_salt_b64=base64.b64encode(classical_salt).decode("ascii"),
            kem_ciphertext_b64=base64.b64encode(kem_ct).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
            aad_b64=base64.b64encode(aad).decode("ascii"),
            mac_tag_hex=mac_tag,
        )

    def open(
        self,
        sealed: PQCSealedPayload,
        *,
        recipient_secret_key: bytes,
        recipient_public_key: bytes,
        expected_aad: bytes | None = None,
    ) -> bytes:
        """Verify Encrypt-then-MAC integrity BEFORE decrypting payload."""
        if sealed.suite_id not in (SUITE_ID_HYBRID_MLKEM768, SUITE_ID_CNSA2_MLKEM1024):
            raise EnvelopeAuthenticationError(
                f"Unsupported PQC suite_id: {sealed.suite_id!r}"
            )

        nonce = base64.b64decode(sealed.nonce_b64)
        classical_salt = base64.b64decode(sealed.classical_salt_b64)
        kem_ct = base64.b64decode(sealed.kem_ciphertext_b64)
        ciphertext = base64.b64decode(sealed.ciphertext_b64)
        aad = base64.b64decode(sealed.aad_b64)

        if expected_aad is not None and not hmac.compare_digest(aad, expected_aad):
            raise EnvelopeAuthenticationError("Associated data (AAD) mismatch.")

        pqc_ss = self.kem.decapsulate(recipient_secret_key, kem_ct)
        classical_binding = hashlib.sha256(
            classical_salt + hashlib.sha256(recipient_public_key).digest() + nonce
        ).digest()

        info = (
            f"{sealed.suite_id}|kid={sealed.key_id}|alg={self.kem.algorithm}".encode(
                "utf-8"
            )
        )
        key_material = hkdf_sha256(
            ikm=pqc_ss + classical_binding,
            salt=classical_salt,
            info=info,
            length=64,
        )
        enc_key, mac_key = key_material[:32], key_material[32:64]

        transcript = self._build_mac_transcript(
            suite_id=sealed.suite_id,
            key_id=sealed.key_id,
            nonce=nonce,
            classical_salt=classical_salt,
            kem_ct=kem_ct,
            ciphertext=ciphertext,
            aad=aad,
        )
        expected_mac = hmac.new(mac_key, transcript, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, sealed.mac_tag_hex):
            raise EnvelopeAuthenticationError(
                "PQC envelope HMAC-SHA256 verification failed: ciphertext, KEM capsule, or AAD tampered."
            )

        return _xor_shake256_stream(enc_key, nonce, ciphertext)
