import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


D = -121665 * _inv(121666) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
Point = tuple[int, int, int, int]


def _add(p: Point, q: Point) -> Point:
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point: Point) -> Point:
    res: Point = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            res = _add(res, point)
        point = _add(point, point)
        scalar >>= 1
    return res


def _equal(p: Point, q: Point) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    return P - x if (x & 1) != sign else x


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
assert _GX is not None
G: Point = (_GX, _GY, 1, _GX * _GY % P)


def _decompress(data: bytes) -> Point | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    x = _recover_x(y & ((1 << 255) - 1), y >> 255)
    return None if x is None else (x, y & ((1 << 255) - 1), 1, x * (y & ((1 << 255) - 1)) % P)


def _compress(point: Point) -> bytes:
    zinv = _inv(point[2])
    x, y = point[0] * zinv % P, point[1] * zinv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _hash_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _secret(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return scalar, digest[32:]


IDENTITY: Point = (0, 1, 1, 0)


def _small_order(point: Point) -> bool:
    # The cofactor is 8: a point of order 1, 2, 4 or 8 collapses to the identity.
    return _equal(_mul(8, point), IDENTITY)


def is_valid_public_key(public_key: bytes) -> bool:
    """A canonical encoding of a point in the prime-order subgroup, excluding small-order points."""
    if len(public_key) != 32:
        return False
    point = _decompress(public_key)
    if point is None or _compress(point) != public_key or _small_order(point):
        return False
    return _equal(_mul(L, point), IDENTITY)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a, r = _decompress(public_key), _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    if _small_order(a) or _small_order(r):
        return False
    h = _hash_int(signature[:32] + public_key + message) % L
    return _equal(_mul(s, G), _add(r, _mul(h, a)))


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return _compress(_mul(_secret(seed)[0], G))


def sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _secret(seed)
    pub = _compress(_mul(scalar, G))
    r = _hash_int(prefix + message) % L
    enc_r = _compress(_mul(r, G))
    h = _hash_int(enc_r + pub + message) % L
    return enc_r + ((r + h * scalar) % L).to_bytes(32, "little")


def raw_public_key(spki_der: bytes) -> bytes:
    if len(spki_der) != 44 or not spki_der.startswith(SPKI_PREFIX):
        raise ValueError("not an Ed25519 SubjectPublicKeyInfo")
    return spki_der[12:]
