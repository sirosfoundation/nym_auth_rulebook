#!/usr/bin/env python3
"""
Deterministic TEST fixture generator for the nym_auth mso_mdoc attestation, rulebook v0.7, item
layout: bsc and psc are IssuerSignedItems in the namespace "eu.nym_auth.v1" of any mso_mdoc
credential. AES-128 commitments, compressed device key, pseudonym PRF "aes-128".

TEST ONLY: every key below is derived from a public label. Never use them outside tests.

Honest credentials:
  item_iso          docType eu.europa.ec.eudi.nym_auth.1. MSO keys in the order of the ISO/IEC 18013-5
                    CDDL, item keys digestID, random, elementIdentifier, elementValue, shortest heads.
  item_reordered    docType eu.europa.ec.eudi.nym_auth.1. Other MSO, validityInfo, deviceKey and item
                    key orders, expectedUpdate, 32-byte random, non-sequential digestIDs, psc of 32
                    zero bytes, device key with odd y. Shortest heads.
  pid               docType eu.europa.ec.eudi.pid.1. Its own data elements beside bsc and psc. The
                    device key holds y as a 32-byte byte string.
Credentials of the cheat vectors (bytes an issuer signs; the holder chose some values):
  cheat_psc_as_bsc  item layout. The holder sent a bsc commitment over its own key as its psc.
  cheat_portrait    pid. The holder-supplied portrait embeds an identifier "bsc" and a commitment.
  cheat_decoy       decoy-digest layout. The holder sent the digest of a fake bsc item as its psc.
  foreign_bsc       pid with a second bsc item, holder-chosen, in the namespace org.example.loyalty.
  value_before_key  pid whose portrait item puts its holder-supplied value, which holds an identifier
                    "bsc" and a commitment, before the issuer's key elementIdentifier.
  long_head         item_iso with a 2-byte head on the key "validUntil", which ISO/IEC 18013-5 forbids.
Credentials of the non-vectors. Each breaks one issuer rule of the item layout, which closes the case:
  protected_header  the protected header holds "validUntil" and a later tdate (issuer rule 6).
  kid_windows       pid whose deviceKey holds a holder-chosen kid: the digests of a fake bsc item and
                    a fake psc item (issuer rule 5).
  kid_validUntil    item_iso whose deviceKey kid holds 6A 'validUntil' C0 74 and a later date (rule 5).
  two_holder_digests  a membership credential with two wallet-supplied value digests (rule 5).
  indefinite_key    pid whose portrait item spells its key elementIdentifier with indefinite length,
                    and whose holder-supplied portrait holds an identifier "bsc" and a commitment (rule 1).
  other_type        a loyalty credential of the same issuer whose bsc commits to another seed and to
                    a birth date that the holder declared (rule 8).
  correction_overlap  pid of the same subject and seed with an older birth date record, valid
                    beside the others (rule 8).
  y_off_curve       item_iso whose deviceKey y is no coordinate of the point: it holds 6A 'validUntil'
                    C0 74 and a later date (rule 5).
  p521_key          item_iso whose device key is a P-521 key; its x holds 6A 'validUntil' C0 74, a
                    later date and the x of a P-256 key that the holder holds (rule 5).

Files:
  vectors_<name>.json, issuer_signed_<name>.cbor, mso_<name>.cbor     every credential
  device_response_{redirect,dcapi}_<name>.cbor                        honest credentials
  statements.json   instances of the item-layout statement: public values, witness, expected outcome
  iaca.der, ds.der

Usage: python3 gen_nym_auth_v07_item.py [outdir]
Requires: cryptography >= 44 (deterministic ECDSA, RFC 6979).
"""
import calendar, datetime as dt, hashlib, json, pathlib, re, sys
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
OUT.mkdir(parents=True, exist_ok=True)

NYM_DOCTYPE, PID_DOCTYPE = "eu.europa.ec.eudi.nym_auth.1", "eu.europa.ec.eudi.pid.1"
NS, PID_NS, LOYALTY_NS = "eu.nym_auth.v1", "eu.europa.ec.eudi.pid.1", "org.example.loyalty"
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
sha256 = lambda b: hashlib.sha256(b).digest()
ECDSA = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
H = lambda b: b.hex()

# ---------------------------------------------------------------- CBOR encoder with chosen heads
class C:
    """A CBOR data item. `size` is the number of argument bytes of its head (0, 1, 2, 4 or 8); None
    gives the shortest head. Python values encode with the shortest heads and maps keep their order."""
    def __init__(self, kind, value, size=None):
        self.kind, self.value, self.size = kind, value, size
U = lambda n, size=None: C("uint", n, size)
Neg = lambda n, size=None: C("nint", n, size)
Bs = lambda b, size=None: C("bstr", b, size)
Tx = lambda s, size=None: C("tstr", s, size)
Mp = lambda pairs, size=None: C("map", pairs, size)
Tg = lambda tag, item, size=None: C("tag", (tag, item), size)
Raw = lambda b: C("raw", b)

def head(major, n, size=None):
    if size is None:
        size = 0 if n < 24 else 1 if n < 2**8 else 2 if n < 2**16 else 4 if n < 2**32 else 8
    if size == 0:
        assert n < 24
        return bytes([major << 5 | n])
    assert n < 1 << (8 * size)
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[size]]) + n.to_bytes(size, "big")

def enc(x):
    if isinstance(x, C):
        k, v, s = x.kind, x.value, x.size
        if k == "uint": return head(0, v, s)
        if k == "nint": return head(1, -1 - v, s)
        if k == "bstr": return head(2, len(v), s) + v
        if k == "tstr": b = v.encode(); return head(3, len(b), s) + b
        if k == "map": return head(5, len(v), s) + b"".join(enc(a) + enc(b) for a, b in v)
        if k == "tag": return head(6, v[0], s) + enc(v[1])
        if k == "raw": return v
        raise ValueError(k)
    if x is True: return b"\xf5"
    if x is False: return b"\xf4"
    if x is None: return b"\xf6"
    if isinstance(x, int): return head(0, x) if x >= 0 else head(1, -1 - x)
    if isinstance(x, bytes): return head(2, len(x)) + x
    if isinstance(x, str): b = x.encode(); return head(3, len(b)) + b
    if isinstance(x, list): return head(4, len(x)) + b"".join(enc(i) for i in x)
    if isinstance(x, dict): return head(5, len(x)) + b"".join(enc(a) + enc(b) for a, b in x.items())
    raise TypeError(type(x))

tag24 = lambda b: Tg(24, Bs(b))

# ---------------------------------------------------------------- primitives
def aes(key, block):                               # AES-128-Enc: FIPS 197, one block, no mode
    assert len(key) == 16 and len(block) == 16
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()

def commit_b(seed, birth_date):                    # nym_auth, Attributes
    return aes(seed, b"nym/b\x01" + birth_date.encode()) + aes(seed, b"nym/b\x02" + bytes(10))

def commit_p(seed):
    return aes(seed, b"nym/p\x01" + bytes(10)) + aes(seed, b"nym/p\x02" + bytes(10))

def key(label):
    d = int.from_bytes(sha256(b"nym_auth TEST ONLY key: " + label.encode()), "big") % (P256_N - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())

def xy(pub):
    n = pub.public_numbers()
    return n.x.to_bytes(32, "big"), n.y.to_bytes(32, "big")

def sign(priv, data):
    r, s = decode_dss_signature(priv.sign(data, ECDSA))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")

def y_on_curve(x, odd):
    """y with (x, y) on P-256 and the given parity, or None when x is no x-coordinate."""
    rhs = (x ** 3 - 3 * x + P256_B) % P256_P
    y = pow(rhs, (P256_P + 1) // 4, P256_P)
    if y * y % P256_P != rhs:
        return None
    return y if (y & 1) == odd else P256_P - y

# ---------------------------------------------------------------- holder inputs (same as the v0.7 vectors)
secret_seed  = bytes(range(16))                     # 000102...0f
private_seed = bytes(range(0x10, 0x20))             # 101112...1f
birth_date   = "2010-05-17"
bsc, psc_real = commit_b(secret_seed, birth_date), commit_p(private_seed)
# the cheating holder's own key and birth date, for the cheat vectors
cheat_seed, cheat_birth_date = bytes(range(0x20, 0x30)), "1990-01-01"
bsc_cheat = commit_b(cheat_seed, cheat_birth_date)

# ---------------------------------------------------------------- keys and certificates (as the v0.7 vectors)
iaca_key, ds_key = key("iaca"), key("document-signer")
dev_even = key("device")
i = 0
while True:                                         # first label whose y is odd
    dev_odd = key(f"device-odd-{i}")
    if xy(dev_odd.public_key())[1][-1] & 1:
        ODD_LABEL = f"device-odd-{i}"
        break
    i += 1
nb, na = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc), dt.datetime(2028, 10, 1, tzinfo=dt.timezone.utc)
name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
iaca_name, ds_name = name("nym_auth TEST IACA"), name("nym_auth TEST Document Signer")
ski = lambda k: x509.SubjectKeyIdentifier.from_public_key(k.public_key())
iaca = (x509.CertificateBuilder().subject_name(iaca_name).issuer_name(iaca_name)
        .public_key(iaca_key.public_key()).serial_number(1).not_valid_before(nb).not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(ski(iaca_key), critical=False)
        .sign(iaca_key, hashes.SHA256(), ecdsa_deterministic=True))
ds = (x509.CertificateBuilder().subject_name(ds_name).issuer_name(iaca_name)
      .public_key(ds_key.public_key()).serial_number(2).not_valid_before(nb).not_valid_after(na)
      .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
      .add_extension(x509.ExtendedKeyUsage([ObjectIdentifier("1.0.18013.5.1.2")]), critical=True)
      .add_extension(ski(ds_key), critical=False)
      .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(iaca_key.public_key()), critical=False)
      .sign(iaca_key, hashes.SHA256(), ecdsa_deterministic=True))
ds_der, iaca_der = ds.public_bytes(serialization.Encoding.DER), iaca.public_bytes(serialization.Encoding.DER)
(OUT / "iaca.der").write_bytes(iaca_der); (OUT / "ds.der").write_bytes(ds_der)
priv_hex = lambda k: k.private_numbers().private_value.to_bytes(32, "big").hex()

# ---------------------------------------------------------------- sessions (rulebook Binding)
jwk = {"crv": "P-256", "kty": "EC", "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
       "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"}
jwk_thumb = sha256(json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode())
client_id, nonce = "x509_san_dns:rp.example.com", "n-0S6_WzA2Mj"
response_uri, origin = "https://rp.example.com/response", "https://rp.example.com"
HANDOVERS = {
    "redirect": ["OpenID4VPHandover", sha256(enc([client_id, nonce, jwk_thumb, response_uri]))],
    "dcapi":    ["OpenID4VPDCAPIHandover", sha256(enc([origin, nonce, jwk_thumb]))],
}
SESSION_INPUTS = {
    "redirect": {"client_id": client_id, "nonce": nonce, "jwk_thumbprint": H(jwk_thumb), "response_uri": response_uri},
    "dcapi": {"origin": origin, "nonce": nonce, "jwk_thumbprint": H(jwk_thumb)},
}
EMPTY_DEVICE_NS = enc(tag24(enc({})))

def device_message(channel, doc_type):
    """CBOR of the device signature's Sig_structure; e2 is its SHA-256 (system file, Section 5)."""
    da = enc(tag24(enc(["DeviceAuthentication", [None, None, HANDOVERS[channel]], doc_type, Raw(EMPTY_DEVICE_NS)])))
    return da, enc(["Signature1", enc({1: -7}), b"", da])

# ---------------------------------------------------------------- pseudonyms and age ranges
Z = bytes(32)
verifier_id, verifier_context = client_id, "account-42"
vi = sha256(verifier_id.encode())
vi_ar = sha256(vi + sha256(verifier_context.encode()))
SSC = "known-offender-matching-ssc"

def h_of(config, verifier_input):
    return sha256(("nym_auth/v1/aes-128/" + config).encode() + Z + verifier_input)

def nym_aes(seed, h):
    return aes(seed, h[:16]) + aes(seed, h[16:])

def _before(y, m, d): return dt.date(y, m, d) if (m, d) != (2, 29) or calendar.isleap(y) else dt.date(y, 2, 28)
def _after(y, m, d):  return dt.date(y, m, d) + dt.timedelta(days=1) if (m, d) != (2, 29) or calendar.isleap(y) else dt.date(y, 3, 1)
def age_bounds(D, rng):
    m = re.fullmatch(r"(\d+)-(\d+)|(\d+)\+|(\d+)-", rng)
    A, B = ((int(m.group(1)), int(m.group(2))) if m.group(1) is not None else
            (int(m.group(3)), None) if m.group(3) is not None else (None, int(m.group(4))))
    E = _after(D.year - (B + 1), D.month, D.day) if B is not None else None
    C_ = _before(D.year - A, D.month, D.day) if A is not None else None
    return (E.isoformat() if E else None), (C_.isoformat() if C_ else None)

PROOF_TIME = "2026-10-27T12:00:00Z"

# ---------------------------------------------------------------- credentials
def item(digest_id, rnd, ident, value, order=("digestID", "random", "elementIdentifier", "elementValue")):
    """IssuerSignedItemBytes: tag 24 on the bstr of the item map, its keys in `order`."""
    fields = {"digestID": digest_id, "random": rnd, "elementIdentifier": ident, "elementValue": value}
    return enc(tag24(enc(Mp([(k, fields[k]) for k in order]))))

def rnd_for(cred, ident, n):
    return sha256(f"nym_auth TEST random {cred} {ident}".encode())[:n]

VALIDITY = {"signed": "2026-10-27T00:00:00Z", "validFrom": "2026-10-27T00:00:00Z", "validUntil": "2027-10-27T00:00:00Z"}

def iso_mso(doc_type, value_digests, dev, validity, y_form="bool", key_extra=(), device_key=None):
    dx, dy = xy(dev.public_key())
    y_value = bool(dy[-1] & 1) if y_form == "bool" else dy
    vinfo = [(k, Tg(0, Tx(v))) for k, v in validity.items()]
    return enc(Mp([
        ("version", "1.0"),
        ("digestAlgorithm", "SHA-256"),
        ("valueDigests", Mp([(ns, Mp([(d, Bs(dg)) for d, dg in digs])) for ns, digs in value_digests])),
        ("deviceKeyInfo", {"deviceKey": device_key or Mp([(1, 2), (-1, 1), (-2, dx), (-3, y_value)] + list(key_extra))}),
        ("docType", doc_type),
        ("validityInfo", Mp(vinfo)),
    ]))

def finish(cname, doc_type, mso, name_spaces, dev, honest=True, layout="item", extra=None, protected=None):
    payload = enc(tag24(mso))
    prot = enc(protected if protected is not None else {1: -7})
    S = enc(["Signature1", prot, b"", payload])
    sig = sign(ds_key, S)
    issuer_auth = [prot, {33: ds_der}, payload, sig]
    issuer_signed = enc({"nameSpaces": Mp([(ns, [Raw(i) for i in items]) for ns, items in name_spaces]),
                         "issuerAuth": issuer_auth} if name_spaces else {"issuerAuth": issuer_auth})
    (OUT / f"issuer_signed_{cname}.cbor").write_bytes(issuer_signed)
    (OUT / f"mso_{cname}.cbor").write_bytes(mso)
    dx, dy = xy(dev.public_key())
    sessions = {}
    if honest:
        for ch in HANDOVERS:
            da, msg = device_message(ch, doc_type)
            dsig = sign(dev, msg)
            doc = {"docType": doc_type, "issuerSigned": Raw(issuer_signed),
                   "deviceSigned": {"nameSpaces": Raw(EMPTY_DEVICE_NS),
                                    "deviceAuth": {"deviceSignature": [enc({1: -7}), {}, None, dsig]}}}
            resp = enc({"version": "1.0", "documents": [doc], "status": 0})
            (OUT / f"device_response_{ch}_{cname}.cbor").write_bytes(resp)
            sessions[ch] = {"inputs": SESSION_INPUTS[ch], "handover_hash": H(HANDOVERS[ch][1]),
                            "device_authentication_bytes_tag24": H(da), "device_sig_structure": H(msg),
                            "e2": H(sha256(msg)), "device_signature_r_s": H(dsig), "device_response": H(resp)}
    vec = {
        "_comment": f"TEST ONLY. nym_auth mso_mdoc fixture, rulebook v0.7, {layout} layout: {CREDENTIALS[cname]}",
        "layout": layout,
        "doc_type": doc_type,
        "issuer_signed_cbor": H(issuer_signed),
        "mso": H(mso), "mso_length": len(mso),
        "issuer_auth": {"protected": H(prot), "sig_structure": H(S), "sig_structure_length": len(S),
                        "e": H(sha256(S)), "signature_r_s": H(sig)},
        "items": [{"namespace": ns, "item_bytes_tag24": H(it), "digest": H(sha256(it))}
                  for ns, items in name_spaces for it in items],
        "keys": {"document_signer": {"d": priv_hex(ds_key), "cert_der": H(ds_der)},
                 "iaca": {"d": priv_hex(iaca_key), "cert_der": H(iaca_der)},
                 "device": {"x": H(dx), "y": H(dy), "y_is_odd": bool(dy[-1] & 1), "d": priv_hex(dev),
                            "label": "device" if dev is dev_even else ODD_LABEL}},
        "sessions": sessions,
    }
    vec.update(extra or {})
    (OUT / f"vectors_{cname}.json").write_text(json.dumps(vec, indent=2) + "\n")
    return {"S": S, "sig": sig, "dev": dev, "doc_type": doc_type, "mso": mso}

CREDENTIALS = {
    "item_iso": "docType eu.europa.ec.eudi.nym_auth.1; MSO keys in the ISO/IEC 18013-5 CDDL order; shortest heads.",
    "item_reordered": ("docType eu.europa.ec.eudi.nym_auth.1; other MSO, validityInfo, deviceKey and item key orders; "
                       "expectedUpdate; 32-byte random; psc is 32 zero bytes; device key with odd y; shortest heads."),
    "pid": "docType eu.europa.ec.eudi.pid.1 with its own data elements beside bsc and psc; y as a 32-byte bstr.",
    "cheat_psc_as_bsc": "item layout; the holder sent a bsc commitment over its own key and birth date as its psc.",
    "cheat_portrait": "pid; the holder-supplied portrait embeds the bytes 'elementIdentifier' 63 'bsc' and a bsc commitment.",
    "cheat_decoy": "decoy-digest layout; the holder sent the digest of a fake bsc item as its psc.",
    "foreign_bsc": "pid; a second bsc item, with a holder-chosen value, in the namespace org.example.loyalty.",
    "value_before_key": "pid; the portrait item's holder-supplied value comes before the issuer's key elementIdentifier.",
    "long_head": "as item_iso, with the head 78 0A on the key 'validUntil': no shortest head, so no ISO/IEC 18013-5 encoding.",
    "protected_header": "as item_iso; the protected header holds 'validUntil' and a later tdate. Breaks issuer rule 6.",
    "kid_windows": "pid; the deviceKey holds a kid that the holder chose: the digests of a fake bsc and a fake psc item. Breaks issuer rule 5.",
    "kid_validUntil": "as item_iso; the deviceKey holds a kid that the holder chose: 6A 'validUntil' C0 74 and a later date. Breaks issuer rule 5.",
    "two_holder_digests": "a membership credential with two value digests that the wallet supplied. Breaks issuer rule 5.",
    "indefinite_key": "pid; the portrait item spells its key elementIdentifier with indefinite length. Breaks issuer rule 1.",
    "other_type": "a loyalty credential whose bsc commits to another seed and a declared birth date. Breaks issuer rule 8.",
    "correction_overlap": "pid of the same seed with an older birth date record, valid beside the others. Breaks issuer rule 8.",
    "y_off_curve": "as item_iso; the deviceKey y is no coordinate of the point and holds a validUntil label and date. Breaks issuer rule 5.",
    "p521_key": "as item_iso with a P-521 device key whose x holds a validUntil label, a date and a P-256 x. Breaks issuer rule 5.",
}

def openings(private):
    return {"secret_seed": H(secret_seed), "birth_date": birth_date, "private_seed": H(private_seed) if private else None}

def aes_kat(psc_value, private):
    cases = []
    for config, seed_name, seed, vin in ((SSC, "secret_seed", secret_seed, vi),
                                         ("account-recovery-ssc", "secret_seed", secret_seed, vi_ar),
                                         ("known-offender-matching-psc", "private_seed", private_seed, vi)):
        if seed_name == "private_seed" and not private:
            continue
        h = h_of(config, vin)
        cases.append({"config": config, "seed": seed_name, "verifier_input": H(vin), "H": H(h), "pseudonym": H(nym_aes(seed, h))})
    return {"fips197_c1": {"key": "000102030405060708090a0b0c0d0e0f", "plaintext": "00112233445566778899aabbccddeeff",
                           "ciphertext": "69c4e0d86a7b0430d8cdb78070b4c55a"},
            "bsc": H(bsc), "psc": H(psc_value), "pseudonym": cases}

def expected():
    D = dt.date.fromisoformat(PROOF_TIME[:10])
    cases = []
    for r in ["13-17", "16-16", "16+", "16-", "17+", "12-15", "18+"]:
        E, C_ = age_bounds(D, r)
        cases.append({"range": r, "E": E, "C": C_, "holds": (E is None or E <= birth_date) and (C_ is None or birth_date <= C_)})
    return {"age_check": {"proof_time": PROOF_TIME, "D": D.isoformat(), "birth_date": birth_date, "cases": cases},
            "pseudonym_inputs": {"verifier_id": verifier_id, "verifier_input_sha256": H(vi), "verifier_context": verifier_context}}

def honest_extra(psc_value, private):
    return {"aes128_kat": aes_kat(psc_value, private), "holder_openings": openings(private),
            "commitments": {"bsc": H(bsc), "psc": H(psc_value)}, "expected": expected()}

built, items_of = {}, {}

# item_iso: ISO CDDL key order, shortest heads, 16-byte random
it_b = item(0, rnd_for("item_iso", "bsc", 16), "bsc", bsc)
it_p = item(1, rnd_for("item_iso", "psc", 16), "psc", psc_real)
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY)
built["item_iso"] = finish("item_iso", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even,
                           extra=honest_extra(psc_real, True))
items_of["item_iso"] = (it_b, it_p)

# item_reordered: other key orders, shortest heads, expectedUpdate after validUntil
RE_VALIDITY = {"signed": "2026-10-20T00:00:00Z", "validFrom": "2026-10-27T00:00:00Z",
               "validUntil": "2027-10-27T00:00:00Z", "expectedUpdate": "2028-04-27T00:00:00Z"}
re_order = ("elementValue", "elementIdentifier", "random", "digestID")
it_b = item(7, rnd_for("item_reordered", "bsc", 32), "bsc", bsc, re_order)
it_p = item(3, rnd_for("item_reordered", "psc", 32), "psc", bytes(32), re_order)
dx, dy = xy(dev_odd.public_key())
mso = enc(Mp([
    ("validityInfo", Mp([
        ("validUntil", Tg(0, Tx(RE_VALIDITY["validUntil"]))),
        ("expectedUpdate", Tg(0, Tx(RE_VALIDITY["expectedUpdate"]))),
        ("validFrom", Tg(0, Tx(RE_VALIDITY["validFrom"]))),
        ("signed", Tg(0, Tx(RE_VALIDITY["signed"]))),
    ])),
    ("docType", NYM_DOCTYPE),
    ("deviceKeyInfo", {"deviceKey": Mp([(-1, 1), (1, 2), (-3, bool(dy[-1] & 1)), (-2, dx)])}),
    ("valueDigests", Mp([(NS, Mp([(3, sha256(it_p)), (7, sha256(it_b))]))])),
    ("digestAlgorithm", "SHA-256"),
    ("version", "1.0"),
]))
built["item_reordered"] = finish("item_reordered", NYM_DOCTYPE, mso, [(NS, [it_p, it_b])], dev_odd,
                                 extra=honest_extra(bytes(32), False))
items_of["item_reordered"] = (it_b, it_p)

# pid: another docType, its own data elements, 32-byte random
PID_ELEMENTS = [("family_name", "TEST-Lindqvist"), ("given_name", "Ada"), ("birth_date", Tg(1004, Tx(birth_date))),
                ("issuing_country", "SE"), ("issuing_authority", "TEST PID authority")]
PID_VALIDITY = dict(VALIDITY, expectedUpdate="2027-04-27T00:00:00Z")

def pid_items(cname, extra_elements=()):
    out = []
    for n, (ident, val) in enumerate(list(PID_ELEMENTS) + list(extra_elements)):
        out.append(item(n, rnd_for(cname, ident, 32), ident, val if isinstance(val, (C, bytes)) else Tx(val)))
    return out

pid_its = pid_items("pid")
it_b = item(5, rnd_for("pid", "bsc", 32), "bsc", bsc)
it_p = item(6, rnd_for("pid", "psc", 32), "psc", psc_real)
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(pid_its)]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))])], dev_even, PID_VALIDITY, y_form="bstr")
built["pid"] = finish("pid", PID_DOCTYPE, mso, [(PID_NS, pid_its), (NS, [it_b, it_p])], dev_even,
                      extra=honest_extra(psc_real, True))
items_of["pid"] = (it_b, it_p)

# cheat_psc_as_bsc: the holder's psc is a bsc commitment over its own key and birth date
it_b = item(0, rnd_for("cheat_psc_as_bsc", "bsc", 16), "bsc", bsc)
it_p = item(1, rnd_for("cheat_psc_as_bsc", "psc", 16), "psc", bsc_cheat)
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY)
built["cheat_psc_as_bsc"] = finish("cheat_psc_as_bsc", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False)
items_of["cheat_psc_as_bsc"] = (it_b, it_p)

# cheat_portrait: a holder-supplied portrait carries an identifier "bsc" and a commitment
PORTRAIT = (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"elementIdentifier" + b"\x63" + b"bsc" + bsc_cheat
            + b"TEST portrait" + b"\xff\xd9")
port_its = pid_items("cheat_portrait", [("portrait", Bs(PORTRAIT))])
it_b = item(5, rnd_for("cheat_portrait", "bsc", 32), "bsc", bsc)
it_p = item(6, rnd_for("cheat_portrait", "psc", 32), "psc", psc_real)
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(port_its)]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))])], dev_even, PID_VALIDITY)
built["cheat_portrait"] = finish("cheat_portrait", PID_DOCTYPE, mso, [(PID_NS, port_its), (NS, [it_b, it_p])],
                                 dev_even, honest=False)
items_of["cheat_portrait"] = (it_b, it_p, port_its[-1])

# cheat_decoy: decoy-digest layout of v0.7; the holder sent SHA-256 of a fake bsc item as its psc
fake_b = item(0, rnd_for("cheat_decoy", "fake bsc", 16), "bsc", bsc_cheat)
fake_p = item(1, rnd_for("cheat_decoy", "fake psc", 16), "psc", psc_real)
dx, dy = xy(dev_even.public_key())
mso = enc({"version": "1.0", "digestAlgorithm": "SHA-256", "docType": NYM_DOCTYPE,
           "valueDigests": {NS: {0: bsc, 1: sha256(fake_b)}},
           "deviceKeyInfo": {"deviceKey": {1: 2, -1: 1, -2: dx, -3: bool(dy[-1] & 1)}},
           "validityInfo": {k: Tg(0, Tx(v)) for k, v in VALIDITY.items()}})
built["cheat_decoy"] = finish("cheat_decoy", NYM_DOCTYPE, mso, [], dev_even, honest=False, layout="decoy-digest")
items_of["cheat_decoy"] = (fake_b, fake_p)

# foreign_bsc: a second bsc item, with a holder-chosen value, in another namespace
fb_its = pid_items("foreign_bsc")
it_b = item(5, rnd_for("foreign_bsc", "bsc", 32), "bsc", bsc)
it_p = item(6, rnd_for("foreign_bsc", "psc", 32), "psc", psc_real)
it_f = item(9, rnd_for("foreign_bsc", "loyalty bsc", 32), "bsc", bsc_cheat)
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(fb_its)]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))]), (LOYALTY_NS, [(9, sha256(it_f))])],
              dev_even, PID_VALIDITY)
built["foreign_bsc"] = finish("foreign_bsc", PID_DOCTYPE, mso, [(PID_NS, fb_its), (NS, [it_b, it_p]), (LOYALTY_NS, [it_f])],
                              dev_even, honest=False, extra={"breaks": ["issuer rule 2", "issuer rule 3"]})
items_of["foreign_bsc"] = (it_b, it_p, it_f)

# value_before_key: the portrait value, which holds 'elementIdentifier' 63 'bsc' and a commitment, precedes the key
PORTRAIT_FIRST = b"JFIF" + b"elementIdentifier" + b"\x63" + b"bsc" + bsc_cheat + b"TEST"
port_first = item(7, rnd_for("value_before_key", "portrait", 32), "portrait", Bs(PORTRAIT_FIRST),
                  ("elementValue", "elementIdentifier", "random", "digestID"))
vb_its = pid_items("value_before_key")
it_b = item(5, rnd_for("value_before_key", "bsc", 32), "bsc", bsc)
it_p = item(6, rnd_for("value_before_key", "psc", 32), "psc", psc_real)
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(vb_its)] + [(7, sha256(port_first))]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))])], dev_even, PID_VALIDITY, y_form="bstr")
built["value_before_key"] = finish("value_before_key", PID_DOCTYPE, mso, [(PID_NS, vb_its + [port_first]), (NS, [it_b, it_p])],
                                   dev_even, honest=False)
items_of["value_before_key"] = (it_b, it_p, port_first)

# long_head: item_iso with the head 78 0A on the key "validUntil"
it_b = item(0, rnd_for("long_head", "bsc", 16), "bsc", bsc)
it_p = item(1, rnd_for("long_head", "psc", 16), "psc", psc_real)
dx, dy = xy(dev_even.public_key())
mso = enc(Mp([
    ("version", "1.0"), ("digestAlgorithm", "SHA-256"),
    ("valueDigests", {NS: {0: sha256(it_b), 1: sha256(it_p)}}),
    ("deviceKeyInfo", {"deviceKey": {1: 2, -1: 1, -2: dx, -3: bool(dy[-1] & 1)}}),
    ("docType", NYM_DOCTYPE),
    ("validityInfo", Mp([("signed", Tg(0, Tx(VALIDITY["signed"]))), ("validFrom", Tg(0, Tx(VALIDITY["validFrom"]))),
                         (Tx("validUntil", 1), Tg(0, Tx(VALIDITY["validUntil"])))])),
]))
built["long_head"] = finish("long_head", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                            extra={"breaks": ["issuer rule 1"]})
items_of["long_head"] = (it_b, it_p)

# ---------------------------------------------------------------- credentials of the non-vectors
FORGED_UNTIL = "2099-12-31T23:59:59Z"
MEM_DOCTYPE, LOY_DOCTYPE = "org.example.membership.1", "org.example.loyalty.1"

def nym_pair(cname, n=16, ids=(0, 1), bsc_value=bsc, psc_value=psc_real):
    return (item(ids[0], rnd_for(cname, "bsc", n), "bsc", bsc_value), item(ids[1], rnd_for(cname, "psc", n), "psc", psc_value))

# protected_header: issuer rule 6
it_b, it_p = nym_pair("protected_header")
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY)
built["protected_header"] = finish("protected_header", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                                   protected=Mp([(1, -7), ("validUntil", Tg(0, Tx(FORGED_UNTIL)))]),
                                   extra={"breaks": ["issuer rule 6"]})
items_of["protected_header"] = (it_b, it_p)

# kid_windows: issuer rule 5
fake_kb = item(0, rnd_for("kid_windows", "fake bsc", 16), "bsc", bsc_cheat)
fake_kp = item(1, rnd_for("kid_windows", "fake psc", 16), "psc", psc_real)
kw_its = pid_items("kid_windows")
it_b, it_p = nym_pair("kid_windows", 32, (5, 6))
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(kw_its)]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))])], dev_even, PID_VALIDITY, y_form="bstr",
              key_extra=[(2, sha256(fake_kb) + sha256(fake_kp))])
built["kid_windows"] = finish("kid_windows", PID_DOCTYPE, mso, [(PID_NS, kw_its), (NS, [it_b, it_p])], dev_even,
                              honest=False, extra={"breaks": ["issuer rule 5"]})
items_of["kid_windows"] = (it_b, it_p, fake_kb, fake_kp)

# kid_validUntil: issuer rule 5
KID_UNTIL = b"\x6avalidUntil\xc0\x74" + FORGED_UNTIL.encode()
it_b, it_p = nym_pair("kid_validUntil")
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY, key_extra=[(2, KID_UNTIL)])
built["kid_validUntil"] = finish("kid_validUntil", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                                 extra={"breaks": ["issuer rule 5"]})
items_of["kid_validUntil"] = (it_b, it_p)

# two_holder_digests: issuer rule 5; the wallet supplied both value digests, which have no data element
fake_mb = item(1, rnd_for("two_holder_digests", "fake bsc", 16), "bsc", bsc_cheat)
fake_mp = item(2, rnd_for("two_holder_digests", "fake psc", 16), "psc", psc_real)
mso = iso_mso(MEM_DOCTYPE, [(MEM_DOCTYPE, [(1, sha256(fake_mb)), (2, sha256(fake_mp))])], dev_even, VALIDITY)
built["two_holder_digests"] = finish("two_holder_digests", MEM_DOCTYPE, mso, [], dev_even, honest=False, layout="no nym_auth",
                                     extra={"breaks": ["issuer rule 5"],
                                            "wallet_supplied_digests": [H(sha256(fake_mb)), H(sha256(fake_mp))]})
items_of["two_holder_digests"] = (fake_mb, fake_mp)

# indefinite_key: issuer rule 1 on every item
port_ind = enc(tag24(enc(Mp([("digestID", 5), ("random", rnd_for("indefinite_key", "portrait", 32)),
                             (Raw(b"\x7f\x67element\x6aIdentifier\xff"), "portrait"), ("elementValue", Bs(PORTRAIT))]))))
ik_its = pid_items("indefinite_key") + [port_ind]
it_b, it_p = nym_pair("indefinite_key", 32, (5, 6))
mso = iso_mso(PID_DOCTYPE, [(PID_NS, [(n, sha256(i)) for n, i in enumerate(ik_its)]),
                            (NS, [(5, sha256(it_b)), (6, sha256(it_p))])], dev_even, PID_VALIDITY, y_form="bstr")
built["indefinite_key"] = finish("indefinite_key", PID_DOCTYPE, mso, [(PID_NS, ik_its), (NS, [it_b, it_p])], dev_even,
                                 honest=False, extra={"breaks": ["issuer rule 1"]})
items_of["indefinite_key"] = (it_b, it_p, port_ind)

# other_type: issuer rule 8; another seed and a birth date that the holder declared
other_seed, other_birth_date = bytes(range(0x40, 0x50)), "1990-01-01"
it_b, it_p = nym_pair("other_type", bsc_value=commit_b(other_seed, other_birth_date), psc_value=bytes(32))
mso = iso_mso(LOY_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY)
built["other_type"] = finish("other_type", LOY_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                             extra={"breaks": ["issuer rule 8"],
                                    "bsc_opening": {"secret_seed": H(other_seed), "birth_date": other_birth_date}})
items_of["other_type"] = (it_b, it_p)

# correction_overlap: issuer rule 8; the same seed, an older record of the birth date, validity overlapping
old_record = "2007-05-17"
it_b, it_p = nym_pair("correction_overlap", 32, bsc_value=commit_b(secret_seed, old_record))
mso = iso_mso(PID_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, PID_VALIDITY, y_form="bstr")
built["correction_overlap"] = finish("correction_overlap", PID_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                                     extra={"breaks": ["issuer rule 8"],
                                            "bsc_opening": {"secret_seed": H(secret_seed), "birth_date": old_record}})
items_of["correction_overlap"] = (it_b, it_p)

# y_off_curve: issuer rule 5; y holds a label and a later date, and is no coordinate of the point
LABEL_DATE = b"\x6avalidUntil\xc0\x74" + FORGED_UNTIL[:19].encode()           # 32 bytes; the 'Z' falls outside
assert len(LABEL_DATE) == 32
dx, dy = xy(dev_even.public_key())
assert y_on_curve(int.from_bytes(dx, "big"), LABEL_DATE[-1] & 1) != int.from_bytes(LABEL_DATE, "big")
it_b, it_p = nym_pair("y_off_curve")
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_even, VALIDITY,
              device_key=Mp([(1, 2), (-1, 1), (-2, dx), (-3, LABEL_DATE)]))
built["y_off_curve"] = finish("y_off_curve", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_even, honest=False,
                              extra={"breaks": ["issuer rule 5"]})
items_of["y_off_curve"] = (it_b, it_p)

# p521_key: issuer rule 5; a P-521 device key whose 66-byte x holds the label, the date and a P-256 x
dev_in_p521 = key("device-in-p521")
x256 = xy(dev_in_p521.public_key())[0]
x521 = y521 = None
for g in range(1 << 16):
    cand = g.to_bytes(2, "big") + LABEL_DATE + x256
    try:
        pt = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP521R1(), b"\x02" + cand).public_numbers()
    except ValueError:
        continue
    x521, y521 = cand, pt.y.to_bytes(66, "big")
    break
assert x521 is not None and len(x521) == 66
it_b, it_p = nym_pair("p521_key")
mso = iso_mso(NYM_DOCTYPE, [(NS, [(0, sha256(it_b)), (1, sha256(it_p))])], dev_in_p521, VALIDITY,
              device_key=Mp([(1, 2), (-1, 3), (-2, x521), (-3, y521)]))
built["p521_key"] = finish("p521_key", NYM_DOCTYPE, mso, [(NS, [it_b, it_p])], dev_in_p521, honest=False,
                           extra={"breaks": ["issuer rule 5"]})
items_of["p521_key"] = (it_b, it_p)

# ---------------------------------------------------------------- statement instances
def text_offset(buf, needle):
    assert buf.count(needle) == 1, needle
    return buf.index(needle)

def date_position(S, label_and_date):
    """Offset of the 20 date characters at the end of the unique byte string label_and_date."""
    return text_offset(S, label_and_date) + len(label_and_date) - 20

def honest_positions(cname, S, it_b, it_p, dev, labels, value=bsc):
    dx = xy(dev.public_key())[0]
    return {"bsc_digest": text_offset(S, sha256(it_b)), "psc_digest": text_offset(S, sha256(it_p)),
            "device_key_x": text_offset(S, dx),
            "validFrom": date_position(S, labels["validFrom"]), "validUntil": date_position(S, labels["validUntil"]),
            "bsc_identifier": text_offset(it_b, b"elementIdentifier") + 18,
            "bsc_value": text_offset(it_b, value),
            "psc_identifier": text_offset(it_p, b"elementIdentifier") + 18}

def shortest_labels(validity):
    return {"validFrom": b"\x69validFrom\xc0\x74" + validity["validFrom"].encode(),
            "validUntil": b"\x6avalidUntil\xc0\x74" + validity["validUntil"].encode()}

LABELS = {
    "item_iso": shortest_labels(VALIDITY),
    "item_reordered": shortest_labels(RE_VALIDITY),
    "pid": shortest_labels(PID_VALIDITY),
    "cheat_psc_as_bsc": shortest_labels(VALIDITY),
    "cheat_portrait": shortest_labels(PID_VALIDITY),
    "cheat_decoy": shortest_labels(VALIDITY),
    "foreign_bsc": shortest_labels(PID_VALIDITY),
    "value_before_key": shortest_labels(PID_VALIDITY),
    "long_head": {"validFrom": b"\x69validFrom\xc0\x74" + VALIDITY["validFrom"].encode(),
                  "validUntil": b"\x78\x0avalidUntil\xc0\x74" + VALIDITY["validUntil"].encode()},
    "protected_header": shortest_labels(VALIDITY),
    "kid_windows": shortest_labels(PID_VALIDITY),
    "kid_validUntil": shortest_labels(VALIDITY),
    "two_holder_digests": shortest_labels(VALIDITY),
    "indefinite_key": shortest_labels(PID_VALIDITY),
    "other_type": shortest_labels(VALIDITY),
    "correction_overlap": shortest_labels(PID_VALIDITY),
    "y_off_curve": shortest_labels(VALIDITY),
    "p521_key": shortest_labels(VALIDITY),
}

def public(cname, proof_time, rng, seed, channel="redirect", doc_type=None):
    b = built[cname]
    doc_type = doc_type or b["doc_type"]
    E, C_ = age_bounds(dt.date.fromisoformat(proof_time[:10]), rng)
    h = h_of(SSC, vi)
    _, msg = device_message(channel, doc_type)
    return {"issuer_certificate": H(ds_der), "proof_time": proof_time, "range": rng, "E": E, "C": C_,
            "config": SSC, "verifier_id": verifier_id, "H": H(h), "pseudonym": H(nym_aes(seed, h)),
            "channel": channel, "session": SESSION_INPUTS[channel], "doc_type": doc_type, "e2": H(sha256(msg))}

def witness(cname, positions, seed, bdate, it_b, it_p, S_buffer=None, x=None, y=None, channel="redirect", doc_type=None):
    b = built[cname]
    dev = b["dev"]
    dx, dy = xy(dev.public_key())
    _, msg = device_message(channel, doc_type or b["doc_type"])
    return {"secret_seed": H(seed), "birth_date": bdate,
            "sig_structure": H(S_buffer if S_buffer is not None else b["S"]), "sig_structure_length": len(b["S"]),
            "issuer_signature": H(b["sig"]), "bsc_item": H(it_b), "psc_item": H(it_p), "positions": positions,
            "device_key_y": H(y if y is not None else dy), "device_signature": H(sign(dev, msg))}

instances = []
def add(name, cname, description, pub, wit, outcome, check=None, note=None, closed_by=None, circuit=None):
    e = {"name": name, "credential": cname, "description": description, "public": pub, "witness": wit,
         "expected": {"outcome": outcome}}
    if check: e["expected"]["check"] = check
    if circuit: e["expected"]["circuit"] = circuit
    if note: e["expected"]["non_vector"] = note; e["expected"]["closed_by"] = closed_by
    instances.append(e)

for cname, channel in (("item_iso", "redirect"), ("item_reordered", "dcapi"), ("pid", "redirect")):
    it_b, it_p = items_of[cname]
    pos = honest_positions(cname, built[cname]["S"], it_b, it_p, built[cname]["dev"], LABELS[cname])
    add(f"honest_{cname}", cname, "Honest credential and positions.", public(cname, PROOF_TIME, "13-17", secret_seed, channel),
        witness(cname, pos, secret_seed, birth_date, it_b, it_p, channel=channel), "accept")

# another item's digest: the psc item, whose value is a bsc commitment over the holder's own key
cn = "cheat_psc_as_bsc"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
pos.update(bsc_digest=pos["psc_digest"], bsc_identifier=pos["psc_identifier"], bsc_value=text_offset(it_p, bsc_cheat))
add("other_item_digest", cn, "The bsc read points at the psc item, whose value the holder chose as a bsc commitment.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, it_p, it_p), "refuse", "bsc_identifier")

# an identifier "bsc" and a commitment inside a holder-supplied value
cn = "cheat_portrait"; it_b, it_p, it_x = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
pos.update(bsc_digest=text_offset(S, sha256(it_x)), bsc_identifier=text_offset(it_x, b"elementIdentifier\x63bsc") + 18,
           bsc_value=text_offset(it_x, bsc_cheat))
add("identifier_in_holder_value", cn, "The bsc read points at the portrait item, whose holder-supplied value embeds an identifier 'bsc' and a commitment.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, it_x, it_p), "refuse", "bsc_identifier_count")

# a decoy-digest MSO, whose psc is the digest of a fake bsc item
cn = "cheat_decoy"; fake_b, fake_p = items_of[cn]; S = built[cn]["S"]; dev = built[cn]["dev"]
slot = text_offset(S, sha256(fake_b))
pos = {"bsc_digest": slot, "psc_digest": slot, "device_key_x": text_offset(S, xy(dev.public_key())[0]),
       "validFrom": date_position(S, b"\x69validFrom\xc0\x74" + VALIDITY["validFrom"].encode()),
       "validUntil": date_position(S, b"\x6avalidUntil\xc0\x74" + VALIDITY["validUntil"].encode()),
       "bsc_identifier": text_offset(fake_b, b"elementIdentifier") + 18, "bsc_value": text_offset(fake_b, bsc_cheat),
       "psc_identifier": text_offset(fake_p, b"elementIdentifier") + 18}
add("decoy_mso", cn, "A decoy-digest MSO whose psc digest the holder chose as SHA-256 of a fake bsc item. The fake psc item has no digest in the MSO.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, fake_b, fake_p), "refuse", "psc_digest")
pos = dict(pos, psc_identifier=pos["bsc_identifier"])
add("decoy_mso_one_item", cn, "The same decoy-digest MSO. The psc read takes the fake bsc item, at the same digest.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, fake_b, fake_b), "refuse", "psc_identifier")

# a fake bsc item at a window that is no digest
cn = "pid"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
fake_pid_b = item(5, rnd_for("pid", "fake bsc", 32), "bsc", bsc_cheat)
pos.update(bsc_digest=pos["device_key_x"], bsc_identifier=text_offset(fake_pid_b, b"elementIdentifier") + 18,
           bsc_value=text_offset(fake_pid_b, bsc_cheat))
add("fake_item_at_window", cn, "The bsc read takes a fake bsc item and points at the device key's x, a window that is no digest.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, fake_pid_b, it_p), "refuse", "bsc_digest")

# expectedUpdate passed as validUntil, and signed passed as validFrom
cn = "item_reordered"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
base = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
pos = dict(base, validUntil=date_position(S, b"\x6eexpectedUpdate\xc0\x74" + RE_VALIDITY["expectedUpdate"].encode()))
add("expectedUpdate_as_validUntil", cn, "proof_time lies after validUntil and before expectedUpdate. The validUntil read points at expectedUpdate.",
    public(cn, "2028-01-15T12:00:00Z", "13-17", secret_seed, "dcapi"),
    witness(cn, pos, secret_seed, birth_date, it_b, it_p, channel="dcapi"), "refuse", "validUntil_label")
pos = dict(base, validFrom=date_position(S, b"\x66signed\xc0\x74" + RE_VALIDITY["signed"].encode()))
add("signed_as_validFrom", cn, "proof_time lies after signed and before validFrom. The validFrom read points at signed.",
    public(cn, "2026-10-24T12:00:00Z", "13-17", secret_seed, "dcapi"),
    witness(cn, pos, secret_seed, birth_date, it_b, it_p, channel="dcapi"), "refuse", "validFrom_label")

# a 32-byte window inside another digest passed as the device key's x
cn = "pid"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
start = text_offset(S, sha256(pid_its[0])) + 5
while y_on_curve(int.from_bytes(S[start:start + 32], "big"), 0) is None:
    start += 1
x_cheat = S[start:start + 32]
pos["device_key_x"] = start
add("digest_window_as_device_x", cn, "The device key read points at a 32-byte window that starts inside the family_name digest and is an x-coordinate.",
    public(cn, PROOF_TIME, "13-17", secret_seed),
    witness(cn, pos, secret_seed, birth_date, it_b, it_p,
            y=y_on_curve(int.from_bytes(x_cheat, "big"), 0).to_bytes(32, "big")), "refuse", "device_signature")

# the count of check 4 must run over exactly the hashed bytes of I_b
cn = "value_before_key"; it_b, it_p, port = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
pos.update(bsc_digest=text_offset(S, sha256(port)), bsc_identifier=text_offset(port, b"elementIdentifier\x63bsc") + 18,
           bsc_value=text_offset(port, bsc_cheat))
declared = text_offset(port, b"\x71elementIdentifier")          # the issuer's key follows the holder's value
add("count_over_whole_item", cn,
    "The bsc read points at the portrait item. Its holder-supplied value, which holds 'elementIdentifier' 63 'bsc' and a "
    "commitment, comes before the issuer's key elementIdentifier.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, port, it_p), "refuse",
    "bsc_identifier_count",
    circuit={"declared_bsc_item_length": declared, "hashed_bsc_item_length": len(port),
             "outcome": "refuse at check 4",
             "note": ("A circuit witness can declare a length for I_b that ends before the issuer's key, and hash all of "
                      "I_b. A count over the declared bytes finds one occurrence. The circuit counts over exactly the hashed "
                      "bytes and refuses at check 4. The reference statement hashes and counts the same bytes, so it cannot "
                      "express the shorter declaration.")})

# a read beyond the Sig_structure, in bytes that no hash covers
cn = "item_iso"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
forged = b"\x6avalidUntil\xc0\x74" + b"2099-12-31T23:59:59Z"
pos["validUntil"] = len(S) + len(forged) - 20
add("read_beyond_sig_structure", cn, "The prover appends a forged validUntil after the Sig_structure and points the validUntil read at it.",
    public(cn, "2028-01-15T12:00:00Z", "13-17", secret_seed),
    witness(cn, pos, secret_seed, birth_date, it_b, it_p, S_buffer=S + forged), "refuse", "bounds")

# a long head at a label that the circuit reads
cn = "long_head"; it_b, it_p = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
add("long_head_at_validUntil", cn, "The MSO puts the head 78 0A on the key 'validUntil'. The positions are those of the values.",
    public(cn, PROOF_TIME, "13-17", secret_seed), witness(cn, pos, secret_seed, birth_date, it_b, it_p), "refuse", "validUntil_label")

# non-vector: a bsc item in a foreign namespace, signed by the same issuer with a holder-chosen value
cn = "foreign_bsc"; it_b, it_p, it_f = items_of[cn]; S = built[cn]["S"]
pos = honest_positions(cn, S, it_b, it_p, built[cn]["dev"], LABELS[cn])
pos.update(bsc_digest=text_offset(S, sha256(it_f)), bsc_identifier=text_offset(it_f, b"elementIdentifier") + 18,
           bsc_value=text_offset(it_f, bsc_cheat))
add("foreign_namespace_bsc", cn, "The bsc read points at a bsc item in org.example.loyalty whose value the holder chose.",
    public(cn, PROOF_TIME, "18+", cheat_seed), witness(cn, pos, cheat_seed, cheat_birth_date, it_f, it_p), "accept",
    note=("The statement reads no namespace and accepts. Issuer rule 3 closes the case: a listed issuer signs no "
          "bsc value that it did not compute under the rulebook."), closed_by="issuer rule 3")

# non-vectors: each credential breaks one issuer rule, and the statement accepts
def non_vector(name, cname, description, rule, note, proof_time=PROOF_TIME, rng="18+", seed=cheat_seed, bdate=cheat_birth_date,
               doc_type=None, it_b=None, it_p=None, value=bsc, **moved):
    S = built[cname]["S"]
    pos = honest_positions(cname, S, items_of[cname][0], items_of[cname][1], built[cname]["dev"], LABELS[cname], value)
    it_b, it_p = it_b or items_of[cname][0], it_p or items_of[cname][1]
    pos.update(moved)
    add(name, cname, description, public(cname, proof_time, rng, seed, doc_type=doc_type),
        witness(cname, pos, seed, bdate, it_b, it_p, doc_type=doc_type), "accept", note=note, closed_by=rule)

S = built["protected_header"]["S"]
non_vector("protected_header_validUntil", "protected_header",
           "proof_time lies after the MSO's validUntil. The validUntil read points at a later date in the protected header.",
           "issuer rule 6", "Issuer rule 6 forbids a tdate outside validityInfo, in the protected header too.",
           proof_time="2028-06-01T12:00:00Z", rng="13-18", seed=secret_seed, bdate=birth_date,
           validUntil=date_position(S, b"\x6avalidUntil\xc0\x74" + FORGED_UNTIL.encode()))
cn = "kid_windows"; S = built[cn]["S"]; it_b, it_p, fb, fp = items_of[cn]
non_vector("device_key_kid_windows", cn, "The deviceKey kid holds the digests of a fake bsc item and a fake psc item.",
           "issuer rule 5", "Issuer rule 5 leaves only the device key's coordinates to the holder; the deviceKey holds exactly four labels.",
           it_b=fb, it_p=fp, bsc_digest=text_offset(S, sha256(fb)), psc_digest=text_offset(S, sha256(fp)),
           bsc_identifier=text_offset(fb, b"elementIdentifier") + 18, bsc_value=text_offset(fb, bsc_cheat),
           psc_identifier=text_offset(fp, b"elementIdentifier") + 18)
S = built["kid_validUntil"]["S"]
non_vector("device_key_kid_validUntil", "kid_validUntil",
           "proof_time lies after the MSO's validUntil. The validUntil read points at a later date inside the deviceKey kid.",
           "issuer rule 5", "Issuer rule 5 leaves only the device key's coordinates to the holder; the deviceKey holds exactly four labels.",
           proof_time="2028-06-01T12:00:00Z", rng="13-18", seed=secret_seed, bdate=birth_date,
           validUntil=text_offset(S, KID_UNTIL) + len(KID_UNTIL) - 20)
cn = "two_holder_digests"; S = built[cn]["S"]; fb, fp = items_of[cn]
non_vector("two_holder_value_digests", cn, "The two value digests that the wallet supplied are those of a fake bsc item and a fake psc item.",
           "issuer rule 5", "Issuer rule 5 forbids values that the holder chose, value digests included. "
           "An issuer listed for the decoy-digest layout alone may sign this credential: the decoy-digest system stays sound.",
           value=bsc_cheat, bsc_identifier=text_offset(fb, b"elementIdentifier") + 18, bsc_value=text_offset(fb, bsc_cheat),
           psc_identifier=text_offset(fp, b"elementIdentifier") + 18)
cn = "indefinite_key"; S = built[cn]["S"]; it_b, it_p, port = items_of[cn]
non_vector("indefinite_key_in_other_item", cn,
           "The bsc read points at the portrait item, whose key elementIdentifier has indefinite length. "
           "Its holder-supplied value holds the only contiguous 'elementIdentifier', followed by 63 'bsc' and a commitment.",
           "issuer rule 1", "Issuer rule 1 makes every IssuerSignedItem well-formed with definite lengths.",
           it_b=port, bsc_digest=text_offset(S, sha256(port)), bsc_identifier=text_offset(port, b"elementIdentifier\x63bsc") + 18,
           bsc_value=text_offset(port, bsc_cheat))
non_vector("other_credential_type_for_pid_query", "other_type",
           "The query names the PID's docType. The proof runs on a loyalty credential of the same issuer, whose bsc commits to "
           "another seed and to a birth date that the holder declared.",
           "issuer rule 8", "Issuer rule 8 makes every bsc of a subject commit to one secret_seed and to the verified birth date. "
           "The proof does not establish the docType.",
           seed=other_seed, bdate=other_birth_date, doc_type=PID_DOCTYPE, value=commit_b(other_seed, other_birth_date))
non_vector("birth_date_correction_overlap", "correction_overlap",
           "The issuer keeps an older record of the birth date, 2007-05-17, in a credential that is still valid beside "
           "the record 2010-05-17. Both use the same seed. The holder proves 18+ with the older record.",
           "issuer rule 8", "Issuer rule 8 holds over the credentials whose validity periods overlap: a corrected birth date "
           "waits until the older credentials expire. The proof checks no revocation.",
           seed=secret_seed, bdate=old_record, value=commit_b(secret_seed, old_record))
S = built["y_off_curve"]["S"]
non_vector("y_bstr_off_curve_holds_label", "y_off_curve",
           "proof_time lies after the MSO's validUntil. The validUntil read points at a later date inside the deviceKey y, "
           "which is no coordinate of the point. The circuit never reads y.",
           "issuer rule 5", "Issuer rule 5 leaves the holder the device key's coordinates, a point of P-256.",
           proof_time="2028-06-01T12:00:00Z", rng="13-18", seed=secret_seed, bdate=birth_date,
           validUntil=text_offset(S, LABEL_DATE) + 13)
S = built["p521_key"]["S"]
non_vector("p521_device_key_holds_label_and_p256_x", "p521_key",
           "proof_time lies after the MSO's validUntil. The P-521 device key's x holds a later date, read as validUntil, "
           "and the x of a P-256 key that the holder holds, read as the device key.",
           "issuer rule 5", "Issuer rule 5 leaves the holder the device key's coordinates, a point of P-256.",
           proof_time="2028-06-01T12:00:00Z", rng="13-18", seed=secret_seed, bdate=birth_date,
           device_key_x=text_offset(S, x256), validUntil=text_offset(S, LABEL_DATE) + 13)

(OUT / "statements.json").write_text(json.dumps({
    "_comment": ("TEST ONLY. Instances of the item-layout statement (systems/longfellow-nym_auth-0.7-item.md, Section 4). "
                 "Positions are offsets of the value read: in the Sig_structure for bsc_digest, psc_digest, device_key_x, "
                 "validFrom and validUntil; in the item for bsc_identifier, bsc_value and psc_identifier."),
    "instances": instances}, indent=2) + "\n")
print("wrote", len(list(OUT.iterdir())), "files;", len(instances), "statement instances")
