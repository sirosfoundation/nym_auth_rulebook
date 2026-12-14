#!/usr/bin/env python3
"""Independent check of the v0.7 item-layout fixtures. It parses only the output files and recomputes
everything with its own code: a pure-Python AES-128 (checked against FIPS 197 C.1), a CBOR walker that
records byte offsets, P-256 point arithmetic, the rulebook's age-range rules and the item-layout
statement of systems/longfellow-nym_auth-0.7-item.md, Section 4, with the positions as private inputs.
Usage: python3 verify_nym_auth_v07_item.py [dir]"""
import datetime as dt, hashlib, json, math, pathlib, re, sys
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

D = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
sha = lambda b: hashlib.sha256(b).digest()
NYM_DOCTYPE, NS = "eu.europa.ec.eudi.nym_auth.1", "eu.nym_auth.v1"
COMPACT_MSO_KEYS = ["version", "digestAlgorithm", "docType", "valueDigests", "deviceKeyInfo", "validityInfo"]
# the fixed bytes of the decoy-digest layout up to bsc (systems/longfellow-nym_auth-0.7.md, Section 2)
DECOY_MSO_PREFIX = (b"\xa6" + b"\x67version\x631.0" + b"\x6fdigestAlgorithm\x67SHA-256"
                    + b"\x67docType\x78\x1c" + NYM_DOCTYPE.encode() + b"\x6cvalueDigests\xa1"
                    + b"\x6e" + NS.encode() + b"\xa2\x00\x58\x20")
res = []
def ok(c, m):
    print(("PASS " if c else "FAIL ") + m); res.append(bool(c))

# ---------------------------------------------------------------- pure-Python AES-128 (FIPS 197)
def _xt(a): return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
def _mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a, b = _xt(a), b >> 1
    return r
SBOX = []
for x in range(256):
    inv = 0 if x == 0 else next(y for y in range(1, 256) if _mul(x, y) == 1)
    s = inv
    for k in range(1, 5): s ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
    SBOX.append(s ^ 0x63)
def aes128(key, block):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]; rc = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]; t[0] ^= rc; rc = _xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    st = [b ^ k for b, k in zip(block, sum(w[0:4], []))]
    for rnd in range(1, 11):
        st = [SBOX[b] for b in st]
        st = [st[(c * 4 + r + 4 * r) % 16] for c in range(4) for r in range(4)]     # ShiftRows (column-major)
        if rnd < 10:
            out = []
            for c in range(4):
                a = st[4 * c:4 * c + 4]
                out += [_mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                        a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3), _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)]
            st = out
        st = [b ^ k for b, k in zip(st, sum(w[4 * rnd:4 * rnd + 4], []))]
    return bytes(st)
ok(aes128(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a",
   "[aes] own AES-128 matches FIPS 197 Appendix C.1")
bsc_of = lambda seed, bd: aes128(seed, b"nym/b\x01" + bd) + aes128(seed, b"nym/b\x02" + bytes(10))
psc_of = lambda seed: aes128(seed, b"nym/p\x01" + bytes(10)) + aes128(seed, b"nym/p\x02" + bytes(10))

# ---------------------------------------------------------------- P-256
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
Bc = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
on_curve = lambda x, y: x < P and y < P and (y * y - (x ** 3 - 3 * x + Bc)) % P == 0
def decompress(x, odd):
    y = pow((x ** 3 - 3 * x + Bc) % P, (P + 1) // 4, P)
    if y * y % P != (x ** 3 - 3 * x + Bc) % P:
        return None
    return y if (y & 1) == odd else P - y
def ecdsa_ok(pub, sig, data, prehashed=False):
    try:
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), data,
                   ec.ECDSA(Prehashed(hashes.SHA256()) if prehashed else hashes.SHA256()))
        return True
    except Exception:
        return False
def point(x, y):
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()

# ---------------------------------------------------------------- CBOR walker with byte offsets (RFC 8949)
class Node:
    """A data item at buf[start:end]. `content` is the offset after the head; `items` holds the
    children: (key, value) pairs of a map, the elements of an array, or the tagged item."""
    def __init__(self, major, arg, start, content):
        self.major, self.arg, self.start, self.content = major, arg, start, content
        self.end = self.value = self.items = None

def walk(buf, i):
    ib = buf[i]; major, ai = ib >> 5, ib & 31
    if ai < 24:
        arg, j = ai, i + 1
    elif ai <= 27:
        n = 1 << (ai - 24); arg, j = int.from_bytes(buf[i + 1:i + 1 + n], "big"), i + 1 + n
    else:
        raise ValueError(f"indefinite length or reserved head at {i}")
    node = Node(major, arg, i, j)
    if major in (0, 1):
        node.value, node.end = (arg if major == 0 else -1 - arg), j
    elif major in (2, 3):
        raw = buf[j:j + arg]
        if len(raw) != arg: raise ValueError("truncated string")
        node.value, node.end = (raw if major == 2 else raw.decode()), j + arg
    elif major in (4, 5):
        k, items = j, []
        for _ in range(arg):
            a = walk(buf, k)
            if major == 4:
                items.append(a); k = a.end
            else:
                b = walk(buf, a.end); items.append((a, b)); k = b.end
        node.items, node.end = items, k
    elif major == 6:
        node.value, node.items = arg, walk(buf, j); node.end = node.items.end
    else:
        if ai not in (20, 21, 22): raise ValueError(f"simple value {ai}")
        node.value, node.end = {20: False, 21: True, 22: None}[ai], j
    return node

def shortest(node):
    """True when the head of the data item and of each item inside it has its shortest form."""
    a = node.arg
    need = 0 if a < 24 else 1 if a < 2**8 else 2 if a < 2**16 else 4 if a < 2**32 else 8
    if node.content - node.start - 1 != need:
        return False
    return all(shortest(c) for c in children(node))

def children(node):
    return ([c for kv in node.items for c in kv] if node.major == 5 else node.items if node.major == 4
            else [node.items] if node.major == 6 else [])

def get(m, key):
    """The value of `key` in map node `m`; the key occurs once."""
    assert m.major == 5
    hits = [v for k, v in m.items if k.major in (0, 1, 3) and k.value == key and type(k.value) is type(key)]
    assert len(hits) == 1, key
    return hits[0]

def tagged_bstr(buf, node, tag):
    assert node.major == 6 and node.value == tag and node.items.major == 2
    return node.items

def mso_node(S):
    """The MSO map inside the issuer's Sig_structure ["Signature1", protected, external_aad, payload]."""
    a = walk(S, 0); assert a.major == 4 and len(a.items) == 4 and a.end == len(S)
    b = tagged_bstr(S, walk(S, a.items[3].content), 24)
    m = walk(S, b.content); assert m.major == 5 and m.end == b.end
    return m

def item_map(I):
    b = tagged_bstr(I, walk(I, 0), 24)
    m = walk(I, b.content); assert m.major == 5 and m.end == b.end == len(I)
    return m

# ---------------------------------------------------------------- age ranges, written independently
def bounds(Dd, rng):
    m = re.fullmatch(r"(\d+)(-(\d+)|\+|-)", rng)
    a, tail, b = int(m.group(1)), m.group(2), m.group(3)
    A, B = (a, int(b)) if b is not None else ((a, None) if tail == "+" else (None, a))
    def date_or(y, mo, d, fallback):
        try: return dt.date(y, mo, d)
        except ValueError: return fallback
    C = date_or(Dd.year - A, Dd.month, Dd.day, dt.date(Dd.year - A, 2, 28)) if A is not None else None
    E = None
    if B is not None:
        t = (Dd.year - B - 1, Dd.month, Dd.day)
        E = date_or(*t, None)
        E = E + dt.timedelta(days=1) if E else dt.date(t[0], 3, 1)
    return (E.isoformat() if E else None), (C.isoformat() if C else None)

# ---------------------------------------------------------------- the item-layout statement
# the labels, with the shortest heads (RFC 8949, Section 4.2.1; nym_auth, Item layout, issuer rule 1)
VALID_FROM_LABEL = b"\x69validFrom\xc0\x74"
VALID_UNTIL_LABEL = b"\x6avalidUntil\xc0\x74"
IDENTIFIER_LABEL = b"elementIdentifier\x63"
S_READS = {"bsc_digest": 32, "psc_digest": 32, "device_key_x": 32, "validFrom": 20, "validUntil": 20}

class Refused(Exception):
    pass

def preceded(buf, off, label):
    return off >= len(label) and buf[off - len(label):off] == label

def occurrences(buf, text):
    return sum(buf[j:j + len(text)] == text for j in range(len(buf) - len(text) + 1))

def number(chars, places):
    """The integer of the digit characters at `places`, as a circuit computes it: byte - 0x30."""
    v = 0
    for i in places: v = 10 * v + (chars[i] - 0x30)
    return v
DATE_TIME_DIGITS = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
DATE_DIGITS = [0, 1, 2, 3, 5, 6, 8, 9]

L_S_MAX, L_I_MAX = 8183, 183          # systems/longfellow-nym_auth-0.7-item.md, Section 8

def statement(pub, wit, skip=(), limits=(L_S_MAX, L_I_MAX)):
    """Accepts, or raises Refused with the name of the first check that fails. `skip` names checks to
    leave out, to show that a cheat vector passes every other check. `limits` holds L_S,max and
    L_I,max. hashlib applies the SHA-256 padding of FIPS 180-4 at the length of its input."""
    def need(check, cond):
        if check not in skip and not cond():
            raise Refused(check)
    Sb, L = wit["S"], wit["L_S"]; S = Sb[:L]; Ib, Ip, p = wit["bsc_item"], wit["psc_item"], wit["positions"]
    inside = lambda n, off, w: 0 <= off and off + w <= n
    ls_max, li_max = limits
    need("bounds", lambda: L <= len(Sb) and (ls_max is None or L <= ls_max)
         and (li_max is None or max(len(Ib), len(Ip)) <= li_max) and all(inside(L, p[k], w) for k, w in S_READS.items())
         and inside(len(Ib), p["bsc_identifier"], 3) and inside(len(Ib), p["bsc_value"], 32)
         and inside(len(Ip), p["psc_identifier"], 3))
    read = lambda k, w: Sb[p[k]:p[k] + w]
    need("issuer_signature", lambda: ecdsa_ok(pub["Q"], wit["issuer_signature"], S))
    need("bsc_digest", lambda: read("bsc_digest", 32) == sha(Ib))
    need("bsc_identifier_count", lambda: occurrences(Ib, b"elementIdentifier") == 1)
    need("bsc_identifier", lambda: Ib[p["bsc_identifier"]:p["bsc_identifier"] + 3] == b"bsc"
         and preceded(Ib, p["bsc_identifier"], IDENTIFIER_LABEL))
    need("psc_digest", lambda: read("psc_digest", 32) == sha(Ip))
    need("psc_identifier", lambda: Ip[p["psc_identifier"]:p["psc_identifier"] + 3] == b"psc"
         and preceded(Ip, p["psc_identifier"], IDENTIFIER_LABEL))
    need("validFrom_label", lambda: preceded(Sb, p["validFrom"], VALID_FROM_LABEL))
    need("validUntil_label", lambda: preceded(Sb, p["validUntil"], VALID_UNTIL_LABEL))
    T = number(pub["proof_time"].encode(), DATE_TIME_DIGITS)
    need("validity", lambda: number(read("validFrom", 20), DATE_TIME_DIGITS) <= T <= number(read("validUntil", 20), DATE_TIME_DIGITS))
    x, y = int.from_bytes(read("device_key_x", 32), "big"), int.from_bytes(wit["device_key_y"], "big")
    need("device_key", lambda: on_curve(x, y))
    need("device_signature", lambda: on_curve(x, y) and ecdsa_ok(point(x, y), wit["device_signature"], pub["e2"], prehashed=True))
    seed, bd = wit["secret_seed"], wit["birth_date"]
    need("bsc_opening", lambda: bsc_of(seed, bd) == Ib[p["bsc_value"]:p["bsc_value"] + 32])
    E = number(pub["E"].encode(), DATE_DIGITS) if pub["E"] else 0
    C = number(pub["C"].encode(), DATE_DIGITS) if pub["C"] else 99999999
    need("age", lambda: E <= number(bd, DATE_DIGITS) <= C)
    need("pseudonym", lambda: aes128(seed, pub["H"][:16]) + aes128(seed, pub["H"][16:]) == pub["pseudonym"])

def run(pub, wit, skip=(), limits=(L_S_MAX, L_I_MAX)):
    try:
        statement(pub, wit, skip, limits); return "accept"
    except Refused as e:
        return f"refuse:{e}"

# ---------------------------------------------------------------- sessions
def e2_of(channel, s, doc_type):
    jt = bytes.fromhex(s["jwk_thumbprint"])
    ho = (["OpenID4VPHandover", sha(cbor2.dumps([s["client_id"], s["nonce"], jt, s["response_uri"]]))] if channel == "redirect"
          else ["OpenID4VPDCAPIHandover", sha(cbor2.dumps([s["origin"], s["nonce"], jt]))])
    da = cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(["DeviceAuthentication", [None, None, ho], doc_type,
                                                     cbor2.CBORTag(24, cbor2.dumps({}))])))
    return da, sha(cbor2.dumps(["Signature1", cbor2.dumps({1: -7}), b"", da]))

# ---------------------------------------------------------------- credentials
def count_dates(node):
    """The number of tdates (tag 0) in the data item."""
    return (node.major == 6 and node.value == 0) + sum(count_dates(c) for c in children(node))

iaca = x509.load_der_x509_certificate((D / "iaca.der").read_bytes())
creds, violations, subject_openings = {}, {}, {}
for path in sorted(D.glob("vectors_*.json")):
    name = path.stem[len("vectors_"):]; t = f"[{name}]"
    V = json.loads(path.read_text()); creds[name] = V
    breaks = violations[name] = set()
    raw = (D / f"issuer_signed_{name}.cbor").read_bytes()
    ok(raw.hex() == V["issuer_signed_cbor"], f"{t} IssuerSigned file and JSON agree")
    isd = walk(raw, 0); ok(isd.end == len(raw), f"{t} IssuerSigned is one data item")
    ia = get(isd, "issuerAuth")
    prot, unprot, payload, sig = (n.value if n.major != 5 else n for n in ia.items)
    ok(cbor2.loads(prot)[1] == -7 and [k.value for k, _ in unprot.items] == [33] and len(sig) == 64,
       f"{t} protected header with alg -7 (ES256); unprotected {{33: x5chain}}; 64-byte signature")
    S = cbor2.dumps(["Signature1", prot, b"", payload])
    ok(S.hex() == V["issuer_auth"]["sig_structure"] and len(S) == V["issuer_auth"]["sig_structure_length"],
       f"{t} Sig_structure rebuilt from issuerAuth: {len(S)} bytes")
    ds = x509.load_der_x509_certificate(get(unprot, 33).value)
    ok(ecdsa_ok(ds.public_key(), sig, S), f"{t} issuer signature verifies under the x5chain certificate")
    try:
        iaca.public_key().verify(ds.signature, ds.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256())); chained = True
    except Exception:
        chained = False
    ok(chained, f"{t} DS certificate chains to the test IACA")
    m = mso_node(S); mb = S[m.start:m.end]
    ok(mb == (D / f"mso_{name}.cbor").read_bytes() and mb.hex() == V["mso"], f"{t} MSO file is the tag-24 content of the payload ({len(mb)} bytes)")
    mso = cbor2.loads(mb)
    heads_short = shortest(walk(mb, 0))
    ok(mso["version"] == "1.0" and mso["digestAlgorithm"] == "SHA-256" and mso["docType"] == V["doc_type"],
       f"{t} version 1.0, digestAlgorithm SHA-256, docType {mso['docType']}")
    vi = mso["validityInfo"]
    vnodes = [v for _, v in get(m, "validityInfo").items]
    ok({"signed", "validFrom", "validUntil"} <= set(vi) and all(
           v.major == 6 and v.value == 0 and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", v.items.value) for v in vnodes),
       f"{t} validityInfo {list(vi)}: tag-0 tdates of the form YYYY-MM-DDTHH:MM:SSZ")
    if count_dates(walk(prot, 0)) + count_dates(m) != len(vi):       # a tdate outside validityInfo, anywhere in S
        breaks.add("issuer rule 6")
    dk = mso["deviceKeyInfo"]["deviceKey"]; xb, yc = dk.get(-2), dk.get(-3)
    x = int.from_bytes(xb, "big") if isinstance(xb, bytes) and len(xb) == 32 else None
    y = (None if x is None else decompress(x, int(yc)) if isinstance(yc, bool) else
         int.from_bytes(yc, "big") if isinstance(yc, bytes) and len(yc) == 32 else None)
    if dk.get(1) == 2 and dk.get(-1) == 1 and y is not None and on_curve(x, y):
        ok(y == int(V["keys"]["device"]["y"], 16),
           f"{t} deviceKey P-256, y {'compressed' if isinstance(yc, bool) else 'a 32-byte bstr'}; the point is the device key")
    else:                                                            # coordinates that are no point of P-256
        breaks.add("issuer rule 5")
    if set(dk) != {1, -1, -2, -3}:                                   # labels other than the coordinates
        breaks.add("issuer rule 5")
    if V["layout"] == "decoy-digest":
        ok(heads_short and isinstance(yc, bool) and list(mso) == COMPACT_MSO_KEYS and mb.startswith(DECOY_MSO_PREFIX)
           and len(mb) == 350 and len(S) == 375 and list(cbor2.loads(raw)) == ["issuerAuth"],
           f"{t} decoy-digest layout: compressed y, fixed bytes, 350-byte MSO, 375-byte Sig_structure, no nameSpaces")
        continue
    ok(not mb.startswith(DECOY_MSO_PREFIX) and list(mso) != COMPACT_MSO_KEYS,
       f"{t} the decoy layout's fixed bytes do not match; MSO keys {list(mso)}")
    # an ISO/IEC 18013-5 reader: each item's digest is in valueDigests under its namespace and digestID
    nss = [v for k, v in isd.items if k.value == "nameSpaces"]
    named = {"bsc": [], "psc": []}; all_ok = True; n_items = 0; item_digests = set()
    for kn, arr in (nss[0].items if nss else []):
        for it in arr.items:
            ib = raw[it.start:it.end]; n_items += 1; item_digests.add(sha(ib))
            try:
                im = item_map(ib)
                heads_short &= shortest(walk(ib, 0)) and shortest(im)
                did, ident = get(im, "digestID").value, get(im, "elementIdentifier").value
                val, rlen = get(im, "elementValue").value, len(get(im, "random").value)
            except ValueError:                                       # indefinite length: decode as a lenient reader would
                breaks.add("issuer rule 1")
                d = cbor2.loads(cbor2.loads(ib).value)
                did, ident, val, rlen = d["digestID"], d["elementIdentifier"], d["elementValue"], len(d["random"])
            all_ok &= mso["valueDigests"][kn.value][did] == sha(ib) and rlen >= 16
            if ident in named:
                named[ident].append((kn.value, val, ib))
    ok(all_ok and n_items == len(V["items"]), f"{t} {n_items} items: each SHA-256 over its bytes as issued is its digest; random >= 16 bytes")
    if not heads_short:
        breaks.add("issuer rule 1")
    unbacked = {g.hex() for ns in mso["valueDigests"].values() for g in ns.values()} - {g.hex() for g in item_digests}
    ok(unbacked == set(V.get("wallet_supplied_digests", [])),
       f"{t} {len(unbacked)} value digests without a data element, each one that the wallet supplied")
    if unbacked:
        breaks.add("issuer rule 5")
    if len(named["bsc"]) > 1 or len(named["psc"]) > 1:
        breaks.add("issuer rule 2")
    if any(ns != NS for ns, _, _ in named["bsc"]):
        breaks.add("issuer rule 3")
    if any(ns != NS for ns, _, _ in named["psc"]):
        breaks.add("issuer rule 4")
    op = V.get("holder_openings") or V.get("bsc_opening")
    if op:
        so, bo = bytes.fromhex(op["secret_seed"]), op["birth_date"].encode()
        nb = [v for ns, v, _ in named["bsc"] if ns == NS]
        ok(len(nb) == 1 and nb[0] == bsc_of(so, bo), f"{t} the bsc of {NS} opens with its secret_seed and the birth date {op['birth_date']}")
        subject_openings[name] = (so, bo, str(vi["validFrom"]), str(vi["validUntil"]))
    if "holder_openings" not in V:
        continue
    h = V["holder_openings"]; seed, bd = bytes.fromhex(h["secret_seed"]), h["birth_date"].encode()
    pscv = psc_of(bytes.fromhex(h["private_seed"])) if h["private_seed"] else bytes(32)
    ok(len(named["bsc"]) == len(named["psc"]) == 1 and named["bsc"][0][0] == named["psc"][0][0] == NS
       and named["bsc"][0][1] == bytes.fromhex(V["commitments"]["bsc"]) and named["psc"][0][1] == pscv == bytes.fromhex(V["commitments"]["psc"]),
       f"{t} one bsc and one psc item in {NS}; bsc = AES(secret_seed, 'nym/b'||01||birth_date) || AES(secret_seed, 'nym/b'||02||0); "
       f"psc {'from private_seed' if h['private_seed'] else 'is 32 zero bytes'}")
    if mso["docType"] != NYM_DOCTYPE:
        ok(set(mso["valueDigests"]) - {NS}, f"{t} other namespaces beside {NS}: {sorted(set(mso['valueDigests']) - {NS})}")
    dpub = point(x, y)
    for ch in ("redirect", "dcapi"):
        rawr = (D / f"device_response_{ch}_{name}.cbor").read_bytes(); dr = walk(rawr, 0)
        doc = get(dr, "documents").items[0]; isn = get(doc, "issuerSigned"); dsn = get(doc, "deviceSigned")
        da, e2 = e2_of(ch, V["sessions"][ch]["inputs"], mso["docType"])
        dp, _, dpl, dsig = (n.value if n.major != 5 else n for n in get(get(dsn, "deviceAuth"), "deviceSignature").items)
        ok(rawr[isn.start:isn.end] == raw and get(doc, "docType").value == mso["docType"]
           and cbor2.loads(tagged_bstr(rawr, get(dsn, "nameSpaces"), 24).value) == {} and dp == bytes.fromhex("a10126") and dpl is None
           and e2.hex() == V["sessions"][ch]["e2"] and ecdsa_ok(dpub, dsig, cbor2.dumps(["Signature1", dp, b"", da])),
           f"{t} device response ({ch}): IssuerSigned as issued, empty DeviceNameSpaces, device signature over DeviceAuthentication with docType {mso['docType']}")
    k = V["aes128_kat"]
    vi_ = sha(V["expected"]["pseudonym_inputs"]["verifier_id"].encode())
    vins = {"known-offender-matching-ssc": vi_, "known-offender-matching-psc": vi_,
            "account-recovery-ssc": sha(vi_ + sha(V["expected"]["pseudonym_inputs"]["verifier_context"].encode()))}
    seeds = {"secret_seed": seed, "private_seed": bytes.fromhex(h["private_seed"]) if h["private_seed"] else None}
    allp = True
    for c in k["pseudonym"]:
        Hh = sha(("nym_auth/v1/aes-128/" + c["config"]).encode() + bytes(32) + vins[c["config"]])
        allp &= c["H"] == Hh.hex() and c["pseudonym"] == (aes128(seeds[c["seed"]], Hh[:16]) + aes128(seeds[c["seed"]], Hh[16:])).hex()
    ok(allp, f"{t} {len(k['pseudonym'])} aes-128 pseudonyms: H = SHA-256(DST||0^32||verifier_input), AES(seed, H halves)")
    A = V["expected"]["age_check"]; Dd = dt.date.fromisoformat(A["proof_time"][:10])
    allok = True
    for c in A["cases"]:
        E, C = bounds(Dd, c["range"])
        allok &= [E, C, (E is None or E <= h["birth_date"]) and (C is None or h["birth_date"] <= C)] == [c["E"], c["C"], c["holds"]]
    ok(allok, f"{t} {len(A['cases'])} age_check cases: E, C and outcome")

# every credential has one subject and one issuer: issuer rule 8 asks for one opening of bsc over the
# credentials whose validity periods overlap
ref = subject_openings["item_iso"]
for name, (so, bo, vf, vu) in subject_openings.items():
    if (so, bo) != ref[:2] and vf <= ref[3] and ref[2] <= vu:
        violations[name].add("issuer rule 8")
for name, V in creds.items():
    ok(violations[name] == set(V.get("breaks", [])),
       f"[{name}] issuer rules of the item layout that the credential breaks: {', '.join(sorted(violations[name])) or 'none'}")

# ---------------------------------------------------------------- statement instances
def positions_by_parsing(S, Ib, Ip):
    """The honest positions, found by walking the CBOR: the oracle for the generator's offsets."""
    m = mso_node(S)
    dig = lambda I: get(get(get(m, "valueDigests"), NS), get(item_map(I), "digestID").value).content
    when = lambda k: get(get(m, "validityInfo"), k).items.content
    return {"bsc_digest": dig(Ib), "psc_digest": dig(Ip),
            "device_key_x": get(get(get(m, "deviceKeyInfo"), "deviceKey"), -2).content,
            "validFrom": when("validFrom"), "validUntil": when("validUntil"),
            "bsc_identifier": get(item_map(Ib), "elementIdentifier").content,
            "bsc_value": get(item_map(Ib), "elementValue").content,
            "psc_identifier": get(item_map(Ip), "elementIdentifier").content}

ST = json.loads((D / "statements.json").read_text())
outcomes = {}
for inst in ST["instances"]:
    t = f"[statement {inst['name']}]"; pb, wt, V = inst["public"], inst["witness"], creds[inst["credential"]]
    E, C = bounds(dt.date.fromisoformat(pb["proof_time"][:10]), pb["range"])
    Hh = sha(("nym_auth/v1/aes-128/" + pb["config"]).encode() + bytes(32) + sha(pb["verifier_id"].encode()))
    _, e2 = e2_of(pb["channel"], pb["session"], pb["doc_type"])
    cert = x509.load_der_x509_certificate(bytes.fromhex(pb["issuer_certificate"]))
    exp = inst["expected"]
    ok([E, C, Hh.hex(), e2.hex()] == [pb["E"], pb["C"], pb["H"], pb["e2"]] and (pb["doc_type"] == V["doc_type"] or "non_vector" in exp)
       and pb["issuer_certificate"] == V["keys"]["document_signer"]["cert_der"],
       f"{t} public values recomputed: E, C, H, e2 over the queried docType {pb['doc_type']}, the DS certificate"
       + ("" if pb["doc_type"] == V["doc_type"] else f"; the credential's docType is {V['doc_type']}"))
    pub = {"Q": cert.public_key(), "proof_time": pb["proof_time"], "E": E, "C": C, "H": Hh,
           "pseudonym": bytes.fromhex(pb["pseudonym"]), "e2": e2}
    wit = {"S": bytes.fromhex(wt["sig_structure"]), "L_S": wt["sig_structure_length"], "positions": wt["positions"],
           "issuer_signature": bytes.fromhex(wt["issuer_signature"]), "bsc_item": bytes.fromhex(wt["bsc_item"]),
           "psc_item": bytes.fromhex(wt["psc_item"]), "secret_seed": bytes.fromhex(wt["secret_seed"]),
           "birth_date": wt["birth_date"].encode(), "device_key_y": bytes.fromhex(wt["device_key_y"]),
           "device_signature": bytes.fromhex(wt["device_signature"])}
    S = wit["S"][:wit["L_S"]]
    ok(S.hex() == V["issuer_auth"]["sig_structure"] and wit["issuer_signature"].hex() == V["issuer_auth"]["signature_r_s"],
       f"{t} witness Sig_structure and signature are the credential's issuerAuth")
    got = run(pub, wit); outcomes[inst["name"]] = got
    if exp["outcome"] == "accept" and "non_vector" not in exp:
        items = {i["item_bytes_tag24"] for i in V["items"]}
        ok(wt["bsc_item"] in items and wt["psc_item"] in items and positions_by_parsing(S, wit["bsc_item"], wit["psc_item"]) == wt["positions"],
           f"{t} items as issued; positions equal those found by walking the CBOR: {wt['positions']}")
        ok(got == "accept", f"{t} statement accepts the honest witness")
        if inst["name"] == "honest_item_iso":
            L, li = wit["L_S"], max(len(wit["bsc_item"]), len(wit["psc_item"]))
            ok([run(pub, wit, limits=(L, li)), run(pub, wit, limits=(L - 1, li)), run(pub, wit, limits=(L, li - 1))]
               == ["accept", "refuse:bounds", "refuse:bounds"],
               f"{t} with L_S,max = {L} and L_I,max = {li} the statement accepts; one byte less refuses at bounds")
    elif exp["outcome"] == "accept":
        rule = exp["closed_by"]
        ok(got == "accept" and rule in violations[inst["credential"]],
           f"{t} NON-VECTOR: statement accepts; the credential breaks {rule}, which closes the case. {exp['non_vector']}")
    else:
        ok(got == f"refuse:{exp['check']}", f"{t} statement refuses at check '{exp['check']}' (got {got})")
        if "circuit" in exp:
            cut, full = exp["circuit"]["declared_bsc_item_length"], exp["circuit"]["hashed_bsc_item_length"]
            Ib = wit["bsc_item"]
            ok(len(Ib) == full and occurrences(Ib[:cut], b"elementIdentifier") == 1 and occurrences(Ib, b"elementIdentifier") == 2
               and Ib[cut + 1:cut + 18] == b"elementIdentifier",
               f"{t} CIRCUIT VECTOR: the issuer's key elementIdentifier starts at byte {cut}; a count over the declared "
               f"{cut} bytes finds 1, over the hashed {full} bytes 2. The circuit must refuse at check 4.")
        alone = run(pub, wit, skip=(exp["check"],))
        ok(alone == "accept", f"{t} without check '{exp['check']}' the statement accepts: that check alone stops the case")

# ---------------------------------------------------------------- numbers quoted by the system file
print()
for nm, lab in (("validFrom", VALID_FROM_LABEL), ("validUntil", VALID_UNTIL_LABEL)):
    print(f"NUMBER label {nm}: {len(lab)} bytes; chance per offset 2^-{8 * len(lab)}; "
          f"over L_S,max = {L_S_MAX:,} offsets 2^{math.log2(L_S_MAX) - 8 * len(lab):.2f}")
print(f"NUMBER L_S,max = {L_S_MAX:,} = 64 * {(L_S_MAX + 9) // 64} - 9: {L_S_MAX == 64 * 128 - 9}; "
      f"L_I,max = {L_I_MAX} = 64 * {(L_I_MAX + 9) // 64} - 9: {L_I_MAX == 64 * 3 - 9}")
print(f"NUMBER elementIdentifier: {len(b'elementIdentifier')} bytes, {len(IDENTIFIER_LABEL)} bytes with the head of 'bsc'; "
      f"chance inside a random of R bytes (R-16)*2^-136, "
      f"R = 32: 2^{math.log2(16) - 136:.0f}")
seed = "nym_auth/v1/mdoc-v07-item/longfellow"
print(f"NUMBER transcript seed {seed!r}: {len(seed.encode())} bytes")
for name, V in creds.items():
    print(f"NUMBER {name}: MSO {V['mso_length']} bytes, Sig_structure {V['issuer_auth']['sig_structure_length']} bytes")
print(f"\n{sum(res)}/{len(res)} checks passed"); sys.exit(0 if all(res) else 1)
