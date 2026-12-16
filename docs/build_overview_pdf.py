#!/usr/bin/env python3
"""Builds HALP_SYSTEM_OVERVIEW.html (then printed to PDF with headless Chrome)."""
import html, re, sys

OUT = sys.argv[1]

# ---------- palette ----------
C = dict(
    wallet="#0f766e", wallet_bg="#ccfbf1",
    issuer="#7c3aed", issuer_bg="#ede9fe",
    verifier="#1d4ed8", verifier_bg="#dbeafe",
    registry="#b45309", registry_bg="#fef3c7",
    circuit="#475569", circuit_bg="#e2e8f0",
    legA="#4338ca", legA_bg="#e0e7ff",
    legB="#c2410c", legB_bg="#ffedd5",
    legC="#15803d", legC_bg="#dcfce7",
    ink="#0f172a", mute="#64748b", line="#94a3b8",
    red="#b91c1c", red_bg="#fee2e2",
)

def fmt(s):
    """escape + ^{sup} / _{sub} markup for SVG text."""
    s = html.escape(s, quote=False)
    s = re.sub(r"\^\{([^}]*)\}", r'<tspan baseline-shift="super" font-size="72%">\1</tspan>', s)
    s = re.sub(r"_\{([^}]*)\}", r'<tspan baseline-shift="sub" font-size="72%">\1</tspan>', s)
    return s

def text(x, y, s, size=11, anchor="start", weight="normal", fill=None, mono=False, italic=False):
    fam = 'font-family="Noto Sans Mono, DejaVu Sans Mono, monospace"' if mono else ""
    st = ' font-style="italic"' if italic else ""
    return (f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" '
            f'font-weight="{weight}" fill="{fill or C["ink"]}" {fam}{st}>{fmt(s)}</text>')

DEFS = f'''<defs>
<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{C["ink"]}"/></marker>
<marker id="ahm" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{C["mute"]}"/></marker>
<marker id="ahr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{C["red"]}"/></marker>
<marker id="ahg" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{C["legC"]}"/></marker>
</defs>'''

def svg(w, h, body):
    return f'<svg viewBox="0 0 {w} {h}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Noto Sans, DejaVu Sans, sans-serif">{DEFS}{body}</svg>'

def box(x, y, w, h, stroke, fill, r=8, dash=False, sw=1.5):
    d = ' stroke-dasharray="5 4"' if dash else ""
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>'

def path(d, color=None, dash=False, marker="ah", sw=1.4, start=False):
    color = color or C["ink"]
    da = ' stroke-dasharray="5 4"' if dash else ""
    ms = f' marker-start="url(#{marker})"' if start else ""
    me = f' marker-end="url(#{marker})"' if marker else ""
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da}{me}{ms}/>'

# ---------- sequence diagram generator ----------
def seq(actors, steps, W=680):
    """actors: list of (key, label, sub, x, color, bg). steps: list of tuples."""
    X = {k: x for k, _, _, x, _, _ in actors}
    col = {k: (c, b) for k, _, _, _, c, b in actors}
    y = 62
    body = []
    for st in steps:
        kind = st[0]
        if kind == "msg":
            _, a, b, label, *rest = st
            sub = rest[0] if rest else None
            dashed = rest[1] if len(rest) > 1 else False
            x1, x2 = X[a], X[b]
            y += 20
            mid = (x1 + x2) / 2
            body.append(text(mid, y - 5, label, 10.5, "middle", "600"))
            body.append(path(f"M{x1},{y} L{x2 - (6 if x2 > x1 else -6)},{y}", C["mute"] if dashed else C["ink"], dashed, "ahm" if dashed else "ah"))
            if sub:
                body.append(text(mid, y + 13, sub, 9, "middle", fill=C["mute"], italic=True))
                y += 12
            y += 12
        elif kind == "note":
            _, a, x0, x1, lines = st[:5]
            c, bg = col[a]
            h = 15 * len(lines) + 10
            y += 6
            body.append(box(x0, y, x1 - x0, h, c, bg, 6, sw=1))
            for i, ln in enumerate(lines):
                bold = ln.startswith("!")
                ln = ln.lstrip("!")
                body.append(text(x0 + 9, y + 17 + 15 * i, ln, 10, weight="700" if bold else "normal", fill=c if bold else C["ink"]))
            y += h + 8
    H = y + 40
    head = []
    for k, label, sub, x, c, bg in actors:
        head.append(f'<line x1="{x}" y1="46" x2="{x}" y2="{H - 34}" stroke="{c}" stroke-width="1.2" stroke-dasharray="3 4" opacity=".7"/>')
        for yy in (6, H - 40):
            head.append(box(x - 70, yy, 140, 36, c, bg, 8))
            head.append(text(x, yy + 16, label, 12, "middle", "700", c))
            head.append(text(x, yy + 29, sub, 9, "middle", fill=C["mute"]))
    return svg(W, H, "".join(head) + "".join(body))

# ---------- figures ----------
def fig_architecture():
    b = []
    def actor(x, y, w, h, key, title, port, proc, holds):
        c, bg = C[key], C[key + "_bg"]
        b.append(box(x, y, w, h, c, bg, 10, sw=2))
        b.append(text(x + 12, y + 21, title, 13.5, weight="700", fill=c))
        b.append(f'<rect x="{x + w - 58}" y="{y + 8}" width="48" height="18" rx="9" fill="{c}"/>')
        b.append(text(x + w - 34, y + 21, port, 10, "middle", "700", "#fff"))
        b.append(text(x + 12, y + 37, proc, 9.5, fill=C["mute"], mono=True))
        for i, hl in enumerate(holds):
            b.append(text(x + 12, y + 55 + 14 * i, "• " + hl, 9.5))
    actor(250, 12, 180, 98, "issuer", "Issuer", ":3001", "issuer-service (Fastify)",
          ["Issuer DID, request queue", "BBS+ key sk / pk ∈ G2", "(blind signing: Stage 5)"])
    actor(12, 168, 190, 112, "wallet", "Wallet (holder)", ":3004", "wallet-service + wallet-sdk",
          ["master secret ms (keytar)", "credentials (A, e, s)", "builds Legs A + B + C", "ms never leaves"])
    actor(478, 168, 190, 112, "verifier", "Verifier / RP", ":3002", "verifier-service (Fastify)",
          ["VERIFIER_DOMAIN, Groth16 vk", "challenges, sessions, IDS", "revocation log, JWT key"])
    actor(250, 330, 180, 98, "registry", "Registry", ":3003", "registry-service (Fastify)",
          ["indexed Merkle tree", "height 20, Poseidon", "= revoked nullifiers"])
    # wallet <-> issuer
    b.append(path("M70,168 L70,40 L244,40"))
    b.append(text(80, 33, "C, PoK, VC attributes", 9.5, weight="600"))
    b.append(path("M250,92 L118,92 L118,162"))
    b.append(text(126, 86, "(A, e, s''), issuer pk", 9.5, weight="600"))
    b.append(text(80, 58, "① ISSUANCE (blind BBS+)", 9, weight="700", fill=C["issuer"]))
    # issuer -> verifier pin
    b.append(path("M430,60 L573,60 L573,162", C["mute"], True, "ahm"))
    b.append(text(440, 53, "verifier pins issuer pk", 9.5, fill=C["mute"], italic=True))
    # wallet <-> verifier
    ys = [(196, "POST /auth/challenge", 1), (218, "challengeId, challenge, domain, root", -1),
          (246, "AuthPackage + Groth16 proof (no r)", 1), (268, "session JWT", -1)]
    for yy, lab, d in ys:
        if d == 1:
            b.append(path(f"M202,{yy} L472,{yy}"))
        else:
            b.append(path(f"M478,{yy} L208,{yy}", C["mute"], True, "ahm"))
        b.append(text(340, yy - 5, lab, 9.5, "middle", "600"))
    b.append(text(340, 296, "② LOGIN (every session, per domain)", 9, "middle", "700", C["verifier"]))
    # wallet -> registry
    b.append(path("M80,280 L80,372 L244,372"))
    b.append(text(88, 364, "POST /merkle/proof", 9.5, weight="600"))
    b.append(text(88, 390, "non-membership witness for Nf", 9, fill=C["mute"], italic=True))
    # verifier <-> registry
    b.append(path("M600,280 L600,372 L436,372"))
    b.append(text(592, 364, "GET root · check Nf", 9.5, "end", "600"))
    b.append(text(592, 390, "③ register revoked Nf", 9, "end", "700", C["registry"]))
    return svg(680, 440, "".join(b))

def fig_artifacts():
    b = []
    b.append(box(10, 20, 200, 70, C["circuit"], C["circuit_bg"]))
    b.append(text(110, 42, "circuits/halp-auth.circom", 10.5, "middle", "700", mono=True))
    b.append(text(110, 60, "HalpAuth(20, 129) · 19,879 constraints", 9.5, "middle", fill=C["mute"]))
    b.append(text(110, 76, "Groth16, Hermez ptau 2^{16}", 9.5, "middle", fill=C["mute"]))
    b.append(path("M210,55 L250,55"))
    b.append(box(255, 20, 150, 70, C["circuit"], "#f8fafc"))
    b.append(text(330, 42, "circuits/build/", 10.5, "middle", "700", mono=True))
    b.append(text(330, 60, ".r1cs · .wasm · _final.zkey", 9.5, "middle", fill=C["mute"]))
    b.append(text(330, 76, "verification_key.json", 9.5, "middle", fill=C["mute"]))
    b.append(text(450, 12, "export-keys.js", 9.5, "middle", "600", C["mute"], mono=True))
    b.append(path("M405,45 L430,45 L430,32 L478,32"))
    b.append(path("M405,65 L430,65 L430,80 L478,80"))
    b.append(box(484, 14, 186, 36, C["wallet"], C["wallet_bg"]))
    b.append(text(494, 30, "wallet-sdk/circuits/", 10, weight="700", fill=C["wallet"], mono=True))
    b.append(text(494, 43, "wasm + zkey + vk  (prover)", 9.5))
    b.append(box(484, 62, 186, 36, C["verifier"], C["verifier_bg"]))
    b.append(text(494, 78, "verifier-service/circuits/", 10, weight="700", fill=C["verifier"], mono=True))
    b.append(text(494, 91, "vk only  (byte-identical)", 9.5))
    return svg(680, 104, "".join(b))

def fig_message_vector():
    b = []
    cells = [("ms", True), ("attr₁", False), ("attr₂", False), ("…", False), ("attr_L", False)]
    x = 120
    b.append(text(10, 34, "BBS+ messages", 10.5, weight="700"))
    b.append(text(10, 49, "(signer = prover = verifier)", 9, fill=C["mute"]))
    for i, (lab, hid) in enumerate(cells):
        w = 96
        b.append(box(x, 16, w, 40, C["red"] if hid else C["issuer"], C["red_bg"] if hid else C["issuer_bg"], 6))
        b.append(text(x + w / 2, 34, lab, 12, "middle", "700", C["red"] if hid else C["issuer"]))
        b.append(text(x + w / 2, 49, f"scalar {i if i < 3 else ('…' if i == 3 else 'L')}", 9, "middle", fill=C["mute"]))
        x += w + 8
    b.append(text(168, 74, "hidden: committed as C = h₀^{s′}·h₁^{ms}", 9.5, "middle", fill=C["red"], italic=True))
    b.append(text(440, 74, "plaintext: messageToScalar(credentialToMessages(VC)[i]) — the issuer vets them", 9.5, "middle", fill=C["issuer"], italic=True))
    return svg(680, 84, "".join(b))

def fig_issuance():
    A = [("W", "Wallet", "holder", 130, C["wallet"], C["wallet_bg"]),
         ("I", "Issuer", "signer, holds sk", 550, C["issuer"], C["issuer_bg"])]
    S = [
        ("note", "W", 20, 330, ["!holderCommit(ms)", "s′ ←$ Fr      (fresh blinding)", "C = h₀^{s′} · h₁^{ms}", "PoK{(s′, ms)} = (T, z₀, z₁)"]),
        ("msg", "W", "I", "BlindCommitMsg {C, pok: {T, z₀, z₁}}  +  VC attributes", "attributes travel in plaintext; ms is hidden by s′"),
        ("note", "I", 350, 668, ["!issuerBlindSign(sk, msg, VC)", "verify PoK  (throw if bad)", "attrs = credentialAttributesToScalars(VC)", "e, s″ ←$ Fr", "A = (g₁·h₀^{s″}·C·Π h_{i+1}^{attr_i})^{1/(sk+e)}"]),
        ("msg", "I", "W", "PartialSigMsg {A, e, s″}  +  pkHex", None, False),
        ("note", "W", 20, 330, ["!holderUnblind", "s = s′ + s″", "verify pairing over [ms, attrs…]", "store (A, e, s)  — never sent anywhere"]),
    ]
    return seq(A, S)

def fig_legs():
    b = []
    # FS bars
    b.append(box(16, 8, 428, 40, C["legA"], "#f5f3ff", 8, sw=1.2))
    b.append(text(26, 24, "One Fiat–Shamir challenge c binds Legs A and C", 10.5, weight="700", fill=C["legA"]))
    b.append(text(26, 39, "c = SHA256(\"HALP_AUTH_V1\" ‖ LegA commits ‖ LegC bytes ‖ P ‖ Nf ‖ domainHash ‖ nonce) mod ℓ", 8.6, mono=True))
    b.append(box(290, 56, 374, 40, C["legB"], "#fff7ed", 8, sw=1.2))
    b.append(text(300, 72, "snarkChallenge binds Leg B to this session's Leg C", 10.5, weight="700", fill=C["legB"]))
    b.append(text(300, 87, "SNARK input 'challenge' = SHA256(Leg C transcript) mod p_BN254", 8.6, mono=True))
    for x in (118, 270):
        b.append(f'<line x1="{x}" y1="48" x2="{x}" y2="112" stroke="{C["legA"]}" stroke-width="1.2" stroke-dasharray="3 3"/>')
    for x in (400, 562):
        b.append(f'<line x1="{x}" y1="96" x2="{x}" y2="112" stroke="{C["legB"]}" stroke-width="1.2" stroke-dasharray="3 3"/>')
    def leg(x, key, title, curve, lines, size):
        c, bg = C[key], C[key + "_bg"]
        b.append(box(x, 112, 204, 168, c, bg, 10, sw=2))
        b.append(text(x + 12, 133, title, 13, weight="700", fill=c))
        b.append(text(x + 12, 148, curve, 9.5, fill=C["mute"]))
        for i, ln in enumerate(lines):
            b.append(text(x + 12, 170 + 15 * i, ln, 9.8))
        b.append(f'<rect x="{x + 12}" y="252" width="74" height="18" rx="9" fill="{c}"/>')
        b.append(text(x + 49, 265, size, 9.5, "middle", "700", "#fff"))
    leg(16, "legA", "Leg A · credential", "BLS12-381 · bbs-noble",
        ["“I hold an issuer signature", "(A, e, s) over [ms, attrs…]”", "re-randomised every login", "reveals chosen attributes,", "never ms; exposes", "sMs = ρ_ms + c·ms"], "656 B")
    leg(238, "legC", "Leg C · cross-group link", "BLS12-381 G1 + Baby JubJub",
        ["“the ms in Leg A equals the", "ms committed in C_bj”", "un-reduced integer response", "z = k + c_i·ms, range-checked", "t=128, λc=16, λs=105, R=8", "crossgroup-bounded.ts"], "1,568 B")
    leg(460, "legB", "Leg B · identity & revocation", "BN254 · Groth16 · circom",
        ["P = Poseidon(ms, nonce, dH)", "Nf = Poseidon(ms, dH) mod 2^{252}", "C_bj = ms·G + r·H, ms < 2^{129}", "Nf ∉ revoked-nullifier tree", "fresh C_bj every login", "8 public signals"], "1,383 B")
    # links
    b.append(path("M220,196 L232,196", C["legC"], marker="ahg", sw=2))
    b.append(path("M458,196 L446,196", C["legC"], marker="ahg", sw=2))
    # ms circle
    b.append(f'<ellipse cx="340" cy="322" rx="140" ry="24" fill="{C["red_bg"]}" stroke="{C["red"]}" stroke-width="1.8"/>')
    b.append(text(340, 318, "ms — the one hidden value tying all three legs", 10.5, "middle", "700", C["red"]))
    b.append(text(340, 333, "never leaves the wallet · uniform in [0, 2^{128})", 9.5, "middle", fill=C["red"]))
    for x1, x2 in ((118, 210), (340, 340), (562, 470)):
        b.append(f'<line x1="{x1}" y1="280" x2="{x2}" y2="300" stroke="{C["red"]}" stroke-width="1.2" stroke-dasharray="2 3"/>')
    b.append(text(340, 366, "Total sent per login ≈ 3.6 KB   ·   Leg A proves possession · Leg B proves identity/non-revocation · Leg C proves they are about the same ms", 9, "middle", fill=C["mute"]))
    return svg(680, 376, "".join(b))

def fig_login():
    A = [("W", "Wallet", "holder · wallet-sdk", 100, C["wallet"], C["wallet_bg"]),
         ("V", "Verifier", "VERIFIER_DOMAIN", 380, C["verifier"], C["verifier_bg"]),
         ("R", "Registry", "revoked-Nf tree", 600, C["registry"], C["registry_bg"])]
    S = [
        ("note", "W", 14, 350, ["!0 · pick the domain (G-12)", "domain = loginDomain(verifierUrl) = canonical https host"]),
        ("msg", "W", "V", "POST /auth/challenge {}", "a domain, if sent, must canonicalise to VERIFIER_DOMAIN, else 400"),
        ("msg", "V", "R", "GET /merkle/root"),
        ("msg", "R", "V", "registryRoot", None, True),
        ("msg", "V", "W", "challengeId, challenge, domain = VERIFIER_DOMAIN, registryRoot", "single-use, 5-minute TTL", True),
        ("note", "W", 14, 350, ["!1 · check the challenge", "challenge.domain ≠ own domain → DomainMismatchError, no proof", "domainHash = PoseidonHash.domainHash(domain)"]),
        ("msg", "W", "R", "POST /merkle/proof — non-membership witness for Nf", "low leaf, next value/index, siblings[20], pathIndices[20]"),
        ("msg", "R", "W", "witness (private SNARK input)", None, True),
        ("note", "W", 14, 350, ["!2 · derive session values", "sessionNonce ←$ Fr", "P  = Poseidon(ms, nonce, domainHash)      (new every login)", "Nf = Poseidon(ms, domainHash) mod 2^{252}   (static per domain)"]),
        ("note", "W", 14, 350, ["!3 · proveAuth() — Legs A + C", "Leg A round 1: A′, Ā, d, C1, C2  (ρ_ms inside C2)", "Leg C round 1: fresh ρ, τ → C_bj, P_bls; T_link reuses ρ_ms", "8 reps: fresh k_ms,i ←$ [0, 2^{232}) → T_bls,i, T_bj,i", "c = SHA256(“HALP_AUTH_V1” ‖ …);  c_i = SHA256(“HALP_CG_V2” ‖ c ‖ i)", "responses: sMs mod r (A + link ①);  z_ms,i over ℤ (C)"]),
        ("note", "W", 14, 350, ["!4 · Groth16 prove — Leg B", "commitment = C_bj, blindingFactor = r, domainHash public", "challenge = snarkChallenge(pkg)"]),
        ("msg", "W", "V", "AuthPackage + Groth16 proof + publicSignals", "legA, legC, C_bj, P, Nf, domainHash, nonce, revealed scalars — no r (G-6)"),
        ("note", "V", 222, 540, ["!Verifier checks (Stage 6)", "1  IDS checks", "2  consume challenge + domain match", "3  sessionNonce single-use", "4  verifyLogin(PINNED pk, pkg, signals, Poseidon(VERIFIER_DOMAIN))", "5  groth16.verify(vk, publicSignals)", "6  registry: Nf not revoked, root current", "7  issue JWT + record session"]),
        ("msg", "V", "R", "POST /nullifiers/check {Nf}"),
        ("msg", "R", "V", "{used, currentRoot}", None, True),
        ("msg", "V", "W", "session JWT (1 h)", None, True),
    ]
    return seq(A, S)

def fig_revocation():
    b = []
    srcs = [("Admin revoke", "POST /admin/revoke (x-admin-key)", "by nullifier ✓ works · by pseudonym needs session tracker", "#166534"),
            ("IDS auto-ban", "rate limit / failed-proof / replay streak", "needs counters → only once login is wired", C["red"]),
            ("User self-ban", "POST /admin/self-revoke", "works, but no proof of ms required (G-2)", C["registry"])]
    for i, (t, s, st, c) in enumerate(srcs):
        y = 10 + i * 74
        b.append(box(10, y, 220, 64, C["verifier"], C["verifier_bg"], 8))
        b.append(text(20, y + 19, t, 11.5, weight="700", fill=C["verifier"]))
        b.append(text(20, y + 35, s, 9, mono=True))
        b.append(text(20, y + 52, st, 8.8, fill=c, weight="600"))
        b.append(path(f"M230,{y + 32} L262,{y + 32} L262,113 L286,113", sw=1.2))
    b.append(box(290, 80, 150, 66, C["verifier"], "#fff", 8))
    b.append(text(365, 102, "revocation-manager", 10.5, "middle", "700", C["verifier"]))
    b.append(text(365, 118, ".revoke()", 10, "middle", mono=True))
    b.append(text(365, 135, "pseudonym → Nf via tracker", 8.8, "middle", fill=C["mute"]))
    b.append(path("M440,113 L474,113"))
    b.append(box(478, 70, 192, 86, C["registry"], C["registry_bg"], 8))
    b.append(text(574, 92, "Registry", 11.5, "middle", "700", C["registry"]))
    b.append(text(574, 108, "POST /nullifiers/register", 9.5, "middle", mono=True))
    b.append(text(574, 124, "IndexedMerkleTree.addLeaf(Nf)", 9.5, "middle", mono=True))
    b.append(text(574, 142, "→ new root", 10, "middle", "700", C["registry"]))
    b.append(text(574, 172, "⚠ unauthenticated (G-1)", 9.5, "middle", "700", C["red"]))
    b.append(path("M574,180 L574,206"))
    b.append(box(370, 210, 300, 50, C["red"], C["red_bg"], 8))
    b.append(text(380, 230, "Next login to that domain:", 10.5, weight="700", fill=C["red"]))
    b.append(text(380, 248, "no non-membership proof for Nf → SNARK fails; check says used", 9.2))
    b.append(text(10, 248, "Successful logins add nothing to the tree —", 9.5, fill=C["mute"], italic=True))
    b.append(text(10, 262, "Nf is static per domain, so it is the ban handle.", 9.5, fill=C["mute"], italic=True))
    return svg(680, 270, "".join(b))

def fig_imt():
    b = []
    leaves = [("0", "idx 0"), ("17", "idx 3"), ("42", "idx 1"), ("90", "idx 2")]
    x = 20
    for i, (v, idx) in enumerate(leaves):
        hl = v == "42"
        c = C["legB"] if hl else C["registry"]
        b.append(box(x, 26, 90, 44, c, C["legB_bg"] if hl else C["registry_bg"], 6))
        b.append(text(x + 45, 46, f"value {v}", 11, "middle", "700", c))
        b.append(text(x + 45, 61, idx + (" · low" if hl else ""), 9, "middle", fill=C["mute"]))
        if i < 3:
            b.append(path(f"M{x + 90},48 L{x + 140},48", C["registry"]))
            b.append(text(x + 115, 42, "next", 8.5, "middle", fill=C["mute"]))
        x += 140
    b.append(text(20, 14, "Revoked nullifiers kept as a sorted linked list inside the tree (toy values):", 9.8, weight="600"))
    b.append(f'<rect x="300" y="80" width="140" height="24" rx="12" fill="{C["legC_bg"]}" stroke="{C["legC"]}"/>')
    b.append(text(370, 96, "Nf = 55 lands here", 10, "middle", "700", C["legC"]))
    b.append(text(20, 124, "Circuit proves: low leaf is in the tree (Merkle path to registryRoot) and  low < Nf < next  ⇒  Nf is not revoked.", 9.8))
    return svg(680, 132, "".join(b))

# ---------- HTML ----------
def badge(t, kind):
    return f'<span class="b {kind}">{t}</span>'

CSS = """
@page { size: A4; margin: 15mm 14mm 16mm 14mm;
  @bottom-left { content: "HALP — End-to-End System Overview"; font: 8pt 'Noto Sans'; color: #94a3b8; }
  @bottom-right { content: counter(page) " / " counter(pages); font: 8pt 'Noto Sans'; color: #94a3b8; } }
@page :first { @bottom-left { content: none } @bottom-right { content: none } }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font-family: 'Noto Sans', 'DejaVu Sans', sans-serif; font-size: 9.6pt; line-height: 1.45; color: #0f172a; margin: 0; }
code, .mono { font-family: 'Noto Sans Mono', 'DejaVu Sans Mono', monospace; font-size: 0.9em; }
code { background: #f1f5f9; border-radius: 3px; padding: 0 3px; }
h1 { font-size: 30pt; margin: 0; letter-spacing: -0.5px; }
h2 { font-size: 16pt; margin: 0 0 8px; color: #0f172a; display: flex; align-items: center; gap: 10px;
     border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; break-after: avoid; }
h2 .n { background: #0f172a; color: #fff; border-radius: 7px; font-size: 11pt; width: 28px; height: 28px;
        display: inline-flex; align-items: center; justify-content: center; }
h3 { font-size: 11.5pt; margin: 14px 0 6px; color: #1e293b; break-after: avoid; }
section { break-before: page; }
section.cont { break-before: auto; margin-top: 22px; }
p { margin: 5px 0 8px; }
.lead { color: #475569; font-size: 10pt; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 10px; font-size: 8.7pt; }
th { background: #0f172a; color: #fff; text-align: left; padding: 5px 7px; font-weight: 600; }
td { padding: 5px 7px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tr { break-inside: avoid; }
tbody tr:nth-child(even) td { background: #f8fafc; }
.fig { break-inside: avoid; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 12px 6px; margin: 8px 0 12px; }
.cap { font-size: 8.5pt; color: #64748b; margin-top: 4px; }
.cap b { color: #334155; }
.b { display: inline-block; border-radius: 10px; padding: 0 8px; font-size: 7.8pt; font-weight: 700; white-space: nowrap; line-height: 1.7; }
.ok { background: #dcfce7; color: #166534; } .warn { background: #fef3c7; color: #92400e; }
.bad { background: #fee2e2; color: #b91c1c; } .info { background: #dbeafe; color: #1d4ed8; } .gray { background: #e2e8f0; color: #334155; }
.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.grid3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; }
.grid4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 12px; break-inside: avoid; background: #fff; }
.card h4 { margin: 0 0 4px; font-size: 10pt; }
.card p { margin: 0; font-size: 8.8pt; color: #334155; }
.accent { border-left: 4px solid var(--c); }
.callout { border-radius: 10px; padding: 9px 12px; margin: 8px 0 12px; break-inside: avoid; font-size: 9pt; }
.callout.warn { background: #fffbeb; border: 1px solid #fcd34d; color: #78350f; }
.callout.info { background: #eff6ff; border: 1px solid #93c5fd; color: #1e3a8a; }
.callout.bad { background: #fef2f2; border: 1px solid #fca5a5; color: #7f1d1d; }
.callout b { color: inherit; }
pre { background: #0f172a; color: #e2e8f0; border-radius: 10px; padding: 12px 14px; font-size: 8.2pt; line-height: 1.55;
      white-space: pre-wrap; break-inside: avoid; margin: 6px 0 12px; }
pre .c { color: #7dd3fc; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0 10px; }
.chip { border: 1.5px solid #c2410c; background: #fff7ed; border-radius: 8px; padding: 4px 9px; font-size: 8.6pt; }
.chip i { font-style: normal; display: inline-block; background: #c2410c; color: #fff; border-radius: 50%; width: 16px; height: 16px;
          text-align: center; font-size: 7.5pt; line-height: 16px; margin-right: 5px; font-weight: 700; }
.chip.new { border-color: #15803d; background: #dcfce7; } .chip.new i { background: #15803d; }
ol.steps { counter-reset: s; list-style: none; padding: 0; margin: 6px 0 10px; }
ol.steps li { counter-increment: s; position: relative; padding: 6px 10px 6px 40px; margin-bottom: 6px; border: 1px solid #e2e8f0;
              border-radius: 8px; break-inside: avoid; font-size: 9pt; }
ol.steps li::before { content: counter(s); position: absolute; left: 9px; top: 6px; width: 22px; height: 22px; border-radius: 50%;
              background: #0f172a; color: #fff; font-weight: 700; font-size: 9pt; text-align: center; line-height: 22px; }
/* cover */
.cover { height: 260mm; display: flex; flex-direction: column; }
.cover .kicker { color: #0f766e; font-weight: 700; letter-spacing: 2px; font-size: 9pt; text-transform: uppercase; }
.cover .sub { font-size: 13pt; color: #475569; margin: 8px 0 18px; max-width: 150mm; }
.cover .meta { margin-top: auto; font-size: 8.5pt; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
.toc { columns: 2; font-size: 9.2pt; margin: 10px 0; padding-left: 18px; }
.toc li { margin-bottom: 3px; }
.link-grid td, .link-grid th { text-align: center; }
.link-grid td:first-child { text-align: left; }
.sev { width: 64px; }
.login svg { max-height: 200mm; }
"""

ARCH = fig_architecture()

body = f"""
<div class="cover">
  <div class="kicker">System overview · updated 7 Dec 2026</div>
  <h1>HALP</h1>
  <div class="sub">Anonymous, revocable login with a hidden master secret. Blind BBS+ credentials, a Groth16 identity
  circuit and a cross-group proof that ties the two together.</div>
  <div class="fig" style="margin-top:0">{ARCH}
    <div class="cap"><b>Figure 1.</b> The four services and what flows between them. Wallet ↔ Issuer runs once per credential, Wallet ↔ Verifier
    runs on every login, and the Registry holds the tree of revoked nullifiers.</div></div>
  <div class="grid4" style="margin-top:4px">
    <div class="card accent" style="--c:#0f766e"><h4>Issuer never sees ms</h4><p>Blind BBS+ issuance: ms is message 0, committed with blinding s′.</p></div>
    <div class="card accent" style="--c:#1d4ed8"><h4>Unlinkable across domains</h4><p>No static value is shown. Leg A is re-randomised, C_bj freshly blinded, P new each session.</p></div>
    <div class="card accent" style="--c:#15803d"><h4>BBS+ ↔ SNARK binding</h4><p>Leg C cross-group equality proof under one Fiat–Shamir challenge over Legs A and C.</p></div>
    <div class="card accent" style="--c:#b45309"><h4>Revocation</h4><p>Static per-domain nullifier Nf; SNARK proves it is not in the registry's indexed Merkle tree.</p></div>
  </div>
  <div class="meta">Stack L (mattr BBS+ with a static Baby JubJub commitment) has been removed. The old two-stack document and code are kept at git tag
  <code>stack-l-final</code>. Design notes: <code>docs/option1_hidden_ms_link_proof.md</code>. File paths are relative to the repository root.</div>
</div>

<section>
<h2><span class="n">0</span> State of the system</h2>
<p class="lead">There is one implementation: the hidden-<code>ms</code> cross-group design ("Option 1"). The cryptography is complete and tested
in-process. The HTTP layer runs, but issuance and login over HTTP are not wired yet.</p>
<table><thead><tr><th style="width:26%">Part</th><th style="width:14%">Status</th><th>Details</th></tr></thead><tbody>
<tr><td><b>Cryptography</b></td><td>{badge("Complete", "ok")}</td><td><code>wallet-sdk/src/{{bbs-noble, blind-issuance, babyjub-noble, crossgroup-bounded, auth-orchestrator}}.ts</code> + <code>circuits/halp-auth.circom</code>. Tested in-process (<code>wallet-sdk/test/*</code>, <code>wallet-sdk/e2e-halp.mjs</code>).</td></tr>
<tr><td><b>Evaluation</b></td><td>{badge("Complete", "ok")}</td><td><code>bench-emit-csv.mjs</code>, <code>bench-verifier.mjs</code>, <code>gen-paper-tables.mjs</code>, <code>eval_figures/</code>. Measures this stack only.</td></tr>
<tr><td><b>HTTP services</b></td><td>{badge("Running", "ok")}</td><td>Registry, challenge, revocation, DID, request queue, credential storage.</td></tr>
<tr><td><b>IDS counters, session tracker, JWT</b></td><td>{badge("Idle code", "warn")}</td><td>Code is present but <b>nothing calls it</b> until the login route is wired. Its only caller was the removed Stack L verifier.</td></tr>
<tr><td><b>HTTP issuance and login</b></td><td>{badge("501", "bad")}</td><td><code>/credentials/approve</code>, <code>/proof/verify/hybrid</code>, <code>/api/wallet/request-credential</code>, <code>/api/wallet/authenticate</code> answer <b>501</b> (see §10).</td></tr>
</tbody></table>



<section class="cont">
<h2><span class="n">1</span> Actors, processes and ports</h2>
<table><thead><tr><th style="width:15%">Actor</th><th style="width:22%">Process / code</th><th style="width:7%">Port</th><th>Holds (long-term state)</th></tr></thead><tbody>
<tr><td><b style="color:#7c3aed">Issuer</b></td><td><code>issuer-service</code> (Fastify)</td><td>3001</td><td>Issuer DID, pending/processed requests (in memory). BBS+ key arrives with blind issuance.</td></tr>
<tr><td><b style="color:#1d4ed8">Verifier / RP</b></td><td><code>verifier-service</code> (Fastify)</td><td>3002</td><td><b><code>VERIFIER_DOMAIN</code></b> (required, G-12), Groth16 vk, live challenges, session table (pseudonym → nullifier), IDS counters, revocation log, JWT key.</td></tr>
<tr><td><b style="color:#b45309">Registry</b></td><td><code>registry-service</code> (Fastify)</td><td>3003</td><td>One global <b>indexed Merkle tree</b> (height 20, Poseidon) of <i>revoked</i> nullifiers.</td></tr>
<tr><td><b style="color:#0f766e">Wallet</b></td><td><code>wallet-service</code> (Express) + <code>wallet-sdk</code></td><td>3004</td><td>Master secret <code>ms</code> (keytar, or in-memory fallback; AES-GCM), credentials (in-memory <code>Map</code>).</td></tr>
</tbody></table>
<div class="fig">{fig_artifacts()}
<div class="cap"><b>Figure 2.</b> Circuit artifacts. <code>export-keys.js</code> gives the wallet everything it needs to prove and gives the verifier only the verification key.</div></div>
<div class="callout info">Each service also serves a static UI from <code>public/</code>. The <b>registry UI</b> works as-is. The <b>issuer UI</b> works except Approve (now 501).
The <b>wallet and verifier UIs</b> still call some removed routes. All of them get updated in Stage 5/6.</div>
</section>
</section>

<section>
<h2><span class="n">2</span> Glossary: every value, who creates it, where it goes</h2>
<table><thead><tr><th style="width:13%">Symbol</th><th style="width:38%">What it is</th><th style="width:27%">Created by</th><th style="width:22%">Leaves the wallet?</th></tr></thead><tbody>
<tr><td><code>ms</code></td><td>Master secret, uniform in [0, 2<sup>128</sup>) (<code>MS_BITS = 128</code>; circuit allows ≤ 129 bits)</td><td>Wallet, once per holder (<code>MasterSecretManager</code>)</td><td>{badge("Never", "bad")}</td></tr>
<tr><td><code>s′</code></td><td>Blinding of the issuance commitment</td><td>Wallet, per issuance (<code>holderCommit</code>)</td><td>{badge("Never", "bad")} kept until <code>holderUnblind</code></td></tr>
<tr><td><code>(A, e, s)</code></td><td>BBS+ signature over [ms, attr<sub>1</sub> … attr<sub>L</sub>]</td><td>Issuer gives (A, e, s″); wallet sets s = s′ + s″</td><td>{badge("No", "bad")} only proofs derived from it</td></tr>
<tr><td><code>r</code></td><td>Blinding of C_bj</td><td>Wallet, <b>fresh every login</b> (Leg C)</td><td>{badge("Never", "bad")} private SNARK input</td></tr>
<tr><td><code>C_bj</code></td><td>Baby JubJub Pedersen commitment ms·G_jub + r·H_jub</td><td>Wallet, per login</td><td>{badge("Yes", "ok")} SNARK input + Leg C</td></tr>
<tr><td><code>domainHash</code></td><td>One Poseidon over the 31-byte chunks of <code>canonicalizeDomain(domain)</code>: exact host, lowercase, IDNA → punycode, one trailing dot and the port dropped (<code>wallet-sdk/src/domain.ts</code>)</td><td>Wallet, from the <b>verifier's origin</b> (<code>loginDomain</code>). Verifier computes it from <code>VERIFIER_DOMAIN</code>, never from a request (G-12)</td><td>{badge("Yes", "ok")} public input 6 + FS transcript; mismatch rejected (G-11)</td></tr>
<tr><td><code>sessionNonce</code></td><td>Random field element per login</td><td>Wallet today; verifier-bound once G-5 is fixed</td><td>{badge("Yes", "ok")} SNARK input</td></tr>
<tr><td><code>P</code> pseudonym</td><td>Poseidon(ms, sessionNonce, domainHash): new every login</td><td>Wallet</td><td>{badge("Yes", "ok")}</td></tr>
<tr><td><code>Nf</code> nullifier</td><td>Poseidon(ms, domainHash) mod 2<sup>252</sup>: <b>same every login to one domain</b>, different across domains</td><td>Wallet</td><td>{badge("Yes", "ok")}</td></tr>
<tr><td><code>challenge</code>, <code>challengeId</code></td><td>32 random bytes mod the BLS12-381 scalar order, plus an id; single-use, 5-minute TTL</td><td>Verifier (<code>ChallengeManager</code>)</td><td>Sent and echoed. {badge("Not in any proof yet (G-5)", "warn")}</td></tr>
<tr><td><code>registryRoot</code></td><td>Root of the revoked-nullifier tree</td><td>Registry; verifier copies it into the challenge</td><td>{badge("Public", "info")}</td></tr>
<tr><td>Non-membership witness</td><td>lowNullifier, lowNullifierNextValue, lowNullifierNextIdx, siblings[20], pathIndices[20]</td><td>Registry (<code>POST /merkle/proof</code>)</td><td>{badge("Private input", "gray")}</td></tr>
<tr><td>Session token</td><td>JWT, 1 h, HS256 with <code>JWT_SECRET</code> (defaults to <code>dev-secret</code>, G-9). Payload defined in Stage 6</td><td>Verifier (<code>jwt-manager</code>), not called yet</td><td>Given to the wallet</td></tr>
</tbody></table>

<h3>Pseudonym vs. nullifier: what is linkable</h3>
<div class="grid2">
<table class="link-grid" style="margin:0"><thead><tr><th>Login</th><th>bank.example</th><th>shop.example</th></tr></thead><tbody>
<tr><td>Pseudonym P, login 1</td><td><span class="b info">P₁</span></td><td><span class="b info">P₃</span></td></tr>
<tr><td>Pseudonym P, login 2</td><td><span class="b info">P₂</span></td><td><span class="b info">P₄</span></td></tr>
<tr><td>Nullifier Nf, login 1</td><td><span class="b warn">Nf_bank</span></td><td><span class="b ok">Nf_shop</span></td></tr>
<tr><td>Nullifier Nf, login 2</td><td><span class="b warn">Nf_bank</span></td><td><span class="b ok">Nf_shop</span></td></tr>
</tbody></table>
<div class="card" style="font-size:8.9pt"><p style="margin-bottom:6px"><b>P</b> is fresh every login, so two logins can't be linked through it.</p>
<p style="margin-bottom:6px"><b>Nf</b> repeats <b>within one domain only</b>. A domain can recognise and ban a returning holder, but can't link them to another domain.</p>
<p>Revealed attributes are as linkable as their values.</p></div>
</div>
</section>

<section>
<h2><span class="n">2b</span> The circuit statement</h2>
<p class="lead"><code>circuits/halp-auth.circom</code>, <code>HalpAuth(20, 129)</code>, 19,879 constraints. The 8 public inputs, in this order
(also <code>PUBLIC_SIGNAL_ORDER</code> in <code>verifier-service/src/services/auth-checks.ts</code>):</p>
<div class="chips">
<span class="chip"><i>0</i>pseudonym</span><span class="chip"><i>1</i>nullifier</span><span class="chip"><i>2</i>commitmentX</span><span class="chip"><i>3</i>commitmentY</span>
<span class="chip"><i>4</i>registryRoot</span><span class="chip"><i>5</i>challenge</span><span class="chip new"><i>6</i>domainHash</span><span class="chip"><i>7</i>sessionNonce</span></div>
<p style="font-size:8.6pt;color:#64748b;margin-top:-4px">Since G-11, <code>domainHash</code> takes the old <code>bbsFingerprint</code> slot. The constraint count did not change.</p>
<div class="grid2">
<ol class="steps" style="margin:0">
<li><b>Pseudonym:</b> P = Poseidon(ms, sessionNonce, domainHash)</li>
<li><b>Nullifier:</b> Nf = low252bits(Poseidon(ms, domainHash))</li>
<li><b>Commitment:</b> C = ms·G_jub + r·H_jub with ms &lt; 2<sup>129</sup> (<code>Num2Bits(129)</code>; this range check also keeps Leg C sound)</li>
<li><b>Not revoked:</b> Nf is not in the indexed tree with root registryRoot (low &lt; Nf &lt; next + Merkle path)</li>
<li><b>Bound:</b> challenge, domainHash, sessionNonce are bound into the proof (dummy square constraints)</li>
</ol>
<div>
<div class="callout warn" style="margin-top:0"><b>The circuit cannot know which domain is right.</b> It only proves that P and Nf come from the <b>public</b> domainHash.
The verifier must compare that value with its own domain. <code>verifyLogin</code> does this (§5.2).</div>
<div class="callout info"><b>What "challenge" holds today:</b> <code>snarkChallenge(pkg)</code> = SHA256(Leg C transcript) mod p<sub>BN254</sub>, which ties the SNARK
to this session's Leg C. <code>verifyLogin</code> recomputes it. The verifier's own challenge is not used yet (G-5).</div>
</div></div>
<div class="fig">{fig_imt()}
<div class="cap"><b>Figure 3.</b> How non-membership works in an indexed Merkle tree. Each leaf stores a value and a pointer to the next-larger value,
so one Merkle path to the "low" leaf proves that nothing sits in the gap containing Nf.</div></div>

<section class="cont">
<h2><span class="n">3</span> One-time setup</h2>
<table><thead><tr><th style="width:18%">Step</th><th style="width:30%">Who</th><th style="width:22%">Generated</th><th>Where it ends up</th></tr></thead><tbody>
<tr><td><b>Circuit + Groth16 setup</b></td><td><code>circuits/build-circuit.sh</code> or <code>cd circuits &amp;&amp; npm run build</code> (compile → <code>trusted-setup.js</code> → <code>export-keys.js</code>; <code>setup:skip-ptau</code> reuses a ptau)</td><td>.r1cs, .wasm, _final.zkey, verification_key.json (Hermez ptau 2<sup>16</sup>)</td><td><code>circuits/build/</code> → wallet-sdk (all three), verifier-service (vk only)</td></tr>
<tr><td><b>Baby JubJub generators</b></td><td>fixed constants</td><td>G_jub = BASE8, H_jub</td><td><code>babyjub-noble.ts</code> and the circuit's <code>BASE_H</code> (must match)</td></tr>
<tr><td><b>Issuer DID</b></td><td>issuer <code>did-manager</code> + <code>key-manager</code></td><td><code>did:local:…</code> + key</td><td>in memory</td></tr>
<tr><td><b>Issuer BBS+ keys</b></td><td><code>BlindIssuance.issuerKeyGen()</code></td><td>BLS12-381 sk, pk ∈ G2</td><td>issuer service (Stage 5); verifiers must <b>pin</b> pk</td></tr>
<tr><td><b>Registry tree</b></td><td>registry boot (<code>IndexedMerkleTree.initialize</code>)</td><td>empty tree</td><td>in memory</td></tr>
<tr><td><b>Holder master secret</b></td><td>wallet, first use</td><td>ms</td><td>keytar, AES-256-GCM, key from a <b>constant string</b> (G-3)</td></tr>
</tbody></table>
<div class="callout bad"><b>Dev-only trusted setup.</b> The current zkey (2026-12-07, G-11) comes from a single-party phase-2 contribution: whoever ran it could forge proofs.
A deployment needs a multi-party phase 2.</div>
</section>
</section>

<section class="cont">
<h2><span class="n">4</span> Issuance: blind BBS+</h2>
<p class="lead">Code: <code>wallet-sdk/src/blind-issuance.ts</code> over <code>bbs-noble.ts</code>; exercised by <code>test/blind-issuance.test.ts</code> and
<code>e2e-halp.mjs</code>. Over HTTP, the request queue (<code>/credentials/request</code>, <code>/pending</code>, <code>/reject</code>, <code>/request-status/:id</code>) runs, and
<code>/credentials/approve</code> answers 501 until blind signing is wired in.</p>
<div class="fig">{fig_message_vector()}
<div class="cap"><b>Figure 4.</b> Message layout. It must be identical at signer, prover and verifier: scalar 0 is <code>ms</code>, scalars 1… are the credential attributes.</div></div>
<div class="fig">{fig_issuance()}
<div class="cap"><b>Figure 5.</b> Blind issuance. The issuer signs a commitment to <code>ms</code> without learning it; the wallet removes its blinding afterwards.</div></div>
<div class="grid2">
<table style="margin:0"><thead><tr><th>Hop</th><th>Payload</th><th>Issuer learns ms?</th></tr></thead><tbody>
<tr><td>wallet → issuer</td><td>C (G1, compressed hex), PoK (T, z₀, z₁), VC attributes</td><td>{badge("No", "ok")} hidden by s′</td></tr>
<tr><td>issuer → wallet</td><td>(A, e, s″), issuer pk ∈ G2</td><td>—</td></tr>
</tbody></table>
<div class="callout info" style="margin:0">There is <b>no Baby JubJub commitment at issuance</b>. It appears only at login, freshly blinded each time,
so nothing static from issuance is ever shown to a verifier.</div>
</div>
</section>

<section>
<h2><span class="n">5</span> Authentication: three legs, one challenge</h2>
<p class="lead">Code: <code>wallet-sdk/src/auth-orchestrator.ts</code> (Legs A + C and the shared challenge) plus the circuit (Leg B). End-to-end harness:
<code>wallet-sdk/e2e-halp.mjs</code>. Over HTTP, <code>POST /auth/challenge</code> runs; <code>/proof/verify/hybrid</code> and the wallet's <code>/authenticate</code> answer 501 until Stage 6.</p>
<div class="fig">{fig_legs()}
<div class="cap"><b>Figure 6.</b> The three legs. Two proof systems on different curves cannot share a witness directly, so Leg C proves that the
<code>ms</code> inside the BBS+ proof equals the <code>ms</code> inside the SNARK's commitment C_bj.</div></div>
<h3>5.1 The legs at a glance</h3>
<table><thead><tr><th style="width:14%">Leg</th><th style="width:15%">Curve</th><th style="width:25%">Code</th><th>Proves</th><th style="width:8%">Size</th></tr></thead><tbody>
<tr><td><b style="color:#4338ca">A · credential</b></td><td>BLS12-381</td><td><code>bbs-noble.proveHiddenCommit / proveHiddenFinish / verifyHidden</code></td><td>Holds an issuer signature (A, e, s) over [ms, attrs…]; reveals chosen attributes, <b>never index 0</b>; exposes sMs = ρ_ms + c·ms</td><td>656 B</td></tr>
<tr><td><b style="color:#c2410c">B · identity &amp; revocation</b></td><td>BN254 (Groth16)</td><td><code>circuits/halp-auth.circom</code> via snarkjs</td><td>The §2b circuit statement, against a <b>fresh</b> C_bj</td><td>1,383 B</td></tr>
<tr><td><b style="color:#15803d">C · cross-group link</b></td><td>BLS12-381 G1 + Baby JubJub</td><td><code>crossgroup-bounded.ts</code>, PARAMS_DEFAULT = {{t:128, λc:16, λs:105, R:8}}</td><td>The ms in Leg A equals the ms in C_bj, via an un-reduced integer response z = k + c_i·ms, range-checked</td><td>1,568 B</td></tr>
</tbody></table>
</section>

<section>
<h2><span class="n">5.2</span> Login flow</h2>
<div class="fig login">{fig_login()}
<div class="cap"><b>Figure 7.</b> One login, end to end. Verifier steps 1–3 and 6–7 have code (<code>proof-verification.ts</code>, <code>challenge-manager.ts</code>,
<code>auth-checks.ts</code>, <code>jwt-manager.ts</code>, <code>session-tracker.ts</code>), but only the step-1 IDS block checks run today. Steps 4–5 are still to be written (Stage 6).</div></div>
<div class="callout warn">The route must also call <code>ids.recordFailedProof</code> / <code>recordReplayAttempt</code> / <code>recordRequest</code>, or the IDS never fires.
<code>blindingFactorHex</code> (r) lives on the in-memory <code>AuthPackage</code> so the wallet can feed the SNARK; it <b>must be stripped</b> before sending (G-6).</div>
</section>

<section>
<h3 style="margin-top:0">Nonce sharing (audited 2026-12-07)</h3>
<p>A nonce is shared only between equations that answer the <b>same</b> challenge:</p>
<table><thead><tr><th>Shared nonce</th><th>Equations</th><th>Challenge</th><th>Shared response</th></tr></thead><tbody>
<tr><td><code>ρ_ms</code></td><td>Leg A relation R2 (C2) and Leg C link ① (T_link, on P_bls)</td><td><code>c</code></td><td>sMs (mod r)</td></tr>
<tr><td><code>k_ms,i</code></td><td>BLS half (T_bls,i) and Baby JubJub half (T_bj,i) of repetition i</td><td><code>c_i</code></td><td>z_ms,i (an integer, not reduced)</td></tr>
</tbody></table>
<div class="grid2">
<div class="card"><h4>Why this does not leak ms</h4><p>Every other nonce is used exactly once: eT, r2T, r3T, sT, one mT[i] per hidden attribute, ρ_t, and
the per-repetition k_ρ,i, k_τ,i. Each k_ms,i is fresh and uniform on [0, 2<sup>t+λc+λs</sup>), independent of ρ_ms and of other repetitions, so no public
difference such as sMs − z_ms,i or z_ms,i − z_ms,j reveals ms.</p></div>
<div class="card"><h4>No abort path, and a regression test</h4><p>z_ms,i &lt; 2<sup>249</sup> + 2<sup>144</sup> &lt; 2<sup>250</sup>, the verifier bound for every parameter set
<code>assertParams</code> accepts. <code>test/nonce-reuse-extraction.test.ts</code> runs 50 logins, tries every cross-challenge relation and must recover nothing;
its positive controls inject the reuse and must recover ms.</p></div>
</div>

<h3>5.3 What is transferred at login</h3>
<table><thead><tr><th>Item</th><th style="width:10%">Public?</th><th>Linkable across logins?</th></tr></thead><tbody>
<tr><td>Leg A proof (randomised A′, Ā, d, commitments, responses), revealed attribute scalars</td><td>yes</td><td>{badge("No", "ok")} re-randomised each time; revealed attributes are as linkable as their values</td></tr>
<tr><td>Leg C proof incl. C_bj, P_bls</td><td>yes</td><td>{badge("No", "ok")} fresh r, τ each login</td></tr>
<tr><td>Groth16 proof + 8 public signals</td><td>yes</td><td>P {badge("No", "ok")} · Nf {badge("Yes, within one domain only", "warn")} by design, for banning</td></tr>
</tbody></table>

<h3>5.4 Security notes from the Leg C audit (2026-11-24)</h3>
<div class="callout bad"><b>Leg C alone is not sound at the claimed level.</b> A prover can make <code>verifyCrossGroup</code> accept for different integers with probability ≈ 2<sup>−8</sup>.
The <b>whole system</b> stays sound because the circuit's <code>Num2Bits(129)</code> on <code>masterSecret</code> is the range proof the bounded technique needs.
<b>Do not relax that constraint</b> (G-7).</div>
<div class="callout warn"><code>H_jub</code> comes from circomlib's test vectors, not a reproducible hash-to-curve.</div>

<section class="cont">
<h2><span class="n">6</span> Revocation and banning</h2>
<div class="fig">{fig_revocation()}
<div class="cap"><b>Figure 8.</b> Three ways a nullifier gets into the revoked tree. <b>Today only admin revoke by nullifier and self-revoke work</b>: revoke by pseudonym needs the
session tracker and IDS auto-ban needs the counters, and both are filled only by the login route, which is not wired yet.</div></div>
<p style="font-size:8.6pt;color:#64748b">The comment on the registry's <code>/nullifiers/register</code> route still says it is called after successful authentication. That comment is stale.</p>
</section>
</section>

<section>
<h2><span class="n">7</span> Module map</h2>
<table><thead><tr><th style="width:25%">Concern</th><th style="width:38%">Module</th><th>Notes</th></tr></thead><tbody>
<tr><td>BBS+ (Leg A, blind signing)</td><td><code>wallet-sdk/src/bbs-noble.ts</code></td><td>hand-rolled on <code>@noble/curves</code></td></tr>
<tr><td>Issuance protocol</td><td><code>wallet-sdk/src/blind-issuance.ts</code></td><td></td></tr>
<tr><td>Leg C</td><td><code>wallet-sdk/src/crossgroup-bounded.ts</code></td><td><code>crossgroup-eq-bits.ts</code> is only the paper's baseline (<code>LEGC=bits</code>)</td></tr>
<tr><td>Legs A + C orchestration</td><td><code>wallet-sdk/src/auth-orchestrator.ts</code></td><td></td></tr>
<tr><td>Baby JubJub</td><td><code>wallet-sdk/src/babyjub-noble.ts</code></td><td></td></tr>
<tr><td>VC → BBS+ messages</td><td><code>wallet-sdk/src/bbs-proof-utils.ts</code></td><td><code>credentialToMessages</code></td></tr>
<tr><td>Poseidon / nullifier / domain</td><td><code>poseidon-hash.ts</code>, <code>nullifier-manager.ts</code></td><td>applies the mod 2<sup>252</sup> mask; <code>domainHash(domain)</code> is the one domain hash (not <code>hashString</code>, which leaves domains ≤ 31 bytes unhashed)</td></tr>
<tr><td>Master secret</td><td><code>wallet-sdk/src/master-secret-manager.ts</code></td><td></td></tr>
<tr><td>Groth16 verify (Leg B)</td><td><code>verifier-service/src/services/snark-verifier.ts</code></td><td>fails closed without a vk</td></tr>
<tr><td>Login checks</td><td><code>auth-orchestrator.ts</code> (<code>verifyLogin</code>, <code>PUBLIC_SIGNAL_ORDER</code>, <code>snarkChallenge</code>); <code>verifier-service/…/auth-checks.ts</code></td><td><code>expectedDomainHash()</code>, nonce replay guard, atomic root + nullifier check; re-exports the SDK's signal order</td></tr>
<tr><td>Challenges</td><td><code>verifier-service/src/services/challenge-manager.ts</code></td><td></td></tr>
<tr><td>Revocation tree</td><td><code>registry-service/src/services/indexed-merkle-tree.ts</code></td><td></td></tr>
</tbody></table>
<h3>Remaining duplication (deliberate, low risk)</h3>
<table><thead><tr><th style="width:16%">Item</th><th style="width:38%">Copies</th><th>Note</th></tr></thead><tbody>
<tr><td>Poseidon</td><td><code>poseidon-hash.ts</code>; inline circomlibjs in the registry tree, <code>e2e-halp.mjs</code>, benches</td><td>All circomlibjs, so they match the circuit. Domain hashing goes through <code>PoseidonHash.domainHash</code> everywhere; P/Nf are still inline in the e2e and benches</td></tr>
<tr><td>Circuit artifacts</td><td><code>circuits/build/</code>, <code>wallet-sdk/circuits/</code>, <code>verifier-service/circuits/</code> (vk only)</td><td>Byte-identical. e2e and benches read wasm + zkey from <code>circuits/build/</code>; <code>bench-verifier</code> and <code>bench-emit-csv</code> read the vk from verifier-service; <code>e2e-halp</code> from <code>circuits/build/</code></td></tr>
<tr><td>Challenge endpoint</td><td><code>POST /auth/challenge</code> and legacy <code>GET /auth/challenge</code></td><td>drop GET when the wallet is wired</td></tr>
</tbody></table>
</section>

<section>
<h2><span class="n">8</span> Open defects</h2>
<table><thead><tr><th class="sev">#</th><th style="width:25%">Where</th><th>Problem</th></tr></thead><tbody>
<tr><td><b>G-1</b><br>{badge("open", "bad")}</td><td><code>registry-service/src/routes/nullifier-check.ts</code></td><td><code>POST /nullifiers/register</code> is unauthenticated: anyone who has seen a nullifier (public in every login) can ban that user.</td></tr>
<tr><td><b>G-2</b><br>{badge("open", "bad")}</td><td><code>verifier-service/src/routes/revocation.ts</code></td><td><code>/admin/self-revoke</code> needs no proof of knowledge of ms; admin key defaults to <code>halp-admin-dev-key</code>.</td></tr>
<tr><td><b>G-3</b><br>{badge("open", "bad")}</td><td><code>master-secret-manager.ts</code></td><td>The ms encryption key is derived from a constant string, so encryption at rest gives no protection.</td></tr>
<tr><td><b>G-4</b><br>{badge("open", "warn")}</td><td>all services</td><td>All state (issuer keys, credentials, challenges, tree, sessions) is in memory; a restart invalidates issued credentials.</td></tr>
<tr><td><b>G-5</b><br>{badge("open", "bad")}</td><td><code>auth-orchestrator.ts</code> / <code>e2e-halp.mjs</code></td><td>The verifier's challenge is <b>not bound</b>: sessionNonce is wallet-chosen and the FS challenge has no verifier nonce. When wiring, hash the verifier's challenge into the transcript and use it as the SNARK challenge.
<i>Caution:</i> it is sampled mod the BLS12-381 order (≈ 2<sup>254.9</sup>) &gt; BN254 field (≈ 2<sup>253.6</sup>), so ~58% would wrap. Sample below p<sub>BN254</sub> or pass a hash reduced mod p<sub>BN254</sub>.</td></tr>
<tr><td><b>G-6</b><br>{badge("open", "warn")}</td><td><code>auth-orchestrator.ts</code></td><td><code>AuthPackage.blindingFactorHex</code> must not be serialised to the verifier.</td></tr>
<tr><td><b>G-7</b><br>{badge("open", "warn")}</td><td><code>crossgroup-bounded.ts</code> docstring</td><td>Claims 2<sup>−120</sup> standalone soundness; actual is 2<sup>−8</sup> (system soundness relies on the circuit's <code>Num2Bits(129)</code>).</td></tr>
<tr><td><b>G-8</b><br>{badge("open", "warn")}</td><td><code>challenge-manager.ts</code></td><td>If the registry is down, it uses a hard-coded placeholder root instead of failing.</td></tr>
<tr><td><b>G-9</b><br>{badge("open", "bad")}</td><td><code>jwt-manager.ts</code></td><td><code>JWT_SECRET</code> defaults to <code>dev-secret</code>: anyone can forge session tokens unless it is set.</td></tr>
<tr><td><b>G-10</b><br>{badge("open", "warn")}</td><td><code>bbs-noble.ts</code> / <code>crossgroup-bounded.ts</code></td><td>Prover commit state can be reused: calling <code>proveHiddenFinish</code> / <code>proveFinish</code> twice on one state with two different c leaks ms. <code>proveAuth</code> never does this. Stage 6 must not cache round-1 state across challenges; make the state single-use (e.g. zero the nonces after finish).</td></tr>
<tr><td><b>G-11</b><br>{badge("fixed", "ok")}</td><td><code>halp-auth.circom</code>, verifier</td><td><b>Was:</b> domainHash was a private input that no verifier checked. A banned holder picked d_fake, got a nullifier not in the tree and logged in (PoC: 3/3 forged logins accepted), and each d_fake was a fresh Sybil identity.
<b>Fix:</b> domainHash is public input 6; <code>verifyLogin</code> rejects if transcript or public domainHash ≠ Poseidon(own domain) and checks P, Nf, nonce, C_bj and the SNARK challenge against the package. Tests: <code>domainhash-forgery.test.mjs</code>, <code>domain-binding.test.ts</code>, 4 e2e rejection cases. Needs a new zkey. Only meaningful together with G-12.</td></tr>
<tr><td><b>G-12</b><br>{badge("fixed in code", "ok")}<br>{badge("HTTP: Stage 6", "warn")}</td><td>wallet UI/SDK, <code>auth-challenge.ts</code>, <code>challenge-manager.ts</code></td><td><b>Was:</b> the login domain was a free client-chosen string, never canonicalised. PoC: (S1) <code>evil.example</code> naming <code>bank.example</code> harvested the bank nullifier; (S2) with G-1 it banned the user at the bank; (S3) a banned user got fresh nullifiers with <code>BANK.example</code> / <code>bank.example.</code> / <code>bank.example:443</code>.
<b>Fix (option A):</b> one <code>canonicalizeDomain</code> everywhere; the wallet takes the domain from the verifier's https origin and refuses a mismatching challenge; the verifier requires <code>VERIFIER_DOMAIN</code>, issues challenges only for it, rejects others with 400. Tests: <code>domain-origin.test.mjs</code>, <code>domain.test.ts</code>.
<b>Still open:</b> <code>/authenticate</code> must call <code>loginDomain</code>; <code>/proof/verify/hybrid</code> must run the steps. Cross-device flows (no verifier-signed challenge, option B) are not supported.</td></tr>
</tbody></table>
<p style="font-size:8.6pt;color:#64748b">The Stack L defects (L-1 … L-7: broken anonymous requester, claims encrypted under a public key, lost blinding factor, fake "demo" proofs,
static C revealed, issuer key taken from the proof, replayable <code>/auth/verify</code>) were removed together with their code.</p>
</section>

<section class="cont">
<h2><span class="n">9</span> Running and checking</h2>
<pre>cd wallet-sdk &amp;&amp; npm install &amp;&amp; npm run build
npx tsc -p tsconfig.test.json &amp;&amp; for t in _tbuild/test/*.test.js; do node $t; done; rm -rf _tbuild
node test/domainhash-forgery.test.mjs   <span class="c"># G-11 regression: real registry tree + circuit, forged domains must fail</span>
node test/domain-origin.test.mjs        <span class="c"># G-12 regression: domain from the verifier origin / VERIFIER_DOMAIN</span>
node e2e-halp.mjs                       <span class="c"># Legs A+B+C + 11 rejection cases → bench-results.json</span>
node bench-pic.js                       <span class="c"># Leg C operating points → bench-pic.json (needed by the next two)</span>
node bench-verifier.mjs                 <span class="c"># verifier-side cost → bench-verifier-results.json</span>
node bench-emit-csv.mjs                 <span class="c"># eval_figures/data/*.csv (N_PIC_BITS=0 skips the slow bits baseline)</span>
node gen-paper-tables.mjs               <span class="c"># paper/halp-eval-tables.tex</span>
cd ../eval_figures &amp;&amp; python3 halp_eval_figures.py</pre>
<p>Services: <code>npm install &amp;&amp; npm run dev</code> in each of <code>registry-service</code>, <code>verifier-service</code>, <code>issuer-service</code>,
<code>wallet-service</code> (or <code>scripts/start-all-services.ps1</code>).</p>

<section class="cont">
<h2><span class="n">10</span> Remaining work (Stage 5/6)</h2>
<div class="grid3">
<div class="card accent" style="--c:#7c3aed"><h4 style="color:#7c3aed">Issuance (once per credential)</h4><p>
<b>wallet:</b> ms (128-bit, keytar) → holderCommit → {{C = h₀<sup>s′</sup>·h₁<sup>ms</sup>, PoK}}<br>
<b>issuer:</b> verify PoK, vet attributes, blindSign → {{A, e, s″}}, pk<br>
<b>wallet:</b> unblind → (A, e, s) over [ms, attrs], verify, store {{VC, sig, pk}}</p></div>
<div class="card accent" style="--c:#1d4ed8"><h4 style="color:#1d4ed8">Login (every session, per domain)</h4><p>
<b>wallet:</b> domain = loginDomain(verifierUrl, challenge)<br>
<b>verifier →</b> {{challengeId, challenge, VERIFIER_DOMAIN, root}}<br>
<b>registry →</b> non-membership witness<br>
<b>wallet:</b> proveAuth with the verifier challenge in the FS transcript; Groth16 on fresh C_bj → send (no r)<br>
<b>verifier:</b> consume challenge, fresh nonce, verifyLogin (pinned pk), groth16.verify, registry check → JWT</p></div>
<div class="card accent" style="--c:#b45309"><h4 style="color:#b45309">Revocation</h4><p>admin / IDS / <b>proven</b> self-ban → <b>authenticated</b> registry insert of Nf.</p></div>
</div>
<ol class="steps" style="margin-top:12px">
<li><b>Issuer</b> <code>/credentials/request</code> + <code>/approve</code>: accept <code>BlindCommitMsg</code>, return <code>PartialSigMsg</code>; the wallet keeps s′ until approval, then unblinds.</li>
<li><b>Wallet login:</b> move the Groth16 glue out of <code>e2e-halp.mjs</code> into an SDK module and wire it into <code>wallet-service /authenticate</code>. The request carries the <b>verifier URL</b>, not a domain; derive the domain with <code>loginDomain(verifierUrl, challenge)</code> and refuse on <code>DomainMismatchError</code> (G-12). The wallet-service makes the HTTPS call itself, so it sees the real host.</li>
<li><b>Verifier:</b> implement <code>/proof/verify/hybrid</code> (steps in <code>proof-verification.ts</code>) with a pinned issuer key and the verifier challenge bound (G-5). Require <code>cv.challenge.domain === verifierDomain()</code> and use <code>expectedDomainHash()</code> (G-12).</li>
<li><b>Registry + UIs:</b> feed the registry's real tree into the wallet's non-membership witness; update the wallet and verifier UIs.</li>
<li><b>Defects:</b> fix G-1 … G-10 (G-11 is fixed; G-12 is fixed in code and its HTTP wiring is items 2–3).</li>
</ol>
</section>
</section>
"""

doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>HALP — End-to-End System Overview</title>
<style>{CSS}</style></head><body>{body}</body></html>"""
open(OUT, "w").write(doc)
print("wrote", OUT)
