#!/usr/bin/env python3
"""Two-way proof for warden: a correctly-signed, in-date token for the right
issuer and audience is ACCEPTED, and every tampered / forged / downgraded
variant is REJECTED."""
import importlib.util
import json
import os
import sys
import time

import jwt
from jwt.algorithms import RSAAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("warden", os.path.join(HERE, "..", "warden.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

ISS = "https://idp.example/realms/corp"
AUD = "api://warden"
KID = "signing-key-1"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def privkey():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def jwks_for(key, kid=KID):
    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return json.dumps({"keys": [jwk]})


def mint(key, kid=KID, alg="RS256", **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "alice", "iat": now, "exp": now + 300}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}  # None => omit the claim
    return jwt.encode(claims, pem(key) if alg != "none" else None,
                      algorithm=alg, headers={"kid": kid})


def accepted(token, jwks):
    try:
        w.verify(token, jwks, ISS, AUD)
        return True, ""
    except w.Rejected as r:
        return False, str(r)


def main():
    idp = privkey()
    rogue = privkey()
    jwks = jwks_for(idp)

    ok, _ = accepted(mint(idp), jwks)
    check("valid token is accepted", ok)

    for name, tok in {
        "expired token": mint(idp, exp=int(time.time()) - 10),
        "wrong audience": mint(idp, aud="api://someone-else"),
        "wrong issuer": mint(idp, iss="https://evil.example"),
        "token signed by a rogue key": mint(rogue),
        "token with an unknown kid": mint(idp, kid="attacker-kid"),
        "missing 'sub' claim": mint(idp, sub=None),
    }.items():
        # drop a None claim so "missing sub" really omits it
        ok, reason = accepted(tok, jwks)
        check(f"{name} is rejected", not ok, f"(accepted!)")

    # alg=none downgrade (unsigned)
    none_tok = jwt.encode({"iss": ISS, "aud": AUD, "sub": "alice",
                           "exp": int(time.time()) + 300},
                          key=None, algorithm="none", headers={"kid": KID})
    ok, _ = accepted(none_tok, jwks)
    check("alg=none (unsigned) token is rejected", not ok)

    # tampered payload: keep header+sig, swap the claims segment
    good = mint(idp)
    h, _p, s = good.split(".")
    forged_payload = jwt.utils.base64url_encode(
        json.dumps({"iss": ISS, "aud": AUD, "sub": "attacker",
                    "exp": int(time.time()) + 300}).encode()).decode()
    tampered = f"{h}.{forged_payload}.{s}"
    ok, _ = accepted(tampered, jwks)
    check("tampered payload is rejected (signature no longer matches)", not ok)

    print()
    print("=" * 46)
    print(f" warden auth gate: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
