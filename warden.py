#!/usr/bin/env python3
"""warden - an OIDC/JWT access gate.

Validate a bearer JWT the way an OIDC relying party must:

  * resolve the signing key from a JWKS by the token's `kid`
  * verify the RS256 signature against that key
  * enforce issuer, audience and expiry
  * accept ONLY the allowed algorithms (so `alg: none` and algorithm-confusion
    downgrades are refused)

A token is admitted only if all of these hold. Anything else is rejected with a
specific reason.

Usage:
    warden.py verify TOKEN --jwks JWKS.json --issuer ISS --audience AUD
"""
from __future__ import annotations

import argparse
import sys

import jwt
from jwt import PyJWKSet

ALLOWED_ALGS = ("RS256",)
REQUIRED_CLAIMS = ("exp", "iss", "aud", "sub")


class Rejected(Exception):
    """A token that failed validation, with a human-readable reason."""


def _signing_key(token: str, jwks_json: str):
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise Rejected(f"malformed token header: {exc}") from exc
    kid = header.get("kid")
    if not kid:
        raise Rejected("token header has no 'kid'")
    jwks = PyJWKSet.from_json(jwks_json)
    for key in jwks.keys:
        if key.key_id == kid:
            return key.key
    raise Rejected(f"no key in the JWKS matches kid {kid!r}")


def verify(token: str, jwks_json: str, issuer: str, audience: str,
           allowed_algs: tuple[str, ...] = ALLOWED_ALGS) -> dict:
    """Return the validated claims, or raise Rejected with the reason."""
    key = _signing_key(token, jwks_json)
    try:
        return jwt.decode(
            token, key,
            algorithms=list(allowed_algs),
            audience=audience,
            issuer=issuer,
            options={"require": list(REQUIRED_CLAIMS)},
        )
    except jwt.ExpiredSignatureError as exc:
        raise Rejected("token has expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise Rejected("wrong audience") from exc
    except jwt.InvalidIssuerError as exc:
        raise Rejected("wrong issuer") from exc
    except jwt.InvalidAlgorithmError as exc:
        raise Rejected("disallowed algorithm") from exc
    except jwt.InvalidSignatureError as exc:
        raise Rejected("bad signature") from exc
    except jwt.MissingRequiredClaimError as exc:
        raise Rejected(f"missing required claim: {exc}") from exc
    except jwt.InvalidTokenError as exc:
        raise Rejected(f"invalid token: {exc}") from exc


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["verify"])
    p.add_argument("token")
    p.add_argument("--jwks", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--audience", required=True)
    args = p.parse_args(argv[1:])
    with open(args.jwks, encoding="utf-8") as fh:
        jwks_json = fh.read()
    try:
        claims = verify(args.token, jwks_json, args.issuer, args.audience)
    except Rejected as r:
        print(f"REJECT: {r}")
        return 1
    print(f"ACCEPT: sub={claims.get('sub')} iss={claims.get('iss')} aud={claims.get('aud')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
