> **Moved.** This guard is now `warden` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# warden

**An OIDC/JWT access gate that proves — in CI — it admits a valid token and rejects every forged one.**

Most "we validate the JWT" bugs are not that the valid token fails — it's that a
*bad* token quietly passes: an expired one, one for a different audience, one
signed by the wrong key, or the classic `alg: none` downgrade. `warden`
validates a bearer token the way an OIDC relying party must, and proves both
directions on every push.

```
valid token (right key, iss, aud, in date) ─► ACCEPT
expired / wrong-aud / wrong-iss             ─► REJECT
signed by a rogue key / unknown kid         ─► REJECT
tampered payload                            ─► REJECT
alg: none (unsigned)                        ─► REJECT
missing required claim                      ─► REJECT
```

## What it enforces

[`warden.py`](warden.py), for every token:

1. **Key resolution by `kid`** — the signing key is looked up in the JWKS by the
   token's key id; an unknown `kid` is refused (no silently trusting the token's
   own key material).
2. **Signature** — RS256 verified against the resolved public key.
3. **Issuer & audience** — must match exactly.
4. **Expiry and required claims** — `exp`, `iss`, `aud`, `sub` must be present
   and valid.
5. **Algorithm allowlist** — only `RS256` is accepted, so `alg: none` and
   algorithm-confusion downgrades are rejected outright.

The signing and verification are done by the real
[`PyJWT`](https://pyjwt.readthedocs.io/) + `cryptography` libraries; the test
mints each token (valid and malicious) with a freshly generated RSA key, so
nothing is hard-coded or stale.

## Run it

Requires Docker.

```bash
bash tests/run_auth.sh
```

Or use it directly as a gate:

```bash
pip install -r requirements.txt
python3 warden.py verify "$TOKEN" --jwks jwks.json \
  --issuer https://idp.example/realms/corp --audience api://warden
# -> ACCEPT: sub=alice ...   (exit 0)
# -> REJECT: wrong audience  (exit 1)
```

Expected tail of the test:

```
 warden auth gate: 9 passed, 0 failed
```

## Layout

```
warden.py               the validator: resolve key by kid, verify sig, enforce iss/aud/exp/alg
tests/test_warden.py    the two-way proof (valid accepted; 8 forged variants rejected)
tests/run_auth.sh       runs it in a pinned Python image
.github/workflows/      CI: the auth-gate proof + shellcheck
```

## Limits (what this does and does not prove)

- **It validates tokens; it is not a full OIDC client.** The authorization-code
  flow, PKCE, state/nonce, token exchange and the `/.well-known` discovery +
  live JWKS rotation are the surrounding protocol and are out of scope. warden
  is the part a resource server actually runs on each request: trust this token
  or not.
- **JWKS is read from a file here.** In production the key set is fetched from
  the IdP's JWKS URI and cached with rotation; this repo proves the validation
  logic, not the fetch/cache layer.
- **It covers JWT-based SSO (OIDC), not SAML.** The equivalent SAML assertion
  checks (XML signature, `NotOnOrAfter`, `Audience`, `Destination`, replay) are
  the same ideas over a different wire format and are not implemented here.
- **Authorization is a separate step.** warden establishes *who* the caller is
  and that the token is trustworthy; mapping `sub`/scopes/roles to *what* they
  may do is policy the application still owns.

## License

MIT — see [LICENSE](LICENSE).
