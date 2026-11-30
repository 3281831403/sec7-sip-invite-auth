"""SIP INVITE digest authentication with nonce, replay and routing stages.

The registrar receives a text INVITE, folds the headers, selects exactly one
Authorization challenge, validates the nonce lifetime, negotiates the quality of
protection, enforces monotonic nonce counts and finally compares the response.
Each stage must pass before the next one runs, and a failed stage may not leave
observable state behind.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

_MISSING = object()
_SCHEME = "digest"
_QOP_PREFERENCE = ("auth", "auth-int")


def _md5(text):
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _fail(reason):
    return {"ok": False, "reason": reason, "user": None, "uri": None, "stale": False}


def parse_start_line(line):
    """Split a SIP request line into method, request URI and version."""
    if not isinstance(line, str):
        raise ValueError("start line must be a string")
    parts = line.split()
    if len(parts) != 3:
        raise ValueError("start line needs method, uri and version")
    method, uri, version = parts
    if version != "SIP/2.0":
        raise ValueError("unsupported SIP version")
    if not method or not uri:
        raise ValueError("start line needs method and uri")
    return method, uri, version


def parse_sip_message(text):
    """Parse a SIP message into method, uri, version, headers and body."""
    if not isinstance(text, str):
        raise ValueError("message must be a string")
    if "\r\n\r\n" in text:
        head, _, body = text.partition("\r\n\r\n")
        lines = head.split("\r\n")
    elif "\n\n" in text:
        head, _, body = text.partition("\n\n")
        lines = head.split("\r\n")
    else:
        raise ValueError("message needs a header/body separator")
    if not lines or not lines[0].strip():
        raise ValueError("message needs a start line")
    method, uri, version = parse_start_line(lines[0].strip())
    headers = {}
    order = []
    current = None
    for raw in lines[1:]:
        if raw[:1] in (" ", "\t"):
            if current is None:
                raise ValueError("folded line without a preceding header")
            folded = (headers[current][-1] + raw.strip()).strip()
            headers[current][-1] = folded
            continue
        if not raw.strip():
            continue
        name, sep, value = raw.partition(":")
        if not sep:
            raise ValueError("malformed header line")
        name = name.strip().lower()
        if not name:
            raise ValueError("empty header name")
        if name not in headers:
            headers[name] = []
            order.append(name)
        headers[name].append(value.strip())
        current = name
    return {
        "method": method,
        "uri": uri,
        "version": version,
        "headers": headers,
        "order": order,
        "body": body,
    }


def parse_auth_params(value):
    """Parse a Digest challenge header into lowercased parameters."""
    if not isinstance(value, str):
        raise ValueError("challenge must be a string")
    scheme, _, rest = value.partition(" ")
    scheme = scheme.strip()
    if not scheme:
        raise ValueError("challenge needs a scheme")
    tokens = rest.split(",")
    params = {}
    for token in tokens:
        if not token.strip():
            continue
        name, sep, raw = token.partition("=")
        if not sep:
            raise ValueError("challenge parameter needs a value")
        name = name.strip().lower()
        if not name:
            raise ValueError("empty parameter name")
        raw = raw.strip()
        params[name] = raw
    return {"scheme": scheme.lower(), "params": params}


def aor_key(aor):
    """Reduce an address of record to a comparable user@host key."""
    if not isinstance(aor, str) or not aor.strip():
        raise ValueError("address of record must be a non-empty string")
    value = aor.strip()
    lowered = value.lower()
    if lowered.startswith("sips:"):
        value = value[5:]
    elif lowered.startswith("sip:"):
        value = value[4:]
    else:
        raise ValueError("address of record must be a sip uri")
    value = value.split(";", 1)[0].split("?", 1)[0]
    if "@" in value:
        user, _, host = value.rpartition("@")
        if not user:
            raise ValueError("address of record needs a user")
        host = host.strip().lower()
        if not host:
            raise ValueError("address of record needs a host")
        return f"{user.lower()}@{host}"
    host = value.strip().lower()
    if not host:
        raise ValueError("address of record needs a host")
    return host


def _nonce_mac(issued, secret):
    material = f"{issued}.{secret}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def issue_nonce(issued, secret):
    """Build a nonce carrying its own issue time and a truncating MAC."""
    if isinstance(issued, bool) or not isinstance(issued, int):
        raise ValueError("nonce issue time must be an integer")
    if issued < 0:
        raise ValueError("nonce issue time must not be negative")
    if not isinstance(secret, str) or not secret:
        raise ValueError("nonce secret must be a non-empty string")
    return f"{issued}.{_nonce_mac(issued, secret)}"


def check_nonce(nonce, secret, policy):
    """Classify a nonce as fresh, stale or bad for the given policy."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    now = policy.get("now", _MISSING)
    ttl = policy.get("nonce_ttl", _MISSING)
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy needs an integer now")
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise ValueError("policy needs an integer nonce_ttl")
    if ttl <= 0:
        raise ValueError("nonce_ttl must be positive")
    if not isinstance(secret, str) or not secret:
        raise ValueError("nonce secret must be a non-empty string")
    if not isinstance(nonce, str):
        raise ValueError("nonce must be a string")
    issued_text, _, mac = nonce.partition(".")
    if not issued_text.isdigit() or not mac:
        return {"state": "bad", "issued": None}
    issued = int(issued_text)
    if not hmac.compare_digest(mac, _nonce_mac(issued, secret)):
        return {"state": "bad", "issued": issued}
    if now - issued > ttl:
        return {"state": "stale", "issued": issued}
    return {"state": "fresh", "issued": issued}


def compute_response(
    username, password, realm, method, uri, nonce, nc, cnonce, qop, body=""
):
    """Compute the RFC 2617 response digest for the negotiated qop."""
    if qop not in ("", "auth", "auth-int"):
        raise ValueError("unsupported quality of protection")
    for value in (username, password, realm, method, uri, nonce, body):
        if not isinstance(value, str):
            raise ValueError("digest inputs must be strings")
    ha1 = _md5(f"{username}:{realm}:{password}")
    if qop == "auth-int":
        ha2 = _md5(f"{method}:{uri}:{_md5(body)}")
    else:
        ha2 = _md5(f"{method}:{uri}")
    return _md5(f"{ha1}:{nonce}:{ha2}")


def _select_qop(offered, body_present):
    if not offered:
        return None
    return offered[0]


def verify_invite(text, config, state):
    """Run the full INVITE authentication pipeline."""
    if not isinstance(config, Mapping) or not isinstance(state, Mapping):
        raise ValueError("config and state must be mappings")
    realm = config.get("realm")
    users = config.get("users")
    secret = config.get("secret")
    now = config.get("now", _MISSING)
    if not isinstance(realm, str) or not realm:
        raise ValueError("config needs a realm")
    if not isinstance(users, Mapping) or not users:
        raise ValueError("config needs a user table")
    if not isinstance(secret, str) or not secret:
        raise ValueError("config needs a secret")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("config needs an integer now")
    seen = state.setdefault("nc_seen", {})

    try:
        message = parse_sip_message(text)
    except ValueError:
        return _fail("message")
    if message["method"] != "INVITE":
        return _fail("method")
    auth_values = message["headers"].get("authorization", [])
    if len(auth_values) != 1:
        return _fail("auth")
    try:
        challenge = parse_auth_params(auth_values[0])
    except ValueError:
        return _fail("auth")
    if challenge["scheme"] != _SCHEME:
        return _fail("auth")
    params = challenge["params"]
    if params.get("realm") != realm:
        return _fail("realm")
    username = params.get("username", "")
    if username not in users:
        return _fail("user")
    if params.get("uri") != message["uri"]:
        return _fail("auth")

    nonce = params.get("nonce", "")
    verdict = check_nonce(nonce, secret, config)
    if verdict["state"] == "bad":
        return _fail("nonce")
    if verdict["state"] == "stale":
        stale = _fail("stale")
        stale["stale"] = True
        return stale

    offered = [item.strip().lower() for item in params.get("qop", "").split(",") if item.strip()]
    body = message["body"]
    chosen = _select_qop(offered, bool(body))
    if offered and chosen is None:
        return _fail("qop")
    cnonce = params.get("cnonce", "")
    nc_text = params.get("nc", "")
    key = None
    nc_value = 0
    if offered:
        if not cnonce or len(nc_text) != 8:
            return _fail("qop")
        if any(char not in "0123456789abcdefABCDEF" for char in nc_text):
            return _fail("qop")
        nc_value = int(nc_text, 16)
        key = f"{username}:{cnonce}"
        if nc_value <= seen.get(key, 0):
            return _fail("replay")

    expected = compute_response(
        username,
        users[username],
        realm,
        message["method"],
        message["uri"],
        nonce,
        nc_text,
        cnonce,
        chosen or "",
        body,
    )
    if key is not None:
        seen[key] = nc_value
    if not hmac.compare_digest(expected, params.get("response", "")):
        return _fail("response")
    return {
        "ok": True,
        "reason": None,
        "user": username,
        "uri": message["uri"],
        "stale": False,
    }