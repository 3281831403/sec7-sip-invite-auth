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
import re
from collections.abc import Mapping

_MISSING = object()
_SCHEME = "digest"
_QOP_PREFERENCE = ("auth", "auth-int")
_HEAD_BODY_SEPARATOR = re.compile(r"\r?\n\r?\n")
_LINE_BREAK = re.compile(r"\r?\n")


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
    """Parse a SIP message into method, uri, version, headers and body.

    The four parts of the message are the start line, the header fields, the
    empty separator line and the body. Both CRLF and bare LF line endings are
    accepted and the parsed values do not depend on which one is used. Header
    names are case-insensitive and normalised to lower case, while repeated
    fields keep every value in arrival order. A continuation line beginning
    with a space or tab is folded into the preceding field with a single
    inserted space, so folded and unfolded messages parse to the same content.
    """
    if not isinstance(text, str):
        raise ValueError("message must be a string")
    separator = _HEAD_BODY_SEPARATOR.search(text)
    if separator is None:
        raise ValueError("message needs a header/body separator")
    head = text[: separator.start()]
    body = text[separator.end() :]
    lines = _LINE_BREAK.split(head)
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
            continuation = raw.strip()
            if continuation:
                headers[current][-1] = f"{headers[current][-1]} {continuation}"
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


def _split_outside_quotes(text):
    """Split on commas that are not enclosed in double quotes."""
    tokens = []
    buffer = []
    in_quotes = False
    for char in text:
        if char == '"':
            in_quotes = not in_quotes
            buffer.append(char)
        elif char == "," and not in_quotes:
            tokens.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    if in_quotes:
        raise ValueError("unterminated quoted string")
    tokens.append("".join(buffer))
    return tokens


def _unquote(raw):
    """Strip the surrounding double quotes from a parameter value."""
    if not raw.startswith('"'):
        return raw
    end = raw.find('"', 1)
    if end < 0:
        raise ValueError("unterminated quoted string")
    if raw[end + 1 :].strip():
        raise ValueError("trailing data after quoted value")
    return raw[1:end]


def parse_auth_params(value):
    """Parse a Digest challenge header into scheme and lowercased parameters.

    The scheme token comes first, followed by comma separated parameters. A
    comma inside double quotes is a literal character rather than a separator,
    quoted values are returned without their quotes, and an unterminated quote
    is illegal.
    """
    if not isinstance(value, str):
        raise ValueError("challenge must be a string")
    text = value.strip()
    if not text:
        raise ValueError("challenge needs a scheme")
    parts = text.split(None, 1)
    scheme = parts[0].strip()
    if not scheme or "," in scheme:
        raise ValueError("challenge needs a scheme")
    rest = parts[1] if len(parts) > 1 else ""
    params = {}
    for token in _split_outside_quotes(rest):
        if not token.strip():
            continue
        name, sep, raw = token.partition("=")
        if not sep:
            raise ValueError("challenge parameter needs a value")
        name = name.strip().lower()
        if not name:
            raise ValueError("empty parameter name")
        params[name] = _unquote(raw.strip())
    return {"scheme": scheme.lower(), "params": params}


def aor_key(aor):
    """Reduce an address of record to a comparable user@host key.

    The user part keeps its original case, the host is lowercased, and any
    semicolon parameters or query string are discarded.
    """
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
        return f"{user}@{host}"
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
    """Classify a nonce as fresh, stale or bad for the given policy.

    A bad checksum, a malformed shape or an issue time in the future makes the
    nonce invalid. Once its age reaches the configured lifetime it is stale;
    otherwise it is fresh.
    """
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
    issued_text, sep, mac = nonce.partition(".")
    if (
        not sep
        or not issued_text.isascii()
        or not issued_text.isdigit()
        or not mac
        or not mac.isascii()
    ):
        return {"state": "bad", "issued": None}
    issued = int(issued_text)
    if not hmac.compare_digest(mac, _nonce_mac(issued, secret)):
        return {"state": "bad", "issued": issued}
    if issued > now:
        return {"state": "bad", "issued": issued}
    if now - issued >= ttl:
        return {"state": "stale", "issued": issued}
    return {"state": "fresh", "issued": issued}


def compute_response(
    username, password, realm, method, uri, nonce, nc, cnonce, qop, body=""
):
    """Compute the RFC 2617 response digest for the negotiated qop.

    With a negotiated protection level the count and client random number are
    part of the digest string; without one the legacy three-part form is used.
    ``auth`` covers method and request URI while ``auth-int`` also folds in the
    MD5 of the message body.
    """
    if qop not in ("", "auth", "auth-int"):
        raise ValueError("unsupported quality of protection")
    for value in (username, password, realm, method, uri, nonce, body):
        if not isinstance(value, str):
            raise ValueError("digest inputs must be strings")
    if qop:
        for value in (nc, cnonce):
            if not isinstance(value, str):
                raise ValueError("digest inputs must be strings")
    ha1 = _md5(f"{username}:{realm}:{password}")
    if qop == "auth-int":
        ha2 = _md5(f"{method}:{uri}:{_md5(body)}")
    else:
        ha2 = _md5(f"{method}:{uri}")
    if qop:
        material = f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}"
    else:
        material = f"{ha1}:{nonce}:{ha2}"
    return _md5(material)


def _select_qop(offered, body_present):
    """Pick a protection level from the offered list.

    ``auth`` is preferred; ``auth-int`` is only usable when the message carries
    a body. An empty list means no protection level is negotiated.
    """
    if not offered:
        return None
    for level in _QOP_PREFERENCE:
        if level == "auth-int" and not body_present:
            continue
        if level in offered:
            return level
    return None


def _seen_counts(state):
    seen = state.get("nc_seen")
    return seen if isinstance(seen, Mapping) else {}


def _remember_count(state, key, value):
    seen = state.get("nc_seen")
    if isinstance(seen, dict):
        seen[key] = value
        return
    state["nc_seen"] = {
        **(dict(seen) if isinstance(seen, Mapping) else {}),
        key: value,
    }


def verify_invite(text, config, state):
    """Run the full INVITE authentication pipeline.

    The stages run in a fixed order and the first failure is returned. State is
    only written after every stage succeeds, so a rejected request never
    consumes a nonce count. Failure results carry no user or URI; a stale
    nonce additionally carries the dedicated ``stale`` marker.
    """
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

    # Stage 1: message parsing.
    try:
        message = parse_sip_message(text)
    except ValueError:
        return _fail("message")
    # Stage 2: method.
    if message["method"] != "INVITE":
        return _fail("method")
    # Stage 3: exactly one Authorization header.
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
    # Stage 4: realm.
    if params.get("realm") != realm:
        return _fail("realm")
    # Stage 5: user.
    username = params.get("username", "")
    if username not in users:
        return _fail("user")
    # Stage 6: request URI consistency.
    if params.get("uri") != message["uri"]:
        return _fail("auth")

    # Stage 7: nonce.
    nonce = params.get("nonce", "")
    verdict = check_nonce(nonce, secret, config)
    if verdict["state"] == "bad":
        return _fail("nonce")
    if verdict["state"] == "stale":
        stale = _fail("stale")
        stale["stale"] = True
        return stale

    # Stage 8: protection level and nonce count.
    offered = [
        item.strip().lower()
        for item in params.get("qop", "").split(",")
        if item.strip()
    ]
    body = message["body"]
    chosen = _select_qop(offered, bool(body))
    if offered and chosen is None:
        return _fail("qop")
    cnonce = params.get("cnonce", "")
    nc_text = params.get("nc", "")
    key = None
    nc_value = 0
    if chosen is not None:
        if not cnonce or len(nc_text) != 8:
            return _fail("qop")
        if any(char not in "0123456789abcdefABCDEF" for char in nc_text):
            return _fail("qop")
        nc_value = int(nc_text, 16)
        # Stage 9: replay protection for the user/cnonce combination.
        key = f"{username}:{cnonce}"
        if nc_value <= _seen_counts(state).get(key, 0):
            return _fail("replay")

    # Stage 10: response digest comparison.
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
    if not hmac.compare_digest(expected, params.get("response", "")):
        return _fail("response")
    # Only a fully successful pipeline consumes a nonce count.
    if key is not None:
        _remember_count(state, key, nc_value)
    return {
        "ok": True,
        "reason": None,
        "user": username,
        "uri": message["uri"],
        "stale": False,
    }
