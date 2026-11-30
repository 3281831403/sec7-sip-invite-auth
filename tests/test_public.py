"""Public smoke tests for INVITE digest authentication."""

from __future__ import annotations

from sipinvite import (
    aor_key,
    check_nonce,
    compute_response,
    issue_nonce,
    parse_sip_message,
    verify_invite,
)

NOW = 1000
TTL = 60
SECRET = "nonce-secret"
REALM = "example.com"
URI = "sip:bob@example.com"
PASSWORD = "s3cr3t"


def config(**overrides):
    value = {
        "realm": REALM,
        "users": {"alice": PASSWORD},
        "secret": SECRET,
        "now": NOW,
        "nonce_ttl": TTL,
    }
    value.update(overrides)
    return value


def build_invite(
    nonce,
    *,
    nc="00000001",
    qop="auth",
    body="",
    username="alice",
    password=PASSWORD,
    realm=REALM,
    uri=URI,
    cnonce="cnonce-1",
    response=None,
    method="INVITE",
    fold=False,
    newline="\r\n",
):
    if response is None:
        response = compute_response(
            username, password, realm, method, uri, nonce, nc, cnonce, qop, body
        )
    parts = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
    ]
    if qop:
        parts.append(f'qop="{qop}"')
        parts.append(f"nc={nc}")
        parts.append(f'cnonce="{cnonce}"')
    parts.append(f'response="{response}"')
    value = "Digest " + ", ".join(parts)
    if fold and newline == "\r\n":
        head, _, tail = value.partition(", ")
        auth_line = f"Authorization: {head},{newline} {tail}{newline}"
    else:
        auth_line = f"Authorization: {value}{newline}"
    return (
        f"{method} {uri} SIP/2.0{newline}"
        f"From: <sip:alice@example.com>;tag=1{newline}"
        f"To: <sip:bob@example.com>{newline}"
        f"{auth_line}"
        f"Content-Length: {len(body)}{newline}"
        f"{newline}"
        + body
    )


def test_folded_header_is_unfolded_with_a_single_space():
    text = build_invite(issue_nonce(NOW, SECRET), fold=True)
    message = parse_sip_message(text)

    assert message["headers"]["authorization"] == [
        'Digest username="alice", realm="example.com", nonce="'
        + issue_nonce(NOW, SECRET)
        + '", uri="sip:bob@example.com", qop="auth", nc=00000001, '
        'cnonce="cnonce-1", response="'
        + compute_response(
            "alice",
            PASSWORD,
            REALM,
            "INVITE",
            URI,
            issue_nonce(NOW, SECRET),
            "00000001",
            "cnonce-1",
            "auth",
            "",
        )
        + '"'
    ]


def test_lf_only_message_is_parsed():
    text = build_invite(issue_nonce(NOW, SECRET), newline="\n")
    message = parse_sip_message(text)

    assert message["method"] == "INVITE"
    assert message["uri"] == URI
    assert message["headers"]["content-length"] == ["0"]


def test_address_of_record_keeps_the_user_case():
    assert aor_key("sip:Alice@Example.COM;transport=tcp") == "Alice@example.com"
    assert aor_key("sips:bob@Example.com") == "bob@example.com"


def test_nonce_at_the_ttl_boundary_is_stale():
    policy = {"now": NOW, "nonce_ttl": TTL}

    assert check_nonce(issue_nonce(NOW - TTL, SECRET), SECRET, policy)["state"] == "stale"
    assert check_nonce(issue_nonce(NOW - TTL + 1, SECRET), SECRET, policy)["state"] == "fresh"


def test_valid_invite_is_accepted_and_returns_the_user():
    nonce = issue_nonce(NOW, SECRET)
    state = {}
    result = verify_invite(build_invite(nonce), config(), state)

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["user"] == "alice"
    assert result["uri"] == URI