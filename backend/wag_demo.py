"""WAG-Inspired Local Proof-of-Concept (RFC 7523 JWT-Bearer Workload Token Exchange).

DISCLAIMER:
    This module is an educational, WAG-inspired local simulation. It demonstrates
    the Workload Authorization Grant (WAG) pattern (platform-signed workload identity
    assertion exchanged via RFC 7523 `urn:ietf:params:oauth:grant-type:jwt-bearer`
    for a short-lived, per-agent, least-privilege access token).
    It is NOT an official Anthropic Claude Managed Agents / Claude Tag integration.
"""

from __future__ import annotations

import os
import time
import uuid
from functools import lru_cache
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from .auth import ALL_SCOPES, AuthenticationError, AuthorizationError, SCOPE_CREATE, SCOPE_READ, SCOPE_UPDATE, get_oauth_config, set_jwks_override

JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
WAG_PLATFORM_ISSUER = "urn:shopdesk:wag-platform-demo"
WAG_EXCHANGE_AUDIENCE = "urn:shopdesk:wag-exchange"
WAG_JWKS_URL = "internal://wag-demo-jwks"

# Simulated workload policy registry: maps each registered AI agent identity (`sub`)
# to its maximum allowed scopes (principle of least privilege).
WORKLOAD_POLICIES: dict[str, frozenset[str]] = {
    "agent:catalog-reader": frozenset({SCOPE_READ}),
    "agent:inventory-sync": frozenset({SCOPE_READ, SCOPE_CREATE, SCOPE_UPDATE}),
    "agent:catalog-admin": ALL_SCOPES,
}


@lru_cache(maxsize=1)
def _keys() -> dict[str, Any]:
    platform_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    exchange_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    exchange_jwk = RSAAlgorithm.to_jwk(exchange_priv.public_key(), as_dict=True)
    exchange_jwk["kid"] = "wag-demo-key-1"
    exchange_jwk["use"] = "sig"
    exchange_jwk["alg"] = "RS256"
    return {
        "platform_priv": platform_priv,
        "platform_pub": platform_priv.public_key(),
        "exchange_priv": exchange_priv,
        "exchange_jwks": {"keys": [exchange_jwk]},
    }


def register_wag_demo_jwks() -> None:
    """Register the WAG-inspired demo exchange public key in the shared JWKS cache."""
    if os.environ.get("ENABLE_WAG_DEMO", "1") == "1":
        set_jwks_override(_keys()["exchange_jwks"], jwks_url=WAG_JWKS_URL)


def issue_simulated_workload_assertion(
    agent_id: str,
    *,
    ttl_seconds: int = 60,
) -> str:
    """Simulate an agent platform issuing a short-lived signed workload assertion JWT."""
    if agent_id not in WORKLOAD_POLICIES:
        raise AuthorizationError(f"Unknown workload identity: {agent_id!r}")
    now = int(time.time())
    payload = {
        "iss": WAG_PLATFORM_ISSUER,
        "sub": agent_id,
        "aud": WAG_EXCHANGE_AUDIENCE,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, _keys()["platform_priv"], algorithm="RS256", headers={"kid": "wag-platform-1"})


def exchange_workload_assertion(
    grant_type: str,
    assertion: str,
    requested_scope: str | None = None,
) -> dict[str, Any]:
    """Validate an RFC 7523 jwt-bearer assertion and mint a short-lived scoped access token."""
    if grant_type != JWT_BEARER_GRANT_TYPE:
        raise AuthenticationError(f"Unsupported grant_type. Expected '{JWT_BEARER_GRANT_TYPE}'.")

    register_wag_demo_jwks()
    try:
        claims = jwt.decode(
            assertion,
            _keys()["platform_pub"],
            algorithms=["RS256"],
            audience=WAG_EXCHANGE_AUDIENCE,
            issuer=WAG_PLATFORM_ISSUER,
            options={"require": ["exp", "iss", "sub", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthenticationError(f"Invalid workload assertion: {exc}") from exc

    agent_id = str(claims["sub"])
    allowed = WORKLOAD_POLICIES.get(agent_id)
    if not allowed:
        raise AuthorizationError(f"Workload {agent_id!r} is not authorized for ShopDesk.")

    if requested_scope:
        requested = {s for s in requested_scope.split() if s}
        denied = requested - set(allowed)
        if denied:
            raise AuthorizationError(f"Requested scopes {sorted(denied)} exceed policy for {agent_id!r}.")
        effective = sorted(requested)
    else:
        effective = sorted(allowed)

    now = int(time.time())
    ttl = 120
    wag_issuer = os.environ.get("WAG_ISSUER", "urn:shopdesk:wag-demo")
    audiences = get_oauth_config()["audiences"]
    token_payload = {
        "iss": wag_issuer,
        "sub": agent_id,
        "aud": audiences[0] if audiences else "shopdesk-api",
        "azp": agent_id,
        "scope": " ".join(effective),
        "iat": now,
        "exp": now + ttl,
        "jti": str(uuid.uuid4()),
    }
    access_token = jwt.encode(
        token_payload,
        _keys()["exchange_priv"],
        algorithm="RS256",
        headers={"kid": "wag-demo-key-1"},
    )
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "scope": " ".join(effective),
        "agent_id": agent_id,
        "demo_notice": "WAG-inspired local PoC (RFC 7523 jwt-bearer simulation; not official Anthropic Claude WAG).",
    }
