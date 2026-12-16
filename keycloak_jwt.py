"""
Shared utilities for validating JWTs issued by Keycloak.

Used by:
  - KeycloakTokenExchangeGrant  (oauth2_grant_types.py)
  - KeycloakJWTAuthentication   (authentication.py)
"""

import json
import logging
import time

import requests as _http_requests
from django.conf import settings
from jwcrypto import jwk
from jwcrypto import jwt as _jwcrypto_jwt

log = logging.getLogger(__name__)

_JWKS_CACHE: dict = {}  # { jwks_url: (JWKSet, timestamp) }
_JWKS_CACHE_TTL = 300  # seconds


def get_keycloak_jwks() -> jwk.JWKSet:
    """Download (and cache) the JWKS for the configured Keycloak realm."""
    url = f'{settings.KEYCLOAK_SERVER}/realms/{settings.KEYCLOAK_REALM}/protocol/openid-connect/certs'
    cached = _JWKS_CACHE.get(url)
    if cached:
        keyset, ts = cached
        if time.time() - ts < _JWKS_CACHE_TTL:
            return keyset
    resp = _http_requests.get(url, timeout=10, verify=getattr(settings, 'KEYCLOAK_VERIFY_SSL', True))
    resp.raise_for_status()

    keyset = jwk.JWKSet.from_json(resp.text)
    _JWKS_CACHE[url] = (keyset, time.time())
    return keyset


def validate_keycloak_jwt(token_str: str) -> dict:
    """
    Validate the signature of a Keycloak JWT and check expiration and issuer.

    Returns:
        dict with the token claims if valid.

    Raises:
        ValueError with a descriptive message if the token is not valid.
    """
    try:
        tok = _jwcrypto_jwt.JWT(key=get_keycloak_jwks(), jwt=token_str)
        claims = json.loads(tok.claims)
        expected_client = getattr(settings, 'KEYCLOAK_GEONODE_CLIENT', None)
        if expected_client:
            azp = claims.get('azp')
            if azp:
                if azp != expected_client:
                    raise ValueError(f'Unexpected client (azp): {azp!r}')
            elif claims.get('aud') != expected_client:
                raise ValueError(f'Unexpected audience: {claims.get("aud")!r}')
    except Exception as exc:
        raise ValueError(f'Invalid JWT: {exc}') from exc

    if claims.get('exp', 0) < time.time():
        raise ValueError('JWT expired')

    expected_iss = getattr(settings, 'KEYCLOAK_GEONODE_URL', None)
    if expected_iss and claims.get('iss') != expected_iss:
        raise ValueError(f'Unexpected issuer: {claims.get("iss")!r}')

    return claims
