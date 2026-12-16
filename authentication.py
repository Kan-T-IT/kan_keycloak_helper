"""
DRF authentication backend that accepts Keycloak JWTs directly as Bearer
tokens, without requiring a prior token exchange step.

Simplified flow for the frontend:
  1. Log in through Keycloak (Authorization Code + PKCE)  → Keycloak JWT
  2. GET/POST /api/v2/...
       Authorization: Bearer <keycloak_jwt>          ← no intermediate step
"""

import logging

from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from .keycloak_jwt import validate_keycloak_jwt

log = logging.getLogger(__name__)


class KeycloakJWTAuthentication(BaseAuthentication):
    """
    Validate a Keycloak-issued JWT received in the
    ``Authorization: Bearer <token>`` header.

    If the token is valid and the user exists in GeoNode, authenticate the
    user directly without issuing or storing any additional token.

    If the header is absent or the token does not look like a Keycloak JWT,
    return None so other authentication backends can handle the request.
    """

    def authenticate(self, request):
        """Authenticate the request using a Keycloak JWT Bearer token."""
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        if not auth_header.lower().startswith('bearer '):
            return None

        token_str = auth_header[7:].strip()

        # Fast heuristic: JWTs have exactly 3 dot-separated segments.
        # Opaque GeoNode Bearer tokens (oauth2_provider) are not JWTs,
        # so let them pass through to the next backend.
        if token_str.count('.') != 2:
            return None

        try:
            claims = validate_keycloak_jwt(token_str)
        except ValueError as exc:
            log.warning('KeycloakJWTAuthentication: JWT rejected — %s', exc)
            raise AuthenticationFailed(str(exc))

        username = claims.get('preferred_username') or claims.get('sub', '')

        # get_user_model() must be imported here (inside the method),
        # not at module level, to avoid AppRegistryNotReady during startup.
        from django.contrib.auth import get_user_model

        User = get_user_model()

        try:
            user = User.objects.get(username=username, is_active=True)
        except User.DoesNotExist:
            raise AuthenticationFailed(f"User '{username}' does not exist or is inactive in GeoNode.")

        log.debug('KeycloakJWTAuthentication: authenticated user — %r', username)
        return (user, None)

    def authenticate_header(self, request):
        """Return the WWW-Authenticate header value for this backend."""
        return 'Bearer realm="keycloak"'
