"""OAuth2 grant type implementing Keycloak JWT token exchange (RFC 8693)."""

import json
import logging

from django.contrib.auth import get_user_model
from oauthlib.oauth2.rfc6749 import errors, utils
from oauthlib.oauth2.rfc6749.grant_types.base import GrantTypeBase

from .keycloak_jwt import validate_keycloak_jwt

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# RFC 8693 — Token Exchange: Keycloak JWT → native GeoNode Bearer token
# ─────────────────────────────────────────────────────────────────────────────

TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange'
SUBJECT_TOKEN_TYPE_AT = 'urn:ietf:params:oauth:token-type:access_token'


class KeycloakTokenExchangeGrant(GrantTypeBase):
    """
    Accept a Keycloak-issued JWT as the subject_token,
    validate its signature against the realm JWKS and issue a
    native GeoNode Bearer token (oauth2_provider.AccessToken).

    Public clients (frontend / SPA):
        POST /o/token/
          grant_type         = urn:ietf:params:oauth:grant-type:token-exchange
          subject_token      = <keycloak_access_token>
          subject_token_type = urn:ietf:params:oauth:token-type:access_token
          client_id          = <public_client_id>      ← no secret
    """

    def validate_token_request(self, request):
        """Validate the client and ensure a subject_token was provided."""
        # Standard oauthlib pattern: distinguish confidential from public clients.
        # - Public: only verify that the client_id exists and is not confidential.
        if self.request_validator.client_authentication_required(request):
            if not self.request_validator.authenticate_client(request):
                raise errors.InvalidClientError(request=request)
        elif not self.request_validator.authenticate_client_id(request.client_id, request):
            raise errors.InvalidClientError(request=request)

        if not getattr(request, 'subject_token', None):
            raise errors.InvalidRequestError(description='Missing subject_token', request=request)

    def create_token_response(self, request, token_handler):
        """Validate the Keycloak JWT and return a native GeoNode token response."""
        try:
            self.validate_token_request(request)
            claims = validate_keycloak_jwt(request.subject_token)
        except errors.OAuth2Error as exc:
            log.debug('KeycloakTokenExchangeGrant OAuth2 error: %s', exc)
            return {}, exc.json, exc.status_code
        except ValueError as exc:
            err = errors.InvalidGrantError(description=str(exc), request=request)
            return {}, err.json, err.status_code

        username = claims.get('preferred_username') or claims.get('sub', '')
        User = get_user_model()
        try:
            user = User.objects.get(username=username, is_active=True)
        except User.DoesNotExist:
            err = errors.InvalidGrantError(
                description=f"User '{username}' does not exist in GeoNode",
                request=request,
            )
            return {}, err.json, err.status_code

        request.user = user
        request.scopes = set(utils.scope_to_list(request.scope) or ['read', 'write'])

        token = token_handler.create_token(request, refresh_token=True)
        for modifier in self._token_modifiers:
            token = modifier(token)
        self.request_validator.save_bearer_token(token, request)

        log.info('KeycloakTokenExchangeGrant: token issued for user=%r', username)
        return {}, json.dumps(token), 200
