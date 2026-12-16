"""OIDC server extended with Keycloak token exchange support."""

from oauthlib.openid import Server as OIDCServer

from .oauth2_grant_types import TOKEN_EXCHANGE_GRANT, KeycloakTokenExchangeGrant


class KeycloakOIDCServer(OIDCServer):
    """
    OIDCServer extended with Keycloak Token Exchange support (RFC 8693).

    Adds the following grant type:
        urn:ietf:params:oauth:grant-type:token-exchange

    to the standard django-oauth-toolkit POST /o/token/ endpoint.
    """

    def __init__(
        self,
        request_validator,
        token_expires_in=None,
        token_generator=None,
        refresh_token_generator=None,
        *args,
        **kwargs,
    ):
        """Initialize the OIDC server and register the token exchange grant."""
        super().__init__(
            request_validator,
            token_expires_in,
            token_generator,
            refresh_token_generator,
            *args,
            **kwargs,
        )
        self.token_exchange_grant = KeycloakTokenExchangeGrant(request_validator)
        self._grant_types[TOKEN_EXCHANGE_GRANT] = self.token_exchange_grant
