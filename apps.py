"""This file is used to configure the app."""

import time  # noqa

from django.apps import AppConfig


class KanKeycloakHelper(AppConfig):
    """This class is used to configure the app."""

    name = 'geonode.modules.kan_keycloak_helper'

    def ready(self):
        """Apply the Keycloak authentication patches during app startup."""
        try:
            from django.conf import settings

            if not getattr(settings, 'INCLUDE_KEYCLOAK_INTEGRATION', False):
                return

            if not getattr(settings, 'ENABLE_KEYCLOAK_TOKEN_ENDPOINT', True):
                return

            from geonode import utils as geonode_utils
            from geonode.base import auth as geonode_auth

            from .keycloak_jwt import validate_keycloak_jwt

            _original = geonode_auth.get_token_from_auth_header

            def _patched(auth_header, create_if_not_exists=False):
                """Patched version of get_token_from_auth_header to handle Keycloak JWT."""

                result = _original(auth_header, create_if_not_exists=create_if_not_exists)
                if not getattr(settings, 'ENABLE_KEYCLOAK_DIRECT_JWT', False):
                    return result
                if isinstance(result, str) and result.count('.') == 2:
                    if not geonode_auth.get_token_object(result):
                        try:
                            claims = validate_keycloak_jwt(result)
                            username = claims.get('preferred_username') or claims.get('sub', '')
                            from django.contrib.auth import get_user_model

                            User = get_user_model()
                            user = User.objects.get(username=username, is_active=True)
                            gn_token = geonode_auth.get_or_create_token(user)
                            if gn_token:
                                return gn_token.token
                        except Exception:
                            pass
                return result

            geonode_utils.get_token_from_auth_header = _patched
            geonode_auth.get_token_from_auth_header = _patched
        except Exception:
            pass
