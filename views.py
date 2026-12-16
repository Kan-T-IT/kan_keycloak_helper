"""Views for Keycloak token exchange, logout, and the GeoServer proxy."""

import json
import logging
from datetime import timedelta
from posixpath import normpath
from urllib.parse import unquote, urlsplit

import requests
from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth import logout as auth_logout
from django.core.cache import caches
from django.db import transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from geonode.base.auth import get_or_create_token
from geonode.geoserver.helpers import ogc_server_settings
from geonode.proxy.views import proxy as gs_proxy
from geonode.utils import get_headers

from oauth2_provider.models import RefreshToken as OAuthRefreshToken
from oauthlib.common import generate_token as oauthlib_generate_token

from .keycloak_jwt import validate_keycloak_jwt

logger = logging.getLogger(__name__)


def logout_view(request):
    """View that ensures the user is also logged out of Keycloak."""

    if request.user.is_authenticated:
        accounts = SocialAccount.objects.filter(user=request.user, provider__iexact='keycloak')
        if accounts.exists():
            access_token = request.session.get('kc_access_token', '')
            refresh_token = request.session.get('kc_refresh_token', '')

            logout_request_data = {
                'client_id': settings.KEYCLOAK_GEONODE_CLIENT,
                'refresh_token': refresh_token,
                'client_secret': settings.KEYCLOAK_GEONODE_SECRET,
            }

            headers = {
                'Authorization': 'Bearer ' + access_token,
                'Content-Type': 'application/x-www-form-urlencoded',
            }

            try:
                requests.post(
                    settings.KEYCLOAK_LOGOUT_URL,
                    data=logout_request_data,
                    headers=headers,
                )
            except Exception as e:
                logger.error(f'Keycloak logout error: {str(e)}')

        auth_logout(request)
    return redirect('/')


@csrf_exempt
def keycloak_geoserver_proxy(request, downstream_path):
    """Proxy GeoServer requests using the Keycloak-authenticated request context."""
    if not getattr(settings, 'ENABLE_GEOSERVER_PROXY', True):
        return JsonResponse({'error': 'not_found'}, status=404)

    if request.method not in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'):
        return HttpResponse(status=405)

    downstream_path = normpath(downstream_path).lstrip('/')
    if '..' in downstream_path:
        return HttpResponse(status=400)

    gs_location = ogc_server_settings.LOCATION.rstrip('/')
    raw_url = f'{gs_location}/{downstream_path}'

    if request.META.get('QUERY_STRING'):
        raw_url = f'{raw_url}?{request.META["QUERY_STRING"]}'

    url = urlsplit(raw_url)
    allowed_hosts = [urlsplit(ogc_server_settings.public_url).hostname]

    headers, access_token = get_headers(request, url, unquote(raw_url), allowed_hosts=allowed_hosts)

    return gs_proxy(
        request,
        url=raw_url,
        headers=headers,
        access_token=access_token,
        allowed_hosts=allowed_hosts,
        timeout=ogc_server_settings.TIMEOUT,
    )


def _rate_check(request, grant_type):
    """Apply rate limiting using the window and limit for the given grant type."""
    _client_ip = request.META.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip() or request.META.get(
        'REMOTE_ADDR', '0.0.0.0'
    )
    _cache = caches['memcached'] if 'memcached' in caches else caches['default']

    if grant_type == 'refresh_token':
        _rate_window = int(getattr(settings, 'KEYCLOAK_REFRESH_RATE_WINDOW', 60))
        _rate_limit = int(getattr(settings, 'KEYCLOAK_REFRESH_RATE_LIMIT', 30))
        _rate_key = f'kc_refresh_rate:{_client_ip}'
    else:
        _rate_window = int(getattr(settings, 'KEYCLOAK_TOKEN_RATE_WINDOW', 60))
        _rate_limit = int(getattr(settings, 'KEYCLOAK_TOKEN_RATE_LIMIT', 5))
        _rate_key = f'kc_token_rate:{_client_ip}'

    try:
        _count = _cache.incr(_rate_key)
    except ValueError:
        _cache.add(_rate_key, 1, _rate_window)
        _count = 1

    if _count > _rate_limit:
        return JsonResponse(
            {'error': 'rate_limit_exceeded', 'error_description': f'Too many requests. Try again in {_rate_window}s.'},
            status=429,
        )
    return None


@csrf_exempt
def keycloak_token_view(request):
    """
    Endpoint to obtain or refresh a native GeoNode token.

    Login (password grant):
        POST /kc/token
        Content-Type: application/json

        {
            "grant_type": "password",
            "username": "<keycloak_user>",
            "password": "<keycloak_password>",
            "client_id": "<kc_client_id>",
            "client_secret": "<kc_client_secret>"
        }

    Refresh:
        POST /kc/token
        Content-Type: application/json

        {
            "grant_type": "refresh_token",
            "refresh_token": "<refresh_token>"
        }

    Response (both):
        {
            "access_token": "<geonode_token>",
            "expires_in": 36000,
            "token_type": "Bearer",
            "scope": "read write",
            "refresh_token": "<refresh_token>"
        }
    """

    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed'}, status=405)

    if not getattr(settings, 'ENABLE_KEYCLOAK_TOKEN_ENDPOINT', True):
        return JsonResponse({'error': 'not_found'}, status=404)

    try:
        body = json.loads(request.body.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse({'error': 'invalid_request', 'error_description': 'Body must be valid JSON'}, status=400)

    grant_type = body.get('grant_type', '')

    # ── Rate limiting (differentiated by grant_type) ──
    _rate_resp = _rate_check(request, grant_type)
    if _rate_resp is not None:
        return _rate_resp

    # ── Password grant (initial login) ──
    if grant_type == 'password':
        username = body.get('username')
        password = body.get('password')
        if not username or not password:
            return JsonResponse(
                {'error': 'invalid_request', 'error_description': 'username and password are required'}, status=400
            )

        client_id = body.get('client_id', getattr(settings, 'KEYCLOAK_GEONODE_CLIENT', ''))
        client_secret = body.get('client_secret', getattr(settings, 'KEYCLOAK_GEONODE_SECRET', ''))

        kc_token_url = f'{settings.KEYCLOAK_SERVER}/realms/{settings.KEYCLOAK_REALM}/protocol/openid-connect/token'
        try:
            kc_resp = requests.post(
                kc_token_url,
                data={
                    'grant_type': 'password',
                    'client_id': client_id,
                    'client_secret': client_secret,
                    'username': username,
                    'password': password,
                    'scope': 'openid profile email',
                },
                timeout=15,
                verify=getattr(settings, 'KEYCLOAK_VERIFY_SSL', True),
            )
        except requests.RequestException as e:
            return JsonResponse({'error': 'keycloak_unreachable', 'error_description': str(e)}, status=502)

        if kc_resp.status_code != 200:
            try:
                kc_error = kc_resp.json()
            except Exception:
                kc_error = {'error': 'keycloak_error', 'error_description': kc_resp.text[:300]}
            return JsonResponse(kc_error, status=kc_resp.status_code)

        kc_data = kc_resp.json()
        keycloak_jwt = kc_data.get('access_token')
        if not keycloak_jwt:
            return JsonResponse(
                {'error': 'invalid_response', 'error_description': 'Keycloak did not return an access_token'},
                status=502,
            )

        # ── Validate JWT against Keycloak ──
        try:
            claims = validate_keycloak_jwt(keycloak_jwt)
        except ValueError as e:
            return JsonResponse({'error': 'invalid_grant', 'error_description': str(e)}, status=401)

        # ── Look up user in GeoNode ──
        username = claims.get('preferred_username') or claims.get('sub', '')
        User = get_user_model()
        try:
            user = User.objects.get(username=username, is_active=True)
        except User.DoesNotExist:
            return JsonResponse(
                {'error': 'invalid_grant', 'error_description': f"User '{username}' does not exist in GeoNode"},
                status=401,
            )

        # ── Create/retrieve native GeoNode token ──
        gn_token = get_or_create_token(user)
        if not gn_token:
            return JsonResponse(
                {'error': 'server_error', 'error_description': 'Could not create GeoNode token for user'},
                status=500,
            )

        # ── Create a real RefreshToken linked to the AccessToken ──
        # If the access_token already had an active refresh_token, revoke it first
        OAuthRefreshToken.objects.filter(access_token=gn_token, revoked__isnull=True).update(
            revoked=timezone.now(), access_token=None
        )

        if not gn_token.application:
            return JsonResponse(
                {'error': 'server_error', 'error_description': 'Access token has no associated application'},
                status=500,
            )

        refresh_token = OAuthRefreshToken.objects.create(
            user=user,
            token=oauthlib_generate_token(),
            application=gn_token.application,
            access_token=gn_token,
        )

        _ttl = getattr(settings, 'ACCESS_TOKEN_EXPIRE_SECONDS', 36000)
        return JsonResponse(
            {
                'access_token': gn_token.token,
                'expires_in': _ttl,
                'token_type': 'Bearer',
                'scope': 'read write',
                'refresh_token': refresh_token.token,
            }
        )

    # ── Refresh token grant ──
    elif grant_type == 'refresh_token':
        refresh_token_str = body.get('refresh_token')
        if not refresh_token_str:
            return JsonResponse(
                {'error': 'invalid_request', 'error_description': 'refresh_token is required'},
                status=400,
            )

        try:
            rt = OAuthRefreshToken.objects.select_related('user', 'application').get(
                token=refresh_token_str, revoked__isnull=True
            )
        except OAuthRefreshToken.DoesNotExist:
            return JsonResponse(
                {'error': 'invalid_grant', 'error_description': 'Invalid or revoked refresh token'},
                status=400,
            )

        user = rt.user
        if not user.is_active:
            return JsonResponse(
                {'error': 'invalid_grant', 'error_description': 'User is inactive'},
                status=401,
            )

        # Atomic rotation: revoke only the RefreshToken, without deleting the AccessToken
        _ttl = getattr(settings, 'ACCESS_TOKEN_EXPIRE_SECONDS', 36000)

        try:
            with transaction.atomic():
                rt = OAuthRefreshToken.objects.select_for_update().get(pk=rt.pk, revoked__isnull=True)
                access_token = rt.access_token
                rt.access_token = None
                rt.revoked = timezone.now()
                rt.save(update_fields=['access_token', 'revoked'])
        except OAuthRefreshToken.DoesNotExist:
            return JsonResponse(
                {'error': 'invalid_grant', 'error_description': 'Refresh token already used'},
                status=400,
            )

        if access_token is not None:
            access_token.expires = timezone.now() + timedelta(seconds=_ttl)
            access_token.save(update_fields=['expires'])
        else:
            access_token = get_or_create_token(user)

        if not access_token:
            return JsonResponse(
                {'error': 'server_error', 'error_description': 'Could not create GeoNode token for user'},
                status=500,
            )

        new_rt = OAuthRefreshToken.objects.create(
            user=user,
            token=oauthlib_generate_token(),
            application=access_token.application,
            access_token=access_token,
        )

        return JsonResponse(
            {
                'access_token': access_token.token,
                'expires_in': _ttl,
                'token_type': 'Bearer',
                'scope': 'read write',
                'refresh_token': new_rt.token,
            }
        )

    else:
        return JsonResponse(
            {
                'error': 'unsupported_grant_type',
                'error_description': (
                    f"grant_type '{grant_type}' is not supported. Use 'password' or 'refresh_token'."
                ),
            },
            status=400,
        )


def debug_session_view(request):
    """Return the Keycloak tokens stored in the current session."""
    return JsonResponse(
        {
            'kc_access_token': request.session.get('kc_access_token'),
            'kc_refresh_token': request.session.get('kc_refresh_token'),
        }
    )
