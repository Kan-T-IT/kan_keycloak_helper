"""Custom account adapters for django-allauth.

These are used in order to extend the default authorization provided by
django-allauth.

"""

import logging
import sys

import jwt
import requests
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from allauth.socialaccount.providers.oauth2.views import OAuth2Error
from django.conf import settings
from geonode.groups.models import GroupProfile

sys.path.append(settings.PROJECT_ROOT)


from people.adapters import (
    GenericOpenIDConnectAdapter,
    LocalAccountAdapter,
    _respond_inactive_user,
    get_data_extractor,
    get_group_role_mapper,
    update_profile,
)

logger = logging.getLogger(__name__)


def _site_allows_signup(django_request):
    """Return whether public signup is allowed for the current request."""
    if getattr(settings, 'ACCOUNT_OPEN_SIGNUP', True) or getattr(settings, 'KEYCLOAK_AUTO_SIGNUP', True):
        result = True
    else:
        try:
            result = bool(django_request.session.get('account_verified_email'))
        except AttributeError:
            result = False
    return result


class CustomLocalAccountAdapter(LocalAccountAdapter):
    """Local account adapter that respects site and Keycloak signup settings."""

    def is_open_for_signup(self, request):
        """Return whether local signup is open."""
        return _site_allows_signup(request)


class SocialAccountAdapter(DefaultSocialAccountAdapter):
    """Social account adapter with GeoNode profile extraction support."""

    def is_open_for_signup(self, request, sociallogin):
        """Return whether social signup is open."""
        return _site_allows_signup(request)

    def populate_user(self, request, sociallogin, data):
        """This method is called when a new sociallogin is created"""
        user = super().populate_user(request, sociallogin, data)
        update_profile(sociallogin)
        return user

    def save_user(self, request, sociallogin, form=None):
        """Save a social user and extract profile keywords when available."""
        user = super().save_user(request, sociallogin, form=form)
        extractor = get_data_extractor(sociallogin.account.provider)
        try:
            keywords = extractor.extract_keywords(sociallogin.account.extra_data)
            for _kw in keywords:
                user.keywords.add(_kw)
        except (AttributeError, NotImplementedError):
            pass  # extractor doesn't define a method for extracting field
        if settings.ACCOUNT_APPROVAL_REQUIRED:
            user.is_active = False
            user.save()
        return user

    def respond_user_inactive(self, request, user):
        """Return the standard response for an inactive user."""
        return _respond_inactive_user(user)


class CustomOpenIDConnectAdapter(GenericOpenIDConnectAdapter, SocialAccountAdapter):
    """OpenID Connect adapter with Keycloak login and group synchronization."""

    def is_open_for_signup(self, request, sociallogin=None):
        """Return whether OpenID Connect signup is open."""
        return _site_allows_signup(request)

    def complete_login(self, request, app, token, response, **kwargs):
        """Complete the login flow and store Keycloak tokens in the session."""
        extra_data = {}
        if self.profile_url:
            try:
                headers = {'Authorization': f'Bearer {token.token}'}
                resp = requests.get(self.profile_url, headers=headers)
                profile_data = resp.json()
                extra_data.update(profile_data)
            except Exception:
                logger.exception(OAuth2Error('Invalid profile_url, falling back to id_token checks...'))
        if 'id_token' in response:
            try:
                extra_data_id_token = jwt.decode(
                    response['id_token'],
                    # Since the token was received by direct communication
                    # protected by TLS between this library and Google, we
                    # are allowed to skip checking the token signature
                    # according to the OpenID Connect Core 1.0
                    # specification.
                    # https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
                    options={
                        'verify_signature': False,
                        'verify_iss': True,
                        'verify_aud': True,
                        'verify_exp': True,
                    },
                    issuer=self.id_token_issuer,
                    audience=app.client_id,
                )
                extra_data.update(extra_data_id_token)
                # Store the tokens in the session
                request.session['kc_access_token'] = response.get('access_token')
                request.session['kc_refresh_token'] = response.get('refresh_token')
            except jwt.PyJWTError as e:
                raise OAuth2Error('Invalid id_token') from e
        login = self.get_provider().sociallogin_from_response(request, extra_data)
        return login

    def save_user(self, request, sociallogin, form=None):
        """Save the user and synchronize Keycloak groups and roles."""
        user = super(SocialAccountAdapter, self).save_user(request, sociallogin, form=form)
        extractor = get_data_extractor(sociallogin.account.provider)
        group_role_mapper = get_group_role_mapper(sociallogin.account.provider)
        try:
            groups = extractor.extract_groups(sociallogin.account.extra_data) or extractor.extract_roles(
                sociallogin.account.extra_data
            )

            # check here if user is member already of other groups and remove it form the ones that are not declared here...
            for groupprofile in user.group_list_all():
                groupprofile.leave(user)
            for group_role_name in groups:
                group_name, role_name = group_role_mapper.parse_group_and_role(group_role_name)
                groupprofile = GroupProfile.objects.filter(slug=group_name).first()
                if groupprofile:
                    groupprofile.join(user)
                    if group_role_mapper.is_manager(role_name):
                        groupprofile.promote(user)
        except (AttributeError, NotImplementedError):
            pass  # extractor doesn't define a method for extracting field
        return user
