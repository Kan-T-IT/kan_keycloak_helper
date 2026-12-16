"""Django management command to synchronize specific Keycloak users into Django with groups and permissions defined in a list.
This allows initializing users from Keycloak in GeoNode without requiring them to log in first.

Example usage:

    python manage.py setup_keycloak_users --realm Development --server-url http://keycloak.example.com --username admin --password admin

"""

import requests
from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand, CommandError

# These groups are added by default to those specified in the JSON file
DEFAULT_GROUPS = getattr(settings, 'KAN_KEYCLOAK_SETUP_DEFAULT_GROUPS', ['registered-members', 'anonymous'])

USERS_TO_UPDATE = getattr(settings, 'KAN_KEYCLOAK_SETUP_USERS_TO_UPDATE', [])

SOCIALACCOUNT_PROVIDER = 'geonode_openid_connect'
OVERRIDE_EXISTING = False


class Command(BaseCommand):
    """Synchronize selected Keycloak users, groups, and permissions into GeoNode."""

    help = 'Synchronize specific Keycloak users into Django with groups and permissions (requests)'

    def add_arguments(self, parser):
        """Register command-line arguments."""
        parser.add_argument('--realm', type=str, required=True, help='Name of the Keycloak realm')
        parser.add_argument(
            '--server-url',
            type=str,
            required=True,
            help='Keycloak server URL (e.g. https://keycloak.example.com/auth/)',
        )
        parser.add_argument(
            '--username',
            type=str,
            required=True,
            help='Keycloak administrator username',
        )
        parser.add_argument(
            '--password',
            type=str,
            required=True,
            help='Keycloak administrator password',
        )
        parser.add_argument(
            '--client-id',
            type=str,
            default='admin-cli',
            help='Administration client ID (default: admin-cli)',
        )

    def handle(self, *args, **options):
        """Execute the user synchronization."""
        User = get_user_model()

        # Validate groups before processing users
        all_groups = set()
        for entry in USERS_TO_UPDATE:
            all_groups.update(entry.get('groups', []))

        existing_groups = set(Group.objects.values_list('name', flat=True))
        missing_groups = all_groups - existing_groups

        if missing_groups:
            raise CommandError(
                f'Warning: The following groups defined in USERS_TO_UPDATE are missing: {", ".join(missing_groups)}. '
                'Create them before running this command.'
            )

        # Obtain an admin token
        print('Obtaining Keycloak token...')

        token_url = f'{options["server_url"].rstrip("/")}/realms/master/protocol/openid-connect/token'
        data = {
            'grant_type': 'password',
            'client_id': options['client_id'],
            'username': options['username'],
            'password': options['password'],
        }
        headers = {'content-type': 'application/x-www-form-urlencoded'}
        print(f'token_url: {token_url}')

        resp = requests.post(url=token_url, data=data, headers=headers)

        if resp.status_code != 200:
            raise CommandError(f'Could not obtain Keycloak token: {resp.text}')
        access_token = resp.json()['access_token']
        headers = {'Authorization': f'Bearer {access_token}'}

        # Process users from USERS_TO_UPDATE
        for entry in USERS_TO_UPDATE:
            username = entry['username']
            # email = entry.get('email')
            is_staff = entry.get('staff', False)
            is_superuser = entry.get('superuser', False)
            if is_superuser:
                is_staff = True  # Administrators are always staff

            user_permissions = entry.get('permissions', None)
            user_groups = entry.get('groups', None)
            if user_groups:
                user_groups += DEFAULT_GROUPS
                user_groups = list(set(user_groups))

            active = entry.get('active', True)

            # Look up the user in Keycloak
            realm = options['realm']
            kc_url = f'{options["server_url"].rstrip("/")}/admin/realms/{realm}/users'
            resp = requests.get(kc_url, headers=headers, params={'username': username, 'enabled': 'true'})
            if resp.status_code != 200:
                self.stdout.write(self.style.ERROR(f'Error looking up user {username}: {resp.text}'))
                continue

            kc_users = resp.json()
            if not kc_users:
                self.stdout.write(self.style.ERROR(f'User {username} not found in Keycloak'))
                continue

            kc_user = kc_users[0]
            kc_id = kc_user.get('id')

            print(f'kc_user: {kc_user}')

            # Create or retrieve the Django User
            user, created = User.objects.get_or_create(
                username=username,
                defaults={
                    'first_name': kc_user.get('firstName'),
                    'last_name': kc_user.get('lastName'),
                    'email': kc_user.get('email'),
                    'is_active': active,
                    'is_staff': is_staff,
                    'is_superuser': is_superuser,
                },
            )
            if created:
                self.stdout.write(self.style.SUCCESS(f'Created user: {username}'))
            else:
                self.stdout.write(f'Existing user: {username}')

                if OVERRIDE_EXISTING:
                    if user_permissions is not None:
                        user.user_permissions.clear()

                    if user_groups is not None:
                        user.groups.clear()

                    user.is_staff = is_staff
                    user.is_superuser = is_superuser
                    user.is_active = active

                    self.stdout.write(f'User {username} updated from USERS_TO_UPDATE')

            # Associate a SocialAccount if it does not exist
            if not SocialAccount.objects.filter(uid=kc_id, user=user).exists():
                SocialAccount.objects.create(
                    user=user,
                    provider=SOCIALACCOUNT_PROVIDER,  # must match settings SOCIALACCOUNT_PROVIDERS
                    uid=kc_id,
                    extra_data=kc_user,
                )
                self.stdout.write(f'SocialAccount linked for {username}')

            # Assign groups (already validated)
            for group_name in entry.get('groups', []):
                group = Group.objects.get(name=group_name)
                user.groups.add(group)
                self.stdout.write(f'User {username} added to group {group_name}')

            # Assign individual permissions
            for perm_code in entry.get('permissions', []):
                try:
                    app_label, codename = perm_code.split('.')
                    perm = Permission.objects.get(content_type__app_label=app_label, codename=codename)
                    user.user_permissions.add(perm)
                    self.stdout.write(f'Permission {perm_code} assigned to {username}')
                except Permission.DoesNotExist:
                    self.stdout.write(self.style.ERROR(f'Permission {perm_code} does not exist'))

            user.save()

        self.stdout.write(self.style.SUCCESS('Synchronization completed'))
