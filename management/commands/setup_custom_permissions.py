"""Django management command that defines GeoNode groups and permissions, and PostgreSQL owners for the provided tables.
Parameters are defined in setup_dataset_permissions.json if it exists (by default it is searched in the module directory),
or the path can be specified with the CUSTOM_TABLE_PERMISSIONS_PATH environment variable.

Expected file format:
[
    {
        "viewer": "group1",
        "editor": "group1__editor",
        "manager": "group1__manager",
        "owner": "group1__owner",
        "table_name": "test_table_1"
    },
    {
        "viewer": "group2",
        "editor": "group2__editor",
        "manager": "group2__manager",
        "owner": "group2__owner",
        "table_name": "test_table_2"
    },
]

This process performs the following operations:
    * Verify whether the groups exist in GeoNode; if not, create them.
    * Assign the corresponding permissions to the groups on the GeoNode datasets.

Example usage:

python manage.py setup_custom_permissions

"""

import os
from time import sleep

import psycopg2
import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.management.base import BaseCommand, CommandError
from geonode.base.models import GroupProfile
from geonode.layers.models import Dataset
from geonode.security import permissions as geonode_permissions

User = get_user_model()


POSTGRES_USER = os.getenv('POSTGRES_USER')
POSTGRES_PASSWORD = os.getenv('POSTGRES_PASSWORD')
GEODATABASE_NAME = os.getenv('GEONODE_GEODATABASE')
GEODATABASE_SCHEMA = os.getenv(
    'GEONODE_GEODATABASE_SCHEMA',
)
DATABASE_HOST = os.getenv('DATABASE_HOST')
DATABASE_PORT = os.getenv('DATABASE_PORT', 5432)

CUSTOM_TABLE_PERMISSIONS = getattr(settings, 'CUSTOM_TABLE_PERMISSIONS', [])
# CUSTOM_TABLE_PERMISSIONS = [
#     {
#         'viewer': 'group1',
#         'editor': 'group1__editor',
#         'manager': 'group1__manager',
#         'owner': 'group1__owner',
#         'table_name': 'test_table_1',
#     },
#     {
#         'viewer': 'group2',
#         'editor': 'group2__editor',
#         'manager': 'group2__manager',
#         'owner': 'group2__owner',
#         'table_name': 'test_table_2',
#     },
# ]


class Command(BaseCommand):
    """Configure initial GeoNode groups, dataset permissions, and database table owners."""

    help = 'Define groups and permissions in GeoNode, and Postgres owners for the provided tables (for initial environment setup)'
    session = requests.session()
    ignored_groups = [GEODATABASE_SCHEMA]
    ignored_owners = ['postgres', GEODATABASE_NAME]

    force_create_groups = True

    # Temporarily modify a settings variable
    # settings.SYNC_UPDATED_LAYERS_BLACKLIST = (
    #     'admin,administrator,root,superuser,postgres_,geonode,geonode_data,public,anonymous'.split(',')
    # )

    def get_geonode_group_profiles(self):
        """Return the slugs of all GeoNode group profiles."""
        try:
            group_profiles = GroupProfile.objects.all()
            slugs = [gp.slug for gp in group_profiles]
            return slugs
        except Exception as e:
            raise CommandError(f'Error retrieving GeoNode groups: {str(e)}')

    def get_geonode_dataset(self, dataset_name):
        """Return the GeoNode dataset matching the given name, or None."""
        try:
            dataset = Dataset.objects.filter(name=dataset_name).first()
            return dataset
        except Exception as e:
            raise CommandError(f'Error retrieving GeoNode dataset: {str(e)}')

    def trigger_ddl_log_event(self, schema_name, table_name, owner=None):
        """Insert a custom DDL change log event for the given table."""
        schema_name = schema_name.replace('"', '""')
        table_name = table_name.replace('"', '""')

        conn = psycopg2.connect(
            dbname=GEODATABASE_NAME,
            user=POSTGRES_USER,
            password=POSTGRES_PASSWORD,
            host=DATABASE_HOST,
            port=DATABASE_PORT,
        )

        conn.autocommit = True

        sql_log = f"""INSERT INTO "{schema_name}".custom_ddl_changes_log(event_type, table_name, action_user, created_at, processing)
        VALUES('ALTER TABLE', '"{schema_name}"."{table_name}"', '{owner}', CURRENT_TIMESTAMP, false);"""

        try:
            with conn.cursor() as cursor:
                cursor.execute(sql_log)
            self.stdout.write(
                self.style.SUCCESS(f"Log for table '{schema_name}'.'{table_name}' completed successfully.")
            )
        except Exception as e:
            raise CommandError(f"Error adding log for table '{schema_name}.{table_name}': {str(e)}")

    def set_table_owner(self, schema_name, table_name, owner):
        """Set the PostgreSQL owner of the given table, creating the role if needed."""
        schema_name = schema_name.replace('"', '""')
        table_name = table_name.replace('"', '""')

        conn = psycopg2.connect(
            dbname=GEODATABASE_NAME,
            user=POSTGRES_USER,
            password=POSTGRES_PASSWORD,
            host=DATABASE_HOST,
            port=DATABASE_PORT,
        )
        conn.autocommit = True

        try:
            with conn.cursor() as cursor:
                sql_get_role = f"SELECT 1 FROM pg_roles WHERE rolname = '{owner}';"
                cursor.execute(sql_get_role)
                exists = cursor.fetchone()
                if not exists:
                    sql_create_role = f'CREATE ROLE "{owner}";'
                    cursor.execute(sql_create_role)

                sql_alter = f'ALTER TABLE "{schema_name}"."{table_name}" OWNER TO "{owner}";'
                cursor.execute(sql_alter)
            self.stdout.write(self.style.SUCCESS(f"Owner '{owner}' assigned to table '{schema_name}.{table_name}'"))
        except Exception as e:
            raise CommandError(f"Error assigning owner '{owner}' to table '{schema_name}.{table_name}': {str(e)}")

    def set_dataset_permissions(self, dataset, groups_permissions):
        """Validate groups and permissions and apply them to the GeoNode dataset."""
        layer = Dataset.objects.filter(name=dataset).first()
        if layer is None:
            raise CommandError(f"Dataset '{dataset}' not found in GeoNode.")

        for k_group, v_permissions in groups_permissions.items():
            group = GroupProfile.objects.filter(slug=k_group).first()
            if not group:
                raise CommandError(f"Group '{k_group}' not found in GeoNode.")

            for permission in v_permissions:
                self.stdout.write(self.style.NOTICE(f'Permission: {permission}'))
                perm = Permission.objects.filter(
                    content_type__app_label__in=['base', 'layers'], codename=permission
                ).first()
                if perm is None:
                    raise CommandError(f"Permission '{permission}' does not exist in GeoNode.")

        try:
            perm_spec = {'users': {}, 'groups': groups_permissions}
            layer.set_permissions(perm_spec)
        except Exception as e:
            raise CommandError(f"Error assigning permissions to dataset '{dataset}': {str(e)}")

    def add_arguments(self, parser):
        """Register command-line arguments (none are required)."""
        pass

    def handle(self, *args, **options):
        """Execute the initial permissions and ownership setup."""
        # Verify that the group to be set as owner exists in GeoNode; otherwise warn and stop
        _viewers = []
        _editors = []
        _manager = []
        _owners = []

        for info in CUSTOM_TABLE_PERMISSIONS:
            if info.get('viewer') and info['viewer'] not in self.ignored_groups:
                _viewers.append(info['viewer'])
            if info.get('editor') and info['editor'] not in self.ignored_groups:
                _editors.append(info['editor'])
            if info.get('manager') and info['manager'] not in self.ignored_groups:
                _manager.append(info['manager'])
            if info.get('owner') and info['owner'] not in self.ignored_groups:
                _owners.append(info['owner'])

        self.stdout.write(self.style.NOTICE(f"viewers: '{_viewers}'"))
        self.stdout.write(self.style.NOTICE(f"editors: '{_editors}'"))
        self.stdout.write(self.style.NOTICE(f"managers: '{_manager}'"))
        self.stdout.write(self.style.NOTICE(f"owners: '{_owners}'"))

        for group in _viewers + _editors + _manager + _owners:
            group_exists = GroupProfile.objects.filter(slug=group).exists()
            if not group_exists:
                if self.force_create_groups:
                    self.stdout.write(self.style.NOTICE(f"Group '{group}' does not exist in GeoNode, creating it..."))
                    GroupProfile.objects.create(title=group.capitalize(), slug=group)
                else:
                    raise CommandError(
                        f"WARNING: Group '{group}' does NOT exist in GeoNode, cannot assign permissions."
                    )

        datasets_not_found = []
        for info in CUSTOM_TABLE_PERMISSIONS:
            dataset = self.get_geonode_dataset(dataset_name=info['table_name'])
            if not dataset:
                datasets_not_found.append(info['table_name'])

        if datasets_not_found:
            raise CommandError(
                f'The following datasets were not found in GeoNode and must be published manually before continuing: {datasets_not_found}'
            )

        for info in CUSTOM_TABLE_PERMISSIONS:
            groups_permissions = {}

            dataset = self.get_geonode_dataset(dataset_name=info['table_name'])
            if not dataset:
                continue

            # Viewer
            if info['viewer'] and info['viewer'] not in self.ignored_groups:
                view_permissions = geonode_permissions._to_extended_perms(
                    perm='view', resource_type=dataset.resource_type, resource_subtype=dataset.subtype
                )
                groups_permissions[info['viewer']] = view_permissions

            # Editor
            if info['editor'] and info['editor'] not in self.ignored_groups:
                edit_permissions = geonode_permissions._to_extended_perms(
                    perm='edit', resource_type=dataset.resource_type, resource_subtype=dataset.subtype
                )
                groups_permissions[info['editor']] = edit_permissions

            # Manager
            if info['manager'] and info['manager'] not in self.ignored_groups:
                manage_permissions = geonode_permissions._to_extended_perms(
                    perm='manage', resource_type=dataset.resource_type, resource_subtype=dataset.subtype
                )
                groups_permissions[info['manager']] = manage_permissions

            # Owner
            if info['owner'] and info['owner'] not in self.ignored_groups:
                owner_permissions = geonode_permissions._to_extended_perms(
                    perm='', resource_type=dataset.resource_type, resource_subtype=dataset.subtype, is_owner=True
                )
                groups_permissions[info['owner']] = owner_permissions

                # Assign owner in the target database
                self.set_table_owner(schema_name=GEODATABASE_SCHEMA, table_name=info['table_name'], owner=info['owner'])
                sleep(0.5)

            if groups_permissions:
                self.set_dataset_permissions(dataset=info['table_name'], groups_permissions=groups_permissions)

        self.stdout.write(self.style.SUCCESS('Synchronization completed'))
