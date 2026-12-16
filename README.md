# KAN_KEYCLOAK_HELPER

Module that adds extra session management features to GeoNode under a Keycloak configuration.

## Features

- **Local account adapter** (`CustomLocalAccountAdapter`): controls local user registration.
- **Social account adapter** (`CustomOpenIDConnectAdapter`): manages authentication and user synchronization from Keycloak, including group and role assignment.
- **Login template customization**: hides the local login form, customizes the login button through Keycloak, and allows Keycloak login in the Django admin.
- **Logout template customization**: unifies the logout process to close both the Django and Keycloak sessions in a single step.
- **Local registration disabled**: prevents new user registration in GeoNode without affecting the Keycloak login flow.

## Requirements

- GeoNode >= 4.4.0
- Keycloak >= 25.0.2

## Installation

### 1. Add the submodule

```bash
git submodule add -b main https://github.com/Kan-T-IT/kan_keycloak_helper.git geonode/modules/kan_keycloak_helper
git submodule update --init --recursive
```

### 2. Add the app in `settings.py`

```python
INSTALLED_APPS += ("geonode.modules.kan_keycloak_helper",)
```

### 3. Configure adapters and templates in `settings.py`

```python
# Local account adapter
ACCOUNT_ADAPTER = "geonode.modules.kan_keycloak_helper.adapters.CustomLocalAccountAdapter"

# Social account adapter (Keycloak)
SOCIALACCOUNT_ADAPTER = "geonode.modules.kan_keycloak_helper.adapters.CustomOpenIDConnectAdapter"

if TEMPLATES and "geonode.modules.kan_keycloak_helper" in INSTALLED_APPS:
    TEMPLATES[0]["DIRS"].insert(
        0, os.path.join(PROJECT_ROOT, "modules", "kan_keycloak_helper", "templates")
    )

KEYCLOAK_SERVER = os.getenv("KEYCLOAK_SERVER")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM")
KEYCLOAK_GEONODE_CLIENT = os.getenv("KEYCLOAK_GEONODE_CLIENT")
KEYCLOAK_GEONODE_SECRET = os.getenv("KEYCLOAK_GEONODE_SECRET")
KEYCLOAK_LOGOUT_URL = f"{KEYCLOAK_SERVER}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/logout"
ACCOUNT_LOGOUT_REDIRECT_URL = os.getenv("LOGOUT_REDIRECT_URL", SITEURL)

# Allow automatic user creation in GeoNode when authenticating through Keycloak
KEYCLOAK_AUTO_SIGNUP = os.getenv("KEYCLOAK_AUTO_SIGNUP", True)

# Custom login variable (LOGIN_URL is overwritten during startup)
LOGIN_URL = os.getenv("CUSTOM_LOGIN_URL", f"{SITEURL}account/login/")

# Controls SSL verification when communicating with Keycloak (default: True)
KEYCLOAK_VERIFY_SSL = os.getenv("KEYCLOAK_VERIFY_SSL", True)

# Enable/disable the token endpoint (default: True)
ENABLE_KEYCLOAK_TOKEN_ENDPOINT = os.getenv("ENABLE_KEYCLOAK_TOKEN_ENDPOINT", True)

# Enable/disable the GeoServer proxy endpoint (default: True)
ENABLE_GEOSERVER_PROXY = os.getenv("ENABLE_GEOSERVER_PROXY", True)

# To enable the token endpoint when Lockdown is active:
AUTH_EXEMPT_URLS = AUTH_EXEMPT_URLS + (f"{FORCE_SCRIPT_NAME}/kc/token",)

# Rate limiting parameters for the token endpoint can be defined (optional):
KEYCLOAK_TOKEN_RATE_WINDOW = os.getenv("KEYCLOAK_TOKEN_RATE_WINDOW", 60)  # Time window in seconds (login)
KEYCLOAK_TOKEN_RATE_LIMIT = os.getenv("KEYCLOAK_TOKEN_RATE_LIMIT", 5)  # Maximum requests per window (login)
KEYCLOAK_REFRESH_RATE_WINDOW = os.getenv("KEYCLOAK_REFRESH_RATE_WINDOW", 60)  # Window for refresh_token
KEYCLOAK_REFRESH_RATE_LIMIT = os.getenv("KEYCLOAK_REFRESH_RATE_LIMIT", 30)  # Limit for refresh_token (more permissive)

```

### 4. Add the URLs in `geonode/urls.py`

```python
urlpatterns += [
    path("kc/", include("geonode.modules.kan_keycloak_helper.urls")),
]
```

### 5. Configure environment variables (`.env`)

```
KEYCLOAK_SERVER="keycloak_server_url"
KEYCLOAK_REALM="realm_name"
KEYCLOAK_GEONODE_CLIENT="client_name"
KEYCLOAK_GEONODE_SECRET="client_secret"
```

### 6. Configure JSON files for management commands (optional)

Add in `settings.py`:

```python
import json

# Initial layer permissions (setup_custom_permissions command)
setup_permissions_path = os.getenv(
    "CUSTOM_TABLE_PERMISSIONS_PATH",
    os.path.join(
        PROJECT_ROOT, "modules", "kan_keycloak_helper", "setup_dataset_permissions.json"
    ),
)

CUSTOM_TABLE_PERMISSIONS = {}
try:
    with open(setup_permissions_path, "r", encoding="utf-8") as f:
        CUSTOM_TABLE_PERMISSIONS = json.load(f)
except Exception as e:
    print(f"** Error loading the initial layer permissions configuration: {e} **")


# Users for initial synchronization (setup_keycloak_users command)
setup_users_path = os.getenv(
    "USERS_TO_UPDATE_PATH",
    os.path.join(
        PROJECT_ROOT, "modules", "kan_keycloak_helper", "setup_keycloak_users.json"
    ),
)

KAN_KEYCLOAK_SETUP_USERS_TO_UPDATE = {}
try:
    with open(setup_users_path, "r", encoding="utf-8") as f:
        KAN_KEYCLOAK_SETUP_USERS_TO_UPDATE = json.load(f)
except Exception as e:
    print(f"** Error loading the initial users-to-update configuration: {e} **")
```

## Endpoints

The module exposes the following endpoints under the `/kc/` prefix:

### `POST /kc/token`

Obtains a native GeoNode token from Keycloak credentials (`grant_type=password`) or refreshes an existing token (`grant_type=refresh_token`). The returned token can be used directly against the GeoServer API (`/geoserver/` route).

**Rate limiting** (per IP, configurable):
  - Login (`password`): 5 requests every 60s (`KEYCLOAK_TOKEN_RATE_LIMIT` / `KEYCLOAK_TOKEN_RATE_WINDOW`).
  - Refresh (`refresh_token`): 30 requests every 60s (`KEYCLOAK_REFRESH_RATE_LIMIT` / `KEYCLOAK_REFRESH_RATE_WINDOW`).

**Additional configuration variable**:

- `KEYCLOAK_VERIFY_SSL`: controls SSL certificate verification when communicating with Keycloak. Defaults to `True`. Set to `False` only in development environments with self-signed certificates.
- `ENABLE_KEYCLOAK_TOKEN_ENDPOINT`: enables (`True`) or disables (`False`) the `/kc/token` endpoint. Defaults to `True`.

**Request (login):**

```
POST /kc/token
Content-Type: application/json

{
    "grant_type": "password",
    "username": "<keycloak_username>",
    "password": "<keycloak_password>",
    "client_id": "<kc_client_id>", # Optional; if omitted, uses the value configured in settings.py
    "client_secret": "<kc_client_secret>" # Optional; if omitted, uses the value configured in settings.py
}
```

**Request (refresh):**

```
POST /kc/token
Content-Type: application/json

{
    "grant_type": "refresh_token",
    "refresh_token": "<refresh_token>"
}
```

The refresh_token is single-use (rotating): each refresh extends the expiration of the existing access_token (same string) and issues a new refresh_token, invalidating the previous one.

**Successful response (200):**

```json
{
    "access_token": "<geonode_token>",
    "expires_in": 36000,
    "token_type": "Bearer",
    "scope": "read write",
    "refresh_token": "<refresh_token>"
}
```

**Errors:**

| Code | Error | Description |
|------|-------|-------------|
| 400 | `invalid_request` | Invalid body or missing parameters |
| 400 | `unsupported_grant_type` | Unsupported `grant_type` |
| 400 | `invalid_grant` | Invalid or revoked refresh token |
| 401 | `invalid_grant` | Invalid JWT, user not found in GeoNode, or inactive user |
| 429 | `rate_limit_exceeded` | Request limit exceeded |
| 502 | `keycloak_unreachable` | Keycloak does not respond |

### `GET|POST|PUT|PATCH|DELETE /kc/geoserver/<path>`

Proxy to GeoServer authenticated through Keycloak. Forwards the request to the GeoServer backend configured in `ogc_server_settings.LOCATION`, adding the corresponding authentication headers.

**Supported methods**: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`. Other methods return `405 Method Not Allowed`.

**The path must not contain `..`** (returns `400 Bad Request` to prevent path traversal).

**Configuration variable**:

- `ENABLE_GEOSERVER_PROXY`: enables (`True`) or disables (`False`) the endpoint. Defaults to `True`. When disabled it returns `404`.

### `GET /kc/logout`

Logs out of both Django and Keycloak (if the user authenticated through Keycloak) and redirects to the home page.

## Management commands

### `setup_keycloak_users`

Creates or updates users from Keycloak in GeoNode according to groups and permissions defined in a JSON file. Useful for initializing users without requiring them to authenticate first.

Parameters are defined in `setup_keycloak_users.json` (searched in the module directory by default), or another path can be specified with the `USERS_TO_UPDATE_PATH` environment variable.

The `KAN_KEYCLOAK_SETUP_DEFAULT_GROUPS` environment variable defines default groups that will be added to each user, in addition to those defined in the JSON file's `groups` key.

**File format:**

```json
[
    {
        "username": "user_name",
        "groups": ["special_group"],
        "active": true
    },
    {
        "username": "inactive_user_name",
        "groups": ["special_group"],
        "active": false
    },
    {
        "username": "staff_user",
        "groups": [],
        "staff": true
    },
    {
        "username": "admin_user",
        "groups": [],
        "superuser": true
    }
]
```

**Usage:**

```bash
python manage.py setup_keycloak_users --realm Development --server-url http://keycloak.example.com --username admin --password admin
```

### `setup_custom_permissions`

Defines groups and permissions in GeoNode, and PostgreSQL owners for the provided tables.

Parameters are defined in `setup_dataset_permissions.json` (searched in the module directory by default), or another path can be specified with the `CUSTOM_TABLE_PERMISSIONS_PATH` environment variable.

**File format:**

```json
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
    }
]
```

**Operations performed:**

- Checks whether the groups exist in GeoNode; if not, creates them.
- Assigns the corresponding permissions to the groups on the GeoNode layers.

**Usage:**

```bash
python manage.py setup_custom_permissions
```
