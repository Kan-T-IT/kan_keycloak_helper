"""File-based logging helper for the application."""

import os
from datetime import datetime

from django.conf import settings

LOG_FILE = os.path.join(settings.PROJECT_ROOT, 'modules', 'kan_keycloak_helper', 'kan_keycloak_helper.log')


def log_to_file(message):
    """Append a timestamped message to the module log file."""
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(f'{datetime.now()}: {message}\n')


log_to_file('--- Starting a new log record ---')
