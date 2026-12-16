"""This module contains the custom log and error messages for the application."""

import logging

from django.conf import settings

from .custom_logs import log_to_file

logger = logging.getLogger(__name__)


def log_debug(message):
    """Log a debug message."""

    if not getattr(settings, 'DEBUG', False):
        return

    _message = f'{"*" * 50}\n{message}\n{"*" * 50}'
    print(_message)
    logger.debug(_message)
    log_to_file(_message)


def log_error(message):
    """Log an error message."""

    _message = f'{"*" * 50}\n{message}\n{"*" * 50}'
    print(_message)
    logger.error(_message)
    if getattr(settings, 'DEBUG', False):
        log_to_file(_message)
