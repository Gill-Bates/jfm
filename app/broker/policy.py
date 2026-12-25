#!/usr/bin/env python3
#
# app/broker/policy.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Caller and operation matrix; any pair not listed is denied."""

from .config import Config
from .errors import BrokerError, Reason
from .protocol import Operation

_MANAGER = frozenset(
    {
        Operation.CLAIM_CONSUME,
        Operation.SETUP_INSTALL,
        Operation.SETUP_OBSERVE,
        Operation.SETUP_SEAL,
        Operation.GENERATION_INSTALL,
        Operation.GENERATION_OBSERVE,
        Operation.SERVICE_SET_STATE,
        Operation.SERVICE_OBSERVE,
        Operation.ANTIVIRUS_CONFIGURE,
        Operation.ANTIVIRUS_UPDATE,
        Operation.ANTIVIRUS_OBSERVE,
        Operation.ENGINE_OBSERVE,
        Operation.DKIM_GENERATE,
        Operation.DKIM_RETIRE,
        Operation.DKIM_OBSERVE,
        Operation.BACKUP_START,
        Operation.OPERATION_GET,
    }
)
_CERT = frozenset(
    {
        Operation.CERTIFICATE_PUBLISH,
        Operation.CERTIFICATE_REPORT,
        Operation.SETUP_OBSERVE,
        Operation.OPERATION_GET,
    }
)
_ADMIN = frozenset({Operation.SETUP_SEAL, Operation.RESTORE_COMMIT, Operation.OPERATION_GET})


def authorize(config: Config, uid: int, operation: Operation) -> None:
    allowed = {config.manager_uid: _MANAGER, config.cert_uid: _CERT, config.admin_uid: _ADMIN}.get(uid, frozenset())
    if operation not in allowed:
        raise BrokerError(Reason.CALLER_MAY_NOT_USE_THIS_OPERATION)
