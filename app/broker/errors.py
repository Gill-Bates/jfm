#!/usr/bin/env python3
#
# app/broker/errors.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Error codes and response statuses of broker protocol 1."""

from enum import Enum, StrEnum


class Code(StrEnum):
    INVALID_REQUEST = "invalid_request"
    UNSUPPORTED_PROTOCOL = "unsupported_protocol"
    FORBIDDEN_CALLER = "forbidden_caller"
    NOT_FOUND = "not_found"
    GENERATION_CONFLICT = "generation_conflict"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    ARTIFACT_REJECTED = "artifact_rejected"
    VALIDATION_FAILED = "validation_failed"
    DEPENDENCY_REQUIRED = "dependency_required"
    BUSY = "busy"
    MANDATORY_ADDRESS_DEPENDENCY = "mandatory_address_dependency"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    ENGINE_UNAVAILABLE = "engine_unavailable"
    OUTCOME_UNKNOWN = "outcome_unknown"
    OPERATION_UNAVAILABLE = "operation_unavailable"
    SETUP_SEALED = "setup_sealed"
    CLAIM_REFUSED = "claim_refused"
    INTERNAL_ERROR = "internal_error"


class Status(StrEnum):
    SUCCEEDED = "succeeded"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class Reason(Enum):
    """Every message the broker returns; none of them carries caller data."""

    ACTIVE_GENERATION_CANNOT_BE_VERIFIED = Code.OUTCOME_UNKNOWN, "active generation cannot be verified"
    ACTIVE_GENERATION_DIFFERS_FROM_THE_EXPECTATION = (
        Code.GENERATION_CONFLICT,
        "active generation differs from the expectation",
    )
    ANOTHER_CHANGE_IS_RUNNING = Code.BUSY, "another change is running"
    CALLER_HAS_NO_STAGING_ROOT = Code.ARTIFACT_REJECTED, "caller has no staging root"
    CALLER_MAY_NOT_USE_THIS_OPERATION = Code.FORBIDDEN_CALLER, "caller may not use this operation"
    DATA_CONTAINS_DUPLICATE_ENTRIES = Code.VALIDATION_FAILED, "data contains duplicate entries"
    DATA_FILE_DIFFERS_FROM_THE_MANIFEST = Code.ARTIFACT_REJECTED, "data file differs from the manifest"
    DATA_FILE_DOES_NOT_MATCH_ITS_CLOSED_SCHEMA = Code.VALIDATION_FAILED, "data file does not match its closed schema"
    DEADLINE_PASSED_BEFORE_ACTIVATION = Code.DEADLINE_EXCEEDED, "deadline passed before activation"
    DESIRED_STATE_IS_RECORDED_BUT_NOT_OBSERVED = Code.OUTCOME_UNKNOWN, "desired state is recorded but not observed"
    FILE_NAMES_MUST_BE_PLAIN_NAMES = Code.ARTIFACT_REJECTED, "file names must be plain names"
    FRAME_READ_DEADLINE_EXCEEDED = Code.INVALID_REQUEST, "frame read deadline exceeded"
    FRAME_SIZE_OUT_OF_RANGE = Code.INVALID_REQUEST, "frame size out of range"
    GENERATION_MUST_HOLD_EXACTLY_THE_DATA_FILES_OF_THE_ENGINE = (
        Code.VALIDATION_FAILED,
        "generation must hold exactly the data files of the engine",
    )
    IDEMPOTENCY_KEY_IS_REQUIRED = Code.INVALID_REQUEST, "idempotency_key is required"
    KEY_WAS_USED_WITH_OTHER_PARAMETERS = Code.IDEMPOTENCY_CONFLICT, "key was used with other parameters"
    MALFORMED_JSON = Code.INVALID_REQUEST, "malformed JSON"
    MANIFEST_DIGEST_MISMATCH = Code.ARTIFACT_REJECTED, "manifest digest mismatch"
    MANIFEST_DOES_NOT_MATCH_SCHEMA_VERSION_1_AND_THE_REQUEST = (
        Code.VALIDATION_FAILED,
        "manifest does not match schema version 1 and the request",
    )
    MANIFEST_NAMES_ANOTHER_ENGINE_VERSION = Code.VALIDATION_FAILED, "manifest names another engine version"
    NO_SUCH_OPERATION = Code.NOT_FOUND, "no such operation"
    ONLY_PROTOCOL_1_IS_SUPPORTED = Code.UNSUPPORTED_PROTOCOL, "only protocol 1 is supported"
    OPERATION_IS_NOT_AVAILABLE_IN_THIS_VERSION = (
        Code.OPERATION_UNAVAILABLE,
        "operation is not available in this version",
    )
    OPERATION_JOURNAL_IS_FULL = Code.BUSY, "operation journal is full; unresolved records are retained"
    PARAMETERS_DO_NOT_MATCH_THE_OPERATION = Code.INVALID_REQUEST, "parameters do not match the operation"
    PROJECTION_BUILD_FAILED = Code.INTERNAL_ERROR, "projection build failed"
    PROJECTION_BUILD_TIMED_OUT = Code.DEADLINE_EXCEEDED, "projection build timed out"
    REQUEST_ENVELOPE_DOES_NOT_MATCH_PROTOCOL_1 = Code.INVALID_REQUEST, "request envelope does not match protocol 1"
    REVISION_IS_NOT_NEWER_THAN_RECORDED = Code.GENERATION_CONFLICT, "revision is not newer than recorded"
    SERVICE_IS_NOT_AVAILABLE_IN_THIS_IMAGE = Code.OPERATION_UNAVAILABLE, "service is not available in this image"
    STAGED_ARTIFACT_IS_MISSING_OR_UNSAFE = Code.ARTIFACT_REJECTED, "staged artifact is missing or unsafe"
    SUPERVISOR_DID_NOT_APPLY_THE_STATE = Code.ENGINE_UNAVAILABLE, "supervisor did not apply the state"
    TRUNCATED_FRAME = Code.INVALID_REQUEST, "truncated frame"
    UNKNOWN_OPERATION = Code.INVALID_REQUEST, "unknown operation"
    SERVICE_IS_STILL_STOPPING = Code.BUSY, "service is still stopping; nothing was changed"
    DATA_EXCEEDS_THE_PROJECTION_LIMITS = Code.VALIDATION_FAILED, "data exceeds the projection limits"
    NUMBER_IS_TOO_FAR_ABOVE_THE_CURRENT_VALUE = Code.VALIDATION_FAILED, "number is too far above the current value"
    OUTCOME_WAS_NOT_RECORDED = Code.INTERNAL_ERROR, "outcome was not recorded; observe before retrying"
    OPERATION_COULD_NOT_BE_RECORDED = Code.INTERNAL_ERROR, "operation could not be recorded and was not started"
    CLAIM_CANNOT_BE_CONSUMED = Code.CLAIM_REFUSED, "installation claim refused"
    SELECTOR_ALREADY_EXISTS = Code.GENERATION_CONFLICT, "selector already exists"
    SIGNING_KEY_IS_NOT_AVAILABLE = Code.VALIDATION_FAILED, "signing key is missing, retired or unsafe"
    DOMAIN_HAS_THE_MAXIMUM_NUMBER_OF_SELECTORS = Code.VALIDATION_FAILED, "domain has the maximum number of selectors"
    INSTALLATION_HAS_THE_MAXIMUM_NUMBER_OF_KEYS = Code.VALIDATION_FAILED, "installation has the maximum number of keys"
    NO_SUCH_KEY = Code.NOT_FOUND, "no such key"
    KEY_IS_REFERENCED_BY_THE_ACTIVE_GENERATION = (
        Code.DEPENDENCY_REQUIRED,
        "key is referenced by the active generation",
    )
    KEY_DIRECTORY_IS_UNSAFE = Code.INTERNAL_ERROR, "key directory has unexpected content or rights"
    DKIM_KEY_GENERATION_FAILED = Code.INTERNAL_ERROR, "key generation failed"

    SETUP_IS_SEALED = Code.SETUP_SEALED, "setup is sealed"
    SETUP_STATE_CANNOT_BE_VERIFIED = Code.VALIDATION_FAILED, "setup state cannot be verified"
    SETUP_REVISION_DIFFERS_FROM_THE_EXPECTATION = (
        Code.GENERATION_CONFLICT,
        "setup revision differs from the expectation",
    )
    INSTALLATION_IS_NOT_CLAIMED = Code.CLAIM_REFUSED, "installation is not claimed"
    INSTALLATION_IS_NOT_READY = Code.VALIDATION_FAILED, "installation is not ready to be sealed"
    HOST_NAME_IS_NOT_A_PUBLIC_NAME = (
        Code.VALIDATION_FAILED,
        "host name must be a public name of at least three labels",
    )
    MAIL_DOMAIN_IS_NOT_A_PUBLIC_NAME = Code.VALIDATION_FAILED, "mail domain must be a public name"
    ACME_CONTACT_IS_NOT_A_PUBLIC_ADDRESS = Code.VALIDATION_FAILED, "ACME contact must be a public mail address"

    CERTIFICATE_STORE_IS_UNUSABLE = Code.INTERNAL_ERROR, "certificate store is unusable"
    CERTIFICATE_CHECK_FAILED = Code.INTERNAL_ERROR, "certificate check could not run"
    CERTIFICATE_FILE_IS_NOT_PEM = Code.VALIDATION_FAILED, "certificate file must hold PEM certificates only"
    CERTIFICATE_IS_SELF_SIGNED = Code.VALIDATION_FAILED, "certificate is self-signed"
    CERTIFICATE_CHAIN_IS_NOT_IN_ORDER = (
        Code.VALIDATION_FAILED,
        "certificate chain must start with the leaf, each followed by its issuer",
    )
    PRIVATE_KEY_IS_NOT_A_PLAIN_PEM_KEY = Code.VALIDATION_FAILED, "private key must be one valid unencrypted PEM key"
    PRIVATE_KEY_TYPE_OR_SIZE_IS_NOT_ACCEPTED = (
        Code.VALIDATION_FAILED,
        "key must be RSA 2048 to 4096 or ECDSA P-256 or P-384",
    )
    PRIVATE_KEY_DOES_NOT_MATCH_THE_CERTIFICATE = Code.VALIDATION_FAILED, "private key does not match the certificate"
    CERTIFICATE_IS_NOT_YET_VALID = Code.VALIDATION_FAILED, "certificate is not yet valid"
    CERTIFICATE_HAS_EXPIRED = Code.VALIDATION_FAILED, "certificate has expired"
    CERTIFICATE_EXPIRES_TOO_SOON = Code.VALIDATION_FAILED, "certificate expires in less than seven days"
    CERTIFICATE_NAMES_DIFFER_FROM_THE_HOST_NAME = (
        Code.VALIDATION_FAILED,
        "certificate must name exactly the installed host name",
    )
    CERTIFICATE_CHAIN_IS_NOT_PUBLICLY_TRUSTED = (
        Code.VALIDATION_FAILED,
        "certificate chain does not verify up to a public root",
    )
    CERTIFICATE_TARGETS_ARE_NOT_THE_MAIL_CONSUMERS = Code.VALIDATION_FAILED, "targets must be kumomta and dovecot"
    CERTIFICATE_IS_OLDER_THAN_THE_PUBLISHED_ONE = (
        Code.GENERATION_CONFLICT,
        "certificate is older than the published one",
    )
    CERTIFICATE_MANIFEST_DOES_NOT_MATCH = (
        Code.ARTIFACT_REJECTED,
        "certificate artifact must hold a manifest, a chain and a key",
    )
    CERTIFICATE_REPORT_IS_NOT_CONSISTENT = Code.VALIDATION_FAILED, "certificate report is not consistent"
    NO_CERTIFICATE_IS_PUBLISHED = Code.VALIDATION_FAILED, "no certificate is published for this revision"
    CERTIFICATE_IS_NOT_EXPECTED_IN_THIS_TLS_MODE = (
        Code.VALIDATION_FAILED,
        "certificate is not expected in this TLS mode",
    )
    NO_HOST_NAME_IS_INSTALLED = Code.VALIDATION_FAILED, "no host name is installed"

    ANTIVIRUS_IS_NOT_ENABLED = Code.DEPENDENCY_REQUIRED, "antivirus is not enabled"
    AN_UPDATE_IS_ALREADY_RUNNING = Code.BUSY, "an update check is already running"
    MIRROR_COOL_DOWN_IS_ACTIVE = Code.BUSY, "the mirror asked to wait; no update before the cool-down ends"
    AN_UPDATE_WAS_REQUESTED_RECENTLY = Code.BUSY, "an update was requested less than 15 minutes ago"

    def __init__(self, code: Code, message: str) -> None:
        self.code = code
        self.message = message


class BrokerError(Exception):
    """A refusal or failure that is safe to return to the caller."""

    def __init__(self, reason: Reason, *, status: Status = Status.REJECTED, retry: str = "never") -> None:
        super().__init__(reason.message)
        self.code = reason.code
        self.message = reason.message
        self.status = status
        self.retry = retry


class RecordedError(BrokerError):
    """The outcome of an earlier operation, replayed from the journal."""

    def __init__(self, record: dict[str, str]) -> None:
        Exception.__init__(self, record["message"])
        self.code = Code(record["code"])
        self.message = record["message"]
        self.status = Status.REJECTED
        self.retry = record["retry"]
