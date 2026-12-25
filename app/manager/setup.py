#!/usr/bin/env python3
#
# app/manager/setup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Setup wizard: the draft, the installation through the broker and the first mail objects."""

import asyncio
import copy
import hashlib
import json
import logging
import os
import stat
import uuid
from pathlib import Path

from app.broker.errors import Code, Status
from app.broker.protocol import Operation
from app.broker.setup import HOST_LABELS, public_contact, public_name

from .access import Need
from .broker import BrokerClient, BrokerReply, BrokerRequestError, BrokerUnavailableError
from .management import Management, ManagementError, canonical_targets
from .passwords import MAX_PASSWORD, MIN_PASSWORD, acceptable_password
from .planner import STAGING
from .store import MAX_ADDRESS, MAX_TENANT_NAME, RevisionConflictError

HOSTNAME_FILE = Path("/etc/hostname")
HOSTNAME_LIMIT = 512
POSTMASTER = "postmaster"
ABUSE = "abuse"
MAX_RESPONSIBLE = 200
TLS_MODES = ("acme-http-01", "manual")
# Keep the JSON pair below the existing 8 KiB request limit, including PEM newline escapes.
MAX_MANUAL_CHAIN = 4096
MAX_MANUAL_KEY = 3072
log = logging.getLogger(__name__)
# Directory: the CA's terms, shown where they are accepted.
DIRECTORIES = {
    "letsencrypt": "https://letsencrypt.org/repository/",
    "letsencrypt-staging": "https://letsencrypt.org/repository/",
}
_STALE = "The setup was changed in the meantime. Check the values and try again."


def suggested_host_name(path: Path = HOSTNAME_FILE) -> str:
    """The container's host name if it can be a public mail host, else nothing."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return ""
            content = os.read(descriptor, HOSTNAME_LIMIT + 1)
        finally:
            os.close(descriptor)
        name = content.decode("ascii").strip().lower()
    except OSError, UnicodeDecodeError:
        return ""
    return name if len(content) <= HOSTNAME_LIMIT and public_name(name, HOST_LABELS) else ""


def mail_domain_of(host_name: str) -> str:
    return host_name.partition(".")[2]


def observe(broker: BrokerClient) -> dict | None:
    """The broker's setup state; None without a usable answer."""
    try:
        reply = broker.ownership()
    except BrokerUnavailableError:
        return None
    return reply.result if reply.status == Status.SUCCEEDED else None


def _invalid(field: str, detail: str) -> ManagementError:
    return ManagementError("invalid", detail, field)


def _changed(observed: dict) -> ManagementError:
    installed = "nothing"
    if observed.get("revision"):
        installed = (
            f"host name {observed['host_name']}, mail domain {observed['mail_domain']}, "
            f"certificate mode {observed['tls_mode']}"
        )
    detail = f"The installation was changed in the meantime. Installed now: {installed}. Confirm again to replace it."
    return ManagementError("stale_revision", detail)


def _open(observed: dict | None) -> dict:
    if observed is None or observed.get("setup_available") is not True:
        raise ManagementError("setup_unavailable")
    if observed.get("setup") != "open":
        raise ManagementError("setup_sealed")
    return observed


class SetupWizard:
    """One per manager; its lock keeps a repeated or parallel confirm from creating anything twice."""

    def __init__(self, management: Management):
        self.management = management
        self.store = management.store
        self._lock = asyncio.Lock()
        self.staging = STAGING

    def acting(self, management: Management) -> SetupWizard:
        """The same wizard and lock for the caller bound to `management`."""
        bound = copy.copy(self)
        bound.management, bound.store = management, management.store
        return bound

    async def save_identity(self, broker: BrokerClient, values: dict, expected_version: int) -> dict:
        async with self._lock:
            observed = _open(await asyncio.to_thread(observe, broker))
            host_name = values["host_name"].strip()
            mail_domain = values["mail_domain"].strip()
            if not public_name(host_name, HOST_LABELS):
                raise _invalid("host_name", "Enter a public host name in lowercase, such as mail.your-domain.de.")
            if not public_name(mail_domain) or len(f"{POSTMASTER}@{mail_domain}") > MAX_ADDRESS:
                raise _invalid("mail_domain", "Enter a public domain in lowercase, such as your-domain.de.")
            responsible = values["responsible"].strip()
            if not responsible or len(responsible) > MAX_RESPONSIBLE or not responsible.isprintable():
                raise _invalid("responsible", f"Enter a name of 1 to {MAX_RESPONSIBLE} characters.")
            found = await asyncio.to_thread(self.store.setup_draft)
            draft = {
                "host_name": host_name,
                "mail_domain": mail_domain,
                "responsible": responsible,
                "abuse_target": self._canonical_target(values["abuse_target"], mail_domain),
            }
            if not found:
                draft["base_revision"] = observed["revision"] or 0
            password = values["password"]
            if password:
                address = f"{POSTMASTER}@{mail_domain}"
                if "\0" in password or password.casefold() == POSTMASTER or not acceptable_password(password, address):
                    detail = f"Use {MIN_PASSWORD} to {MAX_PASSWORD} characters, different from the address."
                    raise _invalid("password", detail)
            await asyncio.to_thread(self._check_objects, (found or {}) | draft, bool(password))
            if password:
                draft["password_hash"] = await self.management.passwords.hash(password)
            return await asyncio.to_thread(self._save, draft, expected_version)

    @staticmethod
    def _canonical_target(value: str, mail_domain: str) -> str:
        """Empty for the postmaster mailbox."""
        if not value.strip():
            return ""
        try:
            target = canonical_targets([value])[0]
        except ManagementError as error:
            raise _invalid("abuse_target", error.detail) from None
        return "" if target == f"{POSTMASTER}@{mail_domain}" else target

    def _tenant_for(self, draft: dict) -> str | None:
        """The tenant the objects go into; None while it has to be created."""
        name = draft["mail_domain"]
        if owner := self.store.domain_owner(name):
            return owner["tenant_id"]
        if draft.get("tenant_id") and self.store.tenant(draft["tenant_id"]):
            return draft["tenant_id"]
        named = self.store.tenant_named(name[:MAX_TENANT_NAME])
        if named and self.store.domains(named):
            detail = (
                f"A tenant named {name} already holds other domains. Add the domain {name} on the Domains page "
                "to the tenant it belongs to, then continue."
            )
            raise _invalid("mail_domain", detail)
        return named

    def _check_objects(self, draft: dict, has_new_password: bool = False) -> None:
        """Everything that could keep the objects from being made, so that it is refused before the install."""
        name, tenant_id = draft["mail_domain"], self._tenant_for(draft)
        owner = self.store.domain_owner(name)
        postmaster = owner and self.store.address_holder(owner["id"], POSTMASTER)
        if postmaster and postmaster["kind"] == "alias":
            detail = f"{POSTMASTER}@{name} is an alias. Delete that alias on the Aliases page, then continue."
            raise _invalid("mail_domain", detail)
        if postmaster and not postmaster["enabled"]:
            detail = f"The mailbox {POSTMASTER}@{name} is disabled. Enable it on the Mailboxes page, then continue."
            raise _invalid("mail_domain", detail)
        self._check_abuse(draft, tenant_id, owner)
        stored = draft.get("password_hash") or (postmaster and postmaster["has_password"])
        if not (has_new_password or stored):
            raise _invalid("password", "Enter a password for the postmaster mailbox.")

    def _check_abuse(self, draft: dict, tenant_id: str | None, owner: dict | None) -> None:
        name, target = draft["mail_domain"], draft["abuse_target"]
        created = json.loads(draft.get("created") or "[]")
        if target:
            local_part, _, domain = target.partition("@")
            found = self.store.domain_owner(domain)
            holder = found and self.store.address_holder(found["id"], local_part)
            usable = (
                holder
                and holder["kind"] == "mailbox"
                and holder["enabled"]
                and holder["has_password"]
                and found["tenant_id"] == tenant_id
                # An earlier domain of the setup gets disabled.
                and (domain == name or (found["enabled"] and found["id"] not in created))
            )
            if not usable:
                detail = (
                    "Only an enabled mailbox with a password, in an enabled domain of the same tenant. "
                    f"Leave empty for {POSTMASTER}@{name}."
                )
                raise _invalid("abuse_target", detail)
        abuse = owner and self.store.address_holder(owner["id"], ABUSE)
        if not abuse or abuse["id"] in created:
            return
        wanted = [target or f"{POSTMASTER}@{name}"]
        if abuse["kind"] != "alias" or self._targets(owner["tenant_id"], abuse["id"]) != wanted:
            detail = f"{ABUSE}@{name} already exists and delivers elsewhere. Delete it, then continue."
            raise _invalid("abuse_target", detail)

    def _targets(self, tenant_id: str, alias_id: str) -> list[str]:
        return self.store.alias_page(tenant_id, limit=1, alias_id=alias_id)[0]["targets"]

    def _save(self, values: dict, expected_version: int) -> dict:
        try:
            return {"version": self.store.save_setup_draft(values, expected_version)}
        except RevisionConflictError:
            raise ManagementError("stale_revision", _STALE) from None

    async def save_tls(self, broker: BrokerClient, values: dict, expected_version: int) -> dict:
        async with self._lock:
            _open(await asyncio.to_thread(observe, broker))
            if not await asyncio.to_thread(self.store.setup_draft):
                raise ManagementError("stale_revision", "Enter the identity first.")
            mode = values["tls_mode"]
            if mode not in TLS_MODES:
                raise _invalid("tls_mode", "Choose how the certificate is obtained.")
            draft = {"tls_mode": mode, "acme_directory": None, "acme_contact": None, "terms_accepted": 0}
            if mode == "acme-http-01":
                directory, contact = values["directory"], values["contact"].strip()
                if directory not in DIRECTORIES:
                    raise _invalid("directory", "Choose a certificate authority.")
                if not public_contact(contact):
                    raise _invalid("contact", "Enter a public e-mail address for the certificate authority.")
                if not values["accept_terms"]:
                    raise _invalid("accept_terms", "Accept the terms of the certificate authority to continue.")
                draft |= {"acme_directory": directory, "acme_contact": contact, "terms_accepted": 1}
            return await asyncio.to_thread(self._save, draft, expected_version)

    async def confirm(self, broker: BrokerClient, expected_version: int) -> dict:
        """Check, install, then create the objects; every step looks up what an earlier attempt left."""
        async with self._lock:
            observed = _open(await asyncio.to_thread(observe, broker))
            draft = await asyncio.to_thread(self.store.setup_draft)
            if not draft or draft["version"] != expected_version or not draft["tls_mode"]:
                raise ManagementError("stale_revision", _STALE)
            current = observed["revision"] or 0
            # The broker did an install whose answer was lost: the same key returns its result.
            replay = draft["install_key"] is not None and current == draft["install_expected"] + 1
            replay = replay and all(observed[n] == draft[n] for n in ("host_name", "mail_domain", "tls_mode"))
            if current != draft["base_revision"] and not replay:
                seen = {"base_revision": current, "install_key": None, "install_expected": None}
                await asyncio.to_thread(self.store.note_setup, expected_version, installed_revision=None, **seen)
                raise _changed(observed)
            await asyncio.to_thread(self._check_objects, draft)
            revision = draft["installed_revision"]
            if revision is None or revision != current:
                revision = await asyncio.to_thread(self._recorded_install, broker, draft, observed)
            try:
                await asyncio.to_thread(self._create_objects, draft)
            except ManagementError as error:
                if error.code != "capacity_limit":
                    raise
                raise ManagementError("setup_capacity") from None
            done = {"completed_revision": revision}
            await asyncio.to_thread(self.store.note_setup, expected_version, **done)
            await asyncio.to_thread(self.management.record, "setup.confirm")
            return {"revision": revision}

    def _installed_draft(self, broker: BrokerClient, version: int, revision: int) -> tuple[dict, dict]:
        observed = observe(broker)
        if observed is None or observed.get("setup_available") is not True:
            raise ManagementError("setup_unavailable")
        draft = self.store.setup_draft()
        if (
            not draft
            or draft["version"] != version
            or observed.get("revision") != revision
            or draft["completed_revision"] != revision
            or any(draft[name] != observed.get(name) for name in ("host_name", "mail_domain", "tls_mode"))
        ):
            raise ManagementError("stale_revision", _STALE)
        return draft, observed

    async def publish_certificate(self, broker: BrokerClient, values: dict, version: int, revision: int) -> dict:
        chain, key = values["chain"], values["key"]
        async with self._lock:
            return await self._finish(self._publish_certificate, broker, chain, key, version, revision)

    @staticmethod
    async def _finish(function, *args):
        # Keep the wizard lock and staged files owned until the broker exchange actually finishes.
        task = asyncio.create_task(asyncio.to_thread(function, *args))
        cancelled = None
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as error:
                cancelled = error
        result = task.result()
        if cancelled is not None:
            raise cancelled
        return result

    def _publish_certificate(self, broker, chain: str, key: str, version: int, revision: int) -> dict:
        draft, observed = self._installed_draft(broker, version, revision)
        _open(observed)
        if draft["tls_mode"] != "manual":
            raise _invalid("chain", "Choose and install manual certificate mode first.")
        files = {}
        for field, name, value, limit in (
            ("chain", "fullchain.pem", chain, MAX_MANUAL_CHAIN),
            ("key", "privkey.pem", key, MAX_MANUAL_KEY),
        ):
            if not isinstance(value, str) or not value.isascii() or not 0 < len(value) <= limit or "\0" in value:
                raise _invalid(field, f"Enter an ASCII PEM file of at most {limit} bytes.")
            files[name] = value.encode("ascii")
        entries = [
            {"path": name, "size": len(data), "digest": f"sha256:{hashlib.sha256(data).hexdigest()}"}
            for name, data in files.items()
        ]
        manifest = json.dumps({"schema_version": 1, "files": entries}, separators=(",", ":")).encode()
        digest = f"sha256:{hashlib.sha256(manifest).hexdigest()}"
        identifier = "tls-" + hashlib.sha256(f"{revision}:{digest}".encode()).hexdigest()[:32]
        params = {
            "certificate": {"artifact_id": identifier, "digest": digest},
            "targets": ["kumomta", "dovecot"],
            "expected_revision": revision,
        }
        with self.management.broker_change(Need.INSTALL, "setup.certificate", draft["host_name"]):
            return self._publish_staged(broker, identifier, files | {"manifest.json": manifest}, params, revision)

    def _publish_staged(self, broker, identifier: str, files: dict, params: dict, revision: int) -> dict:
        root = None
        try:
            root = os.open(self.staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(root)
            if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IRWXO):
                raise ManagementError("setup_refused", "The certificate staging directory is unavailable.")
            os.mkdir(identifier, mode=0o700, dir_fd=root)
            failed = False
            try:
                directory = os.open(identifier, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                try:
                    for name, data in files.items():
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                        descriptor = os.open(name, flags, 0o600, dir_fd=directory)
                        with os.fdopen(descriptor, "wb") as stream:
                            stream.write(data)
                    reply = self._exchange(broker, Operation.CERTIFICATE_PUBLISH, params, identifier)
                    if reply.get("revision") != revision or reply.get("state") != "published":
                        raise ManagementError("setup_uncertain")
                    return {"revision": revision}
                finally:
                    os.close(directory)
            except BaseException:
                failed = True
                raise
            finally:
                self._clean_certificate(root, identifier, files, failed)
        except OSError:
            raise ManagementError("setup_refused", "The certificate staging directory is unavailable.") from None
        finally:
            if root is not None:
                os.close(root)

    @staticmethod
    def _clean_certificate(root: int, identifier: str, files: dict, failed: bool) -> None:
        cleanup_error = None
        for name in files:
            try:
                os.unlink(f"{identifier}/{name}", dir_fd=root)
            except FileNotFoundError:
                pass
            except OSError as error:
                cleanup_error = error
        try:
            os.rmdir(identifier, dir_fd=root)
        except OSError as error:
            cleanup_error = error
        if cleanup_error is not None:
            if not failed:
                raise cleanup_error
            log.warning("event=manual_certificate_staging_cleanup_failed")

    @staticmethod
    def _exchange(broker: BrokerClient, operation: Operation, params: dict, key: str) -> dict:
        try:
            reply = broker.exchange(operation, params, key)
        except BrokerRequestError:
            raise ManagementError("setup_refused") from None
        except BrokerUnavailableError:
            raise ManagementError("setup_uncertain") from None
        if reply.status == Status.SUCCEEDED:
            return reply.result
        if reply.status in (Status.ACCEPTED, Status.UNCERTAIN) or reply.retry == "same_key":
            raise ManagementError("setup_uncertain")
        # Broker diagnostics are deliberately not echoed on this secret-bearing route.
        raise ManagementError("setup_refused", "The privileged service refused the request. Check setup and retry.")

    async def seal(self, broker: BrokerClient, version: int, revision: int) -> dict:
        async with self._lock:
            return await self._finish(self._seal, broker, version, revision)

    def _seal(self, broker: BrokerClient, version: int, revision: int) -> dict:
        draft, _observed = self._installed_draft(broker, version, revision)
        with self.management.broker_change(Need.INSTALL, "setup.seal", draft["host_name"]):
            key = f"setup-seal-{revision}"
            reply = self._exchange(broker, Operation.SETUP_SEAL, {"expected_revision": revision}, key)
            observed = observe(broker)
            if (
                reply.get("setup") != "sealed"
                or observed is None
                or observed.get("setup_available") is not True
                or observed.get("setup") != "sealed"
                or observed.get("revision") != revision
            ):
                raise ManagementError("setup_uncertain")
            return {"revision": revision, "setup": "sealed"}

    def _recorded_install(self, broker: BrokerClient, draft: dict, observed: dict) -> int:
        with self.management.broker_change(Need.INSTALL, "setup.install", draft["host_name"]):
            return self._install(broker, draft, observed)

    def _install(self, broker: BrokerClient, draft: dict, observed: dict) -> int:
        version, key, expected = draft["version"], draft["install_key"], draft["install_expected"]
        if key is None:
            key, expected = uuid.uuid4().hex, observed["revision"] or 0
            self.store.note_setup(version, install_key=key, install_expected=expected)
        params = {
            "host_name": draft["host_name"],
            "mail_domain": draft["mail_domain"],
            "tls_mode": draft["tls_mode"],
            "expected_revision": expected,
        }
        if draft["tls_mode"] == "acme-http-01":
            params["acme"] = {
                "directory": draft["acme_directory"],
                "contact": draft["acme_contact"],
                "terms_agreed": True,
            }
        try:
            reply = broker.install_setup(params, key)
        except BrokerRequestError:
            self.store.note_setup(version, answered=True, install_key=None, install_expected=None)
            raise ManagementError("setup_refused") from None
        except BrokerUnavailableError:
            raise ManagementError("setup_uncertain") from None
        return self._installed(version, reply)

    def _installed(self, version: int, reply: BrokerReply) -> int:
        if reply.status == Status.SUCCEEDED:
            revision = reply.result["revision"]
            done = {"installed_revision": revision, "base_revision": revision}
            self.store.note_setup(version, answered=True, install_key=None, install_expected=None, **done)
            return revision
        if reply.status in (Status.ACCEPTED, Status.UNCERTAIN) or reply.retry == "same_key":
            raise ManagementError("setup_uncertain")
        self.store.note_setup(version, answered=True, install_key=None, install_expected=None)
        if reply.error_code == Code.GENERATION_CONFLICT:
            raise ManagementError("stale_revision", _STALE)
        reason = reply.error_message or str(reply.error_code)
        raise ManagementError("setup_refused", f"The privileged service refused the values: {reason}.")

    def _create_objects(self, draft: dict) -> None:
        management, name, version = self.management, draft["mail_domain"], draft["version"]
        created = json.loads(draft["created"])
        tenant_id = self._tenant_for(draft) or self._create_tenant(name)
        self.store.note_setup(version, tenant_id=tenant_id)

        def remember(kind: str, key: str) -> None:
            # Noted before it is made, so that an interruption cannot lose it.
            created.append(management.derived_id(kind, tenant_id, key))
            self.store.note_setup(version, created=json.dumps(created))

        owner = self.store.domain_owner(name)
        if not owner:
            revision, key = self._change(tenant_id)
            remember("domain", key)
            management.create_domain(tenant_id, name, revision, key)
            owner = self.store.domain_owner(name)
        domain_id = owner["id"]
        mailbox = self.store.address_holder(domain_id, POSTMASTER)
        if not mailbox:
            management.create_mailbox(tenant_id, domain_id, POSTMASTER, 0, self._change(tenant_id))
            mailbox = self.store.address_holder(domain_id, POSTMASTER)
        if draft["password_hash"]:
            change = self._change(tenant_id)
            management.set_mailbox_verifier(tenant_id, mailbox["id"], draft["password_hash"], change)
            self.store.note_setup(version, password_hash=None)
        wanted = [draft["abuse_target"] or f"{POSTMASTER}@{name}"]
        abuse = self.store.address_holder(domain_id, ABUSE)
        if not abuse:
            change = self._change(tenant_id)
            remember("alias", change[1])
            management.create_alias(tenant_id, domain_id, ABUSE, wanted, change)
        elif abuse["id"] in created and self._targets(tenant_id, abuse["id"]) != wanted:
            management.set_alias_targets(tenant_id, abuse["id"], wanted, self._change(tenant_id))
        if not owner["enabled"]:
            management.set_domain_enabled(tenant_id, domain_id, True, *self._change(tenant_id))
        self._disable_earlier(draft, created, domain_id)

    def _disable_earlier(self, draft: dict, created: list[str], current: str) -> None:
        """Disable once what an earlier confirm made for a mail domain that was corrected since."""
        # The current domain may be corrected away again later, so it is no longer done with.
        retired = [found for found in json.loads(draft["retired"]) if found != current]
        for domain in self.store.domains_by_id(created):
            if domain["id"] == current or domain["id"] in retired:
                continue
            if domain["enabled"]:
                try:
                    change = self._change(domain["tenant_id"])
                    self.management.set_domain_enabled(domain["tenant_id"], domain["id"], False, *change)
                except ManagementError as error:
                    # Another alias relies on it; the status page then names it as still enabled.
                    if error.code != "mandatory_address_dependency":
                        raise
                    continue
            retired.append(domain["id"])
            self.store.note_setup(draft["version"], retired=json.dumps(retired))
        self.store.note_setup(draft["version"], retired=json.dumps(retired))

    def _create_tenant(self, name: str) -> str:
        tenant_id = uuid.uuid4().hex
        self.store.create_tenant(tenant_id, name[:MAX_TENANT_NAME])
        return tenant_id

    def _change(self, tenant_id: str) -> tuple[int, str]:
        return self.management.tenant(tenant_id)["revision"], uuid.uuid4().hex
