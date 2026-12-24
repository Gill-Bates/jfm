#
# app/certificates/issuer.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""One order through the `acme` library of the Certbot project; no protocol code of our own."""

import datetime
from typing import Any

import josepy as jose
import requests
from acme import challenges, client, errors, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .challenge import Responder
from .store import Store

DIRECTORIES = {
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
}
NETWORK_TIMEOUT = 20
ORDER_SECONDS = 180
USER_AGENT = "jfm-cert"
ORDER = "order.json"
# RFC 8555 error types -> certificate.report errors; any other one is the CA refusing.
_ERRORS = {
    "rateLimited": "rate_limited",
    "dns": "dns_mismatch",
    "connection": "port80_unreachable",
    "serverInternal": "internal_error",
    "badNonce": "internal_error",
}


class IssueError(RuntimeError):
    def __init__(self, error: str, retry_after: float | None = None) -> None:
        super().__init__(error)
        self.error = error
        self.retry_after = retry_after


class _Network(client.ClientNetwork):
    """Keeps the Retry-After of a refusal, which the library's errors drop."""

    retry_after: float | None = None

    def _send_request(self, method: str, url: str, *args: Any, **kwargs: Any) -> requests.Response:
        response = super()._send_request(method, url, *args, **kwargs)
        if response.status_code in (429, 503) and "Retry-After" in response.headers:
            self.retry_after = client.ClientV2.retry_after(response, 0).timestamp()
        return response


def _private_pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def report_error(error: messages.Error) -> str:
    if not error.typ.startswith(messages.ERROR_PREFIX):
        return "internal_error"
    return _ERRORS.get(error.code or "", "ca_refused")


class Issuer:
    def __init__(
        self,
        store: Store,
        responder: Responder,
        directories: dict[str, str] | None = None,
        ca_bundle: str | None = None,
    ) -> None:
        self._store = store
        self._responder = responder
        self._directories = directories or DIRECTORIES
        self._ca_bundle = ca_bundle

    def _account_key(self, directory: str) -> jose.JWKRSA:
        name = f"account-{directory}.pem"
        data = self._store.read(name)
        if data is None:
            data = _private_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
            self._store.write(name, data)
        return jose.JWKRSA(key=serialization.load_pem_private_key(data, None))

    def _connect(self, directory: str) -> tuple[client.ClientV2, _Network]:
        network = _Network(self._account_key(directory), user_agent=USER_AGENT, timeout=NETWORK_TIMEOUT)
        # No proxy or CA variable may redirect the worker.
        network.session.trust_env = False
        if self._ca_bundle:
            network.verify_ssl = self._ca_bundle
        url = self._directories[directory]
        return client.ClientV2(client.ClientV2.get_directory(url, network), network), network

    def _register(self, acme: client.ClientV2, contact: str) -> None:
        try:
            acme.new_account(messages.NewRegistration.from_data(email=contact, terms_of_service_agreed=True))
        except errors.ConflictError as error:
            acme.net.account = messages.RegistrationResource(body=messages.Registration(), uri=error.location)

    def renewal_info(self, directory: str, chain: bytes) -> tuple[float | None, float]:
        """ARI: when to renew, or None without ARI, and when to ask again."""
        network = None
        try:
            acme, network = self._connect(directory)
            moment, again = acme.renewal_time(chain)
        except (errors.Error, messages.Error, requests.RequestException, ValueError) as error:
            raise IssueError("internal_error", network.retry_after if network else None) from error
        return (moment.timestamp() if moment else None), again.timestamp()

    def issue(self, directory: str, host_name: str, contact: str) -> tuple[bytes, bytes]:
        """A new chain and key; an order that was already finalizing is resumed instead."""
        network = None
        try:
            acme, network = self._connect(directory)
            self._register(acme, contact)
            resumed = self._resume(acme, directory, host_name)
            if resumed is not None:
                return resumed
            return self._order(acme, directory, host_name)
        except messages.Error as error:
            raise IssueError(report_error(error), network.retry_after if network else None) from error
        except errors.ValidationError as error:
            found = [c.error for a in error.failed_authzrs for c in a.body.challenges if c.error is not None]
            raise IssueError(report_error(found[0]) if found else "internal_error") from error
        except errors.IssuanceError as error:
            raise IssueError(report_error(error.error)) from error
        except (errors.Error, requests.RequestException, jose.Error, ValueError, KeyError) as error:
            raise IssueError("internal_error", network.retry_after if network else None) from error
        finally:
            self._responder.clear()

    def _resume(self, acme: client.ClientV2, directory: str, host_name: str) -> tuple[bytes, bytes] | None:
        order = self._store.load(ORDER)
        if (order.get("directory"), order.get("host_name")) != (directory, host_name):
            return None
        resource = messages.OrderResource(
            body=messages.Order(finalize=order["finalize"]),
            uri=order["uri"],
            authorizations=[],
            csr_pem=order["csr"].encode(),
        )
        try:
            return self._finish(acme.finalize_order(resource, self._deadline()), order["key"])
        except errors.IssuanceError:
            self._store.delete(ORDER)
            raise
        except messages.Error as error:
            # The CA forgot or refused it; only a new order can follow.
            if report_error(error) == "ca_refused":
                self._store.delete(ORDER)
            raise
        except errors.Error as error:
            # The library raises its bare base class only for an invalid order that names no reason.
            if type(error) is errors.Error:
                self._store.delete(ORDER)
            raise

    def _order(self, acme: client.ClientV2, directory: str, host_name: str) -> tuple[bytes, bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host_name)]), critical=False)
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )
        order = acme.new_order(csr)
        for authorization in order.authorizations:
            if authorization.body.status == messages.STATUS_VALID:
                continue
            challenge = next((c for c in authorization.body.challenges if isinstance(c.chall, challenges.HTTP01)), None)
            if challenge is None:
                raise IssueError("ca_refused")
            response, validation = challenge.response_and_validation(acme.net.key)
            self._responder.publish(challenge.chall.encode("token"), validation)
            acme.answer_challenge(challenge, response)
        deadline = self._deadline()
        order = acme.poll_authorizations(order, deadline)
        private = _private_pem(key).decode()
        # From here on the CA may issue, so the key has to survive a crash.
        record = {"directory": directory, "host_name": host_name, "uri": order.uri, "key": private}
        self._store.save(ORDER, record | {"finalize": order.body.finalize, "csr": csr.decode()})
        return self._finish(acme.finalize_order(order, deadline), private)

    def _finish(self, order: messages.OrderResource, key: str) -> tuple[bytes, bytes]:
        return order.fullchain_pem.encode(), key.encode()

    @staticmethod
    def _deadline() -> datetime.datetime:
        # The library compares with naive local time.
        local = datetime.datetime.now(datetime.UTC).astimezone().replace(tzinfo=None)
        return local + datetime.timedelta(seconds=ORDER_SECONDS)
