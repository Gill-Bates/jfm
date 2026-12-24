#!/usr/bin/env python3
#
# tests/certificates/test_issuer.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Resuming a finalizing order, with the real ACME library over a scripted CA."""

import unittest
from unittest import mock

import josepy as jose
import pytest
import requests
from acme import client, errors, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.certificates.issuer import ORDER, IssueError, Issuer
from app.certificates.store import Store

check = unittest.TestCase()
HOST = "mail.example.test"
CA = "https://ca.example.test"


class Response:
    def __init__(self, body=None, text=""):
        self.status_code, self.headers, self.links = 201, {"Location": f"{CA}/account"}, {}
        self.text, self._body = text, body or {}

    def json(self):
        return self._body


class Network:
    retry_after = None
    throttled = False
    account = None
    key = None

    def __init__(self, statuses):
        self.statuses = statuses
        self.posted = []

    def post(self, url, *_args, **_options):
        self.posted.append(url.removeprefix(CA))
        if url.endswith("/finalize"):
            raise messages.Error.with_code("orderNotReady")
        if url.endswith("/order"):
            return Response({"status": self.statuses.pop(0), "certificate": f"{CA}/certificate"})
        return Response(text="chain")


def resume(tmp_path, monkeypatch, *statuses):
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    store = Store(tmp_path)
    record = {"directory": "letsencrypt", "host_name": HOST, "uri": f"{CA}/order", "key": "key"}
    store.save(ORDER, record | {"finalize": f"{CA}/finalize", "csr": csr.decode()})
    network = Network(list(statuses))
    directory = messages.Directory({"newAccount": f"{CA}/new-account", "newNonce": f"{CA}/nonce"})
    acme = client.ClientV2(directory, network)
    monkeypatch.setattr(Issuer, "_network", lambda *_: network)
    monkeypatch.setattr(Issuer, "_client", lambda *_: acme)
    responder = mock.Mock()
    return store, network, lambda: Issuer(store, responder).issue("letsencrypt", HOST, "a@example.test")


@pytest.mark.parametrize("statuses", [("valid",), ("processing", "valid")])
def test_a_finalized_order_is_downloaded_without_a_new_one(tmp_path, monkeypatch, statuses):
    _, network, issue = resume(tmp_path, monkeypatch, *statuses)
    check.assertEqual(issue(), (b"chain", b"key"))
    check.assertNotIn("/new-order", network.posted)


def test_an_invalid_order_without_a_reason_is_given_up(tmp_path, monkeypatch):
    store, _, issue = resume(tmp_path, monkeypatch, "invalid")
    with pytest.raises(IssueError):
        issue()
    check.assertIsNone(store.read(ORDER))


@pytest.mark.parametrize("failure", [jose.DeserializationError("x"), TypeError(), KeyError(), OverflowError()])
def test_a_malformed_renewal_answer_is_an_issue_error(tmp_path, monkeypatch, failure):
    acme = mock.Mock()
    acme.renewal_time.side_effect = failure
    monkeypatch.setattr(Issuer, "_client", lambda *_: acme)
    with pytest.raises(IssueError):
        Issuer(Store(tmp_path), mock.Mock()).renewal_info("letsencrypt", b"chain")


def test_a_refused_directory_request_keeps_the_rate_limit(tmp_path, monkeypatch):
    def refused(_issuer, _directory, network):
        network.throttled, network.retry_after = True, 1234.0
        raise errors.ClientError

    monkeypatch.setattr(Issuer, "_client", refused)
    with pytest.raises(IssueError) as raised:
        Issuer(Store(tmp_path), mock.Mock()).issue("letsencrypt", HOST, "a@example.test")
    check.assertEqual((raised.value.error, raised.value.retry_after), ("rate_limited", 1234.0))


@pytest.mark.parametrize(("failure", "kept"), [(requests.ConnectionError(), True), (errors.Error("invalid"), False)])
def test_the_key_is_saved_before_finalizing_and_an_invalid_order_dropped(tmp_path, monkeypatch, failure, kept):
    store = Store(tmp_path)
    acme = mock.Mock()
    acme.new_order.return_value.authorizations = []
    order = acme.poll_authorizations.return_value
    order.uri, order.body.finalize = f"{CA}/order", f"{CA}/finalize"

    def finalize(*_):
        check.assertIn("PRIVATE KEY", store.load(ORDER)["key"])
        raise failure

    acme.finalize_order.side_effect = finalize
    monkeypatch.setattr(Issuer, "_client", lambda *_: acme)
    with pytest.raises(IssueError):
        Issuer(store, mock.Mock()).issue("letsencrypt", HOST, "a@example.test")
    check.assertEqual(store.read(ORDER) is not None, kept)


def test_a_stale_ready_order_is_kept_when_the_ca_answers_order_not_ready(tmp_path, monkeypatch):
    store, network, issue = resume(tmp_path, monkeypatch, "ready")
    with pytest.raises(IssueError) as raised:
        issue()
    check.assertEqual(network.posted.count("/finalize"), 2)
    check.assertEqual(raised.value.error, "internal_error")
    check.assertIsNotNone(store.read(ORDER))
