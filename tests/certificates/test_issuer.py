#!/usr/bin/env python3
#
# tests/certificates/test_issuer.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Resuming a finalizing order, with the real ACME library over a scripted CA."""

import unittest
from unittest import mock

import pytest
from acme import client, messages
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
    monkeypatch.setattr(Issuer, "_connect", lambda *_: (acme, network))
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
