"""The image downloader consumes locked HTTPS artifacts without partial publication."""

import hashlib
import importlib.util
import io
import json
import stat
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

import pytest

SOURCE = Path(__file__).resolve().parents[2] / "docker" / "fetch.py"
SPEC = importlib.util.spec_from_file_location("jfm_artifact_fetch", SOURCE)
fetch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetch)
check = unittest.TestCase()
LOCK = json.loads((SOURCE.parent / "engine-artifacts.json").read_text())
LOCKED_ARTIFACTS = [
    pytest.param(artifact, id=f"{component}-{architecture}")
    for section in ("engines", "runtime_tools")
    for component, entry in LOCK[section].items()
    for architecture, artifact in entry.get("artifacts", {}).items()
]


class Reply(io.BytesIO):
    def __init__(self, body=b"", status=200, location=None):
        super().__init__(body)
        self.status = status
        self.location = location
        self.read_sizes = []

    def getheader(self, name):
        check.assertEqual(name, "Location")
        return self.location

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


def locked(tmp_path, *, arch="amd64", component="sample", body=b"payload", runtime_tool=False):
    artifact = {
        "url": "https://packages.example.test/component.deb",
        "size": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    manifest = {"engines": {}, "runtime_tools": {}}
    manifest["runtime_tools" if runtime_tool else "engines"][component] = {"artifacts": {arch: artifact}}
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(manifest))
    return path, artifact


@pytest.mark.parametrize("arch", ["amd64", "arm64", "source", "any"])
@pytest.mark.parametrize("runtime_tool", [False, True])
def test_verified_download_uses_one_request_and_atomic_output(tmp_path, arch, runtime_tool):
    lock, _ = locked(tmp_path, arch=arch, runtime_tool=runtime_tool)
    output = tmp_path / "output"
    reply = Reply(b"payload")
    with patch.object(fetch.http.client, "HTTPSConnection") as connection:
        connection.return_value.getresponse.return_value = reply
        fetch.main(str(lock), "sample", arch, str(output))
        connection.assert_called_once_with("packages.example.test", None, timeout=300)
        connection.return_value.request.assert_called_once_with(
            "GET", "/component.deb", headers={"User-Agent": "jfm-build"}
        )
        connection.return_value.close.assert_called_once()
    check.assertEqual((output / "component.deb").read_bytes(), b"payload")
    info = (output / "component.deb").stat()
    check.assertEqual(info.st_mtime_ns, 0)
    check.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
    check.assertEqual(sorted(p.name for p in output.iterdir()), ["component.deb"])


@pytest.mark.parametrize("artifact", LOCKED_ARTIFACTS)
def test_locked_artifact_names_can_publish_verified_bytes(tmp_path, artifact):
    body = b"synthetic-package"
    parts = urlsplit(artifact["url"])
    name = unquote(parts.path.rsplit("/", 1)[-1])
    with patch.object(fetch.http.client, "HTTPSConnection") as connection:
        connection.return_value.getresponse.return_value = Reply(body)
        fetch.download(artifact["url"], len(body), hashlib.sha256(body).hexdigest(), tmp_path)
        connection.return_value.request.assert_called_once_with("GET", parts.path, headers={"User-Agent": "jfm-build"})
    check.assertEqual((tmp_path / name).read_bytes(), body)
    check.assertEqual([path.name for path in tmp_path.iterdir()], [name])


@pytest.mark.parametrize(
    "url",
    [
        "http://packages.example.test/a.deb",
        "file:///etc/passwd",
        "ftp://packages.example.test/a.deb",
        "https://user:secret@packages.example.test/a.deb",
        "https:///a.deb",
        "https://packages.example.test/a.deb#fragment",
        "https://packages.example.test/\na.deb",
        "https://packages.example.test/",
        "https://packages.example.test/%2e%2e",
        "https://packages.example.test/%2fescape",
        "https://packages.example.test/%00a.deb",
        "https://packages.example.test/a%5cb.deb",
        "https://packages.example.test/a%0ab.deb",
        "https://packages.example.test/a%3bb.deb",
        "https://packages.example.test:70000/a.deb",
        "https://packages.example.test:invalid/a.deb",
        "https://[invalid/a.deb",
    ],
)
def test_unsafe_url_rejected_before_connecting(tmp_path, url):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        fetch.download(url, 0, hashlib.sha256(b"").hexdigest(), tmp_path / "output")
    connection.assert_not_called()
    check.assertFalse((tmp_path / "output").exists())


@pytest.mark.parametrize(
    "location",
    ["http://other.example.test/a.deb", "file:///etc/passwd", "https://user:secret@other.example.test/a.deb"],
)
def test_redirect_cannot_downgrade_or_add_credentials(tmp_path, location):
    reply = Reply(status=302, location=location)
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        connection.return_value.getresponse.return_value = reply
        fetch.download("https://packages.example.test/a.deb", 1, "0" * 64, tmp_path / "output")
    check.assertEqual(connection.call_count, 1)
    connection.return_value.close.assert_called_once()


@pytest.mark.parametrize(
    "location",
    ["/mirror/artifact", "https://cdn.example.test/artifact", "https://cdn.example.test/artifact?token=test"],
)
def test_https_redirect_keeps_locked_output_name(tmp_path, location):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection:
        connection.return_value.getresponse.side_effect = [Reply(status=302, location=location), Reply(b"ok")]
        fetch.download("https://packages.example.test/a.deb", 2, hashlib.sha256(b"ok").hexdigest(), tmp_path)
    check.assertEqual((tmp_path / "a.deb").read_bytes(), b"ok")
    check.assertEqual(connection.call_count, 2)
    check.assertEqual(connection.return_value.close.call_count, 2)
    if "?" in location:
        connection.return_value.request.assert_called_with(
            "GET", "/artifact?token=test", headers={"User-Agent": "jfm-build"}
        )


@pytest.mark.parametrize("body", [b"bad", b"lo", b"too-long"])
def test_bad_size_or_digest_preserves_existing_artifact(tmp_path, body):
    artifact = tmp_path / "a.deb"
    artifact.write_bytes(b"previous-valid")
    reply = Reply(body)
    expected = b"yes"
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        connection.return_value.getresponse.return_value = reply
        fetch.download(
            "https://packages.example.test/a.deb", len(expected), hashlib.sha256(expected).hexdigest(), tmp_path
        )
    check.assertEqual(artifact.read_bytes(), b"previous-valid")
    check.assertEqual(sorted(p.name for p in tmp_path.iterdir()), ["a.deb"])
    check.assertTrue(all(0 < size <= len(expected) + 1 for size in reply.read_sizes))


def test_failed_transfer_cleans_temporary_file(tmp_path):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(OSError):
        connection.return_value.getresponse.return_value.status = 200
        connection.return_value.getresponse.return_value.read.side_effect = [b"ab", OSError("synthetic disconnect")]
        fetch.download("https://packages.example.test/a.deb", 3, "0" * 64, tmp_path)
    check.assertEqual(list(tmp_path.iterdir()), [])
    connection.return_value.close.assert_called_once()


def test_redirect_limit_is_bounded(tmp_path):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        connection.return_value.getresponse.return_value = Reply(status=302, location="/again")
        fetch.download("https://packages.example.test/a.deb", 1, "0" * 64, tmp_path)
    check.assertEqual(connection.call_count, fetch.MAX_REDIRECTS + 1)
    check.assertEqual(list(tmp_path.iterdir()), [])


@pytest.mark.parametrize("status", [301, 404, 500])
def test_invalid_status_or_missing_redirect_location_fails(tmp_path, status):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        connection.return_value.getresponse.return_value = Reply(status=status)
        fetch.download("https://packages.example.test/a.deb", 1, "0" * 64, tmp_path)
    check.assertEqual(list(tmp_path.iterdir()), [])


@pytest.mark.parametrize("size,digest", [(-1, "0" * 64), (True, "0" * 64), (1, "not-a-digest")])
def test_invalid_integrity_metadata_fails_before_network(tmp_path, size, digest):
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        fetch.download("https://packages.example.test/a.deb", size, digest, tmp_path)
    connection.assert_not_called()


@pytest.mark.parametrize("runtime_tool", [False, True])
def test_missing_component_and_architecture_fail_without_download(tmp_path, runtime_tool):
    lock, _ = locked(tmp_path, runtime_tool=runtime_tool)
    with patch.object(fetch.http.client, "HTTPSConnection") as connection:
        for component, arch in (("missing", "amd64"), ("sample", "arm64")):
            with pytest.raises(fetch.FetchError):
                fetch.main(str(lock), component, arch, str(tmp_path / "output"))
    connection.assert_not_called()


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_age_uses_only_the_exact_locked_runtime_artifact(tmp_path, arch):
    with patch.object(fetch, "download") as download:
        fetch.main(str(SOURCE.parent / "engine-artifacts.json"), "age", arch, str(tmp_path))
    artifact = LOCK["runtime_tools"]["age"]["artifacts"][arch]
    download.assert_called_once_with(artifact["url"], artifact["size"], artifact["sha256"], tmp_path)


@pytest.mark.parametrize("arch", ["any", "source", "arm"])
def test_age_has_no_implicit_architecture_fallback(tmp_path, arch):
    with patch.object(fetch, "download") as download, pytest.raises(fetch.FetchError):
        fetch.main(str(SOURCE.parent / "engine-artifacts.json"), "age", arch, str(tmp_path))
    download.assert_not_called()


@pytest.mark.parametrize("arch", ["source", "any"])
def test_no_implicit_fallback_for_wrong_architecture(tmp_path, arch):
    lock, _ = locked(tmp_path, arch=arch)
    with patch.object(fetch.http.client, "HTTPSConnection") as connection, pytest.raises(fetch.FetchError):
        fetch.main(str(lock), "sample", "amd64", str(tmp_path / "output"))
    connection.assert_not_called()


def test_exact_architecture_downloads_only_one_artifact(tmp_path):
    lock, artifact = locked(tmp_path)
    data = json.loads(lock.read_text())
    data["engines"]["sample"]["artifacts"]["source"] = artifact | {"url": "https://example.test/source.tar.gz"}
    lock.write_text(json.dumps(data))
    with patch.object(fetch, "download") as download:
        fetch.main(str(lock), "sample", "amd64", str(tmp_path / "output"))
    download.assert_called_once_with(artifact["url"], artifact["size"], artifact["sha256"], tmp_path / "output")


def test_image_only_component_has_bounded_missing_error(tmp_path):
    with pytest.raises(fetch.FetchError, match="no locked artifact"):
        fetch.main(str(SOURCE.parent / "engine-artifacts.json"), "valkey", "amd64", str(tmp_path))


@pytest.mark.parametrize("arguments", [[], ["lock", "component"], ["a"] * 5])
def test_cli_argument_errors_do_not_traceback(arguments, capsys):
    check.assertEqual(fetch.cli(arguments), 1)
    error = capsys.readouterr().err
    check.assertIn("usage:", error)
    check.assertNotIn("Traceback", error)


@pytest.mark.parametrize("error", [OSError("synthetic-private-value"), KeyError("synthetic-private-value")])
def test_cli_does_not_expose_raw_exception_values(tmp_path, error, capsys):
    with patch.object(fetch, "main", side_effect=error):
        check.assertEqual(fetch.cli(["lock", "sample", "amd64", str(tmp_path)]), 1)
    output = capsys.readouterr().err
    check.assertIn("Artifact download failed", output)
    check.assertNotIn("synthetic-private-value", output)
