# -*- coding: utf-8 -*-

# SPDX-License-Identifier: MIT

"""Focused tests for certificate subject-key selection and reconciliation."""

from __future__ import absolute_import, division, print_function

import importlib.util
import os
import shlex
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import ansible.module_utils
import cryptography
from cryptography.hazmat.primitives import asymmetric

MODULE_UTILS = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "module_utils")
)
if MODULE_UTILS not in ansible.module_utils.__path__:
    ansible.module_utils.__path__.append(MODULE_UTILS)

from ansible.module_utils.certificate_lsr.providers import base, certmonger


class _FailJson(Exception):
    def __init__(self, kwargs):
        self.kwargs = kwargs
        super(_FailJson, self).__init__(kwargs.get("msg"))


class _ExitJson(Exception):
    def __init__(self, kwargs):
        self.kwargs = kwargs
        super(_ExitJson, self).__init__(kwargs.get("msg"))


class _FakeModule(object):
    def __init__(self, params, check_mode=False):
        self.params = params
        self.check_mode = check_mode
        self.commands = []

    def debug(self, _message):
        pass

    def fail_json(self, **kwargs):
        raise _FailJson(kwargs)

    def exit_json(self, **kwargs):
        raise _ExitJson(kwargs)

    def get_bin_path(self, name, required=False):
        return "/usr/bin/" + name

    def run_command(self, command, **kwargs):
        self.commands.append((list(command), kwargs))
        return 0, "", ""

    def set_fs_attributes_if_different(self, attrs, changed, diff):
        return changed


class _FakeDBus(object):
    def __init__(self, supported=None):
        self.supported = supported if supported is not None else [
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
        ]
        self.calls = 0

    def get_supported_key_types(self):
        self.calls += 1
        return self.supported


class _Key44(object):
    pass


class _Key65(object):
    pass


class _Key87(object):
    pass


FAKE_MLDSA = types.SimpleNamespace(
    MLDSA44PublicKey=_Key44,
    MLDSA65PublicKey=_Key65,
    MLDSA87PublicKey=_Key87,
    is_supported=lambda: True,
)


def _isolated_base_with_mldsa():
    """Load a separate provider module, including on pre-ML-DSA hosts."""
    spec = importlib.util.spec_from_file_location(
        "certificate_key_type_test_base", os.path.join(MODULE_UTILS, "certificate_lsr", "providers", "base.py")
    )
    loaded = importlib.util.module_from_spec(spec)
    with mock.patch.object(asymmetric, "mldsa", FAKE_MLDSA, create=True):
        spec.loader.exec_module(loaded)
    return loaded


def _proxy(module, **values):
    proxy = base.CertificateProxy(module)
    proxy.cert_data = values
    return proxy


def _flag_value(command, flag):
    return command[command.index(flag) + 1]


class TestCertificateRequestDefaults(unittest.TestCase):
    def test_usage_defaults_and_explicit_lists(self):
        spec = importlib.util.spec_from_file_location(
            "certificate_key_type_test_request",
            os.path.join(MODULE_UTILS, "..", "library", "certificate_request.py"),
        )
        request = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(request)
        cases = (
            (None, None, ["digitalSignature", "keyEncipherment"]),
            ("RSA", None, ["digitalSignature", "keyEncipherment"]),
            ("ML-DSA-65", None, ["digitalSignature"]),
            ("ML-DSA-44", [], []),
            ("ML-DSA-87", ["nonRepudiation"], ["nonRepudiation"]),
        )
        for key_type, supplied, expected in cases:
            with self.subTest(key_type=key_type, supplied=supplied):
                def initialize(instance, _spec, *args, **kwargs):
                    instance.params = {"key_type": key_type, "key_usage": supplied}

                with mock.patch.object(request.AnsibleModule, "__init__", autospec=True, side_effect=initialize):
                    module = request.CertificateRequestModule()
                self.assertEqual(module.params["key_usage"], expected)


class TestCertificateProxyKeyType(unittest.TestCase):
    def setUp(self):
        self.module = _FakeModule({})

    def test_omitted_type_and_size_preserve_legacy_comparison(self):
        requested = base.CertificateProxy.load_from_params(self.module, {})
        existing = _proxy(self.module, key_type="EC", key_size=256)
        self.assertEqual(existing, requested)
        requested = base.CertificateProxy.load_from_params(self.module, {"key_size": 2048})
        self.assertNotEqual(existing, requested)

    def test_explicit_type_requires_identifiable_subject_key(self):
        requested = base.CertificateProxy.load_from_params(self.module, {"key_type": "RSA"})
        with self.assertRaisesRegex(_FailJson, "Cannot identify"):
            _proxy(self.module, key_size=2048) == requested
        self.assertNotEqual(_proxy(self.module, key_type="EC"), requested)
        self.assertEqual(_proxy(self.module, key_type="RSA", key_size=2048), requested)

    def test_all_public_key_classes_and_absent_size(self):
        isolated = _isolated_base_with_mldsa()
        cases = [
            (mock.Mock(spec=isolated.rsa.RSAPublicKey), "RSA", 2048),
            (mock.Mock(spec=isolated.ec.EllipticCurvePublicKey), "EC", 256),
            (_Key44(), "ML-DSA-44", None),
            (_Key65(), "ML-DSA-65", None),
            (_Key87(), "ML-DSA-87", None),
        ]
        for public_key, expected, size in cases:
            with self.subTest(key_type=expected):
                if size is not None:
                    public_key.key_size = size
                parsed = mock.Mock()
                parsed.public_key.return_value = public_key
                with mock.patch.object(isolated.x509, "load_pem_x509_certificate", return_value=parsed), mock.patch.object(
                    isolated.CertificateProxy, "_get_info_from_x509", return_value={}
                ):
                    observed = isolated.CertificateProxy.load_from_pem(self.module, cert_pem=b"certificate")
                self.assertEqual(observed.cert_data["key_type"], expected)
                self.assertEqual(observed.cert_data["key_size"], size)
                parsed.public_key.assert_called_once_with()

    def test_csr_precedes_certificate(self):
        isolated = _isolated_base_with_mldsa()
        parsed = mock.Mock()
        parsed.public_key.return_value = _Key65()
        with mock.patch.object(isolated.x509, "load_pem_x509_csr", return_value=parsed) as load_csr, mock.patch.object(
            isolated.x509, "load_pem_x509_certificate"
        ) as load_cert, mock.patch.object(isolated.CertificateProxy, "_get_info_from_x509", return_value={}):
            observed = isolated.CertificateProxy.load_from_pem(self.module, b"cert", b"csr", True)
        self.assertEqual(observed.cert_data["key_type"], "ML-DSA-65")
        self.assertTrue(observed.cert_data["auto_renew"])
        self.assertEqual(load_csr.call_args.args[0], b"csr")
        load_cert.assert_not_called()

    def test_unsupported_subject_decoding_reports_prerequisite(self):
        for error in (base.UnsupportedAlgorithm("unsupported"), ValueError("unsupported"), base.InternalError("unsupported", [])):
            with self.subTest(error=type(error).__name__):
                parsed = mock.Mock()
                parsed.public_key.side_effect = error
                with mock.patch.object(base.x509, "load_pem_x509_certificate", return_value=parsed):
                    with self.assertRaisesRegex(_FailJson, "cryptography >= 49.0.0"):
                        base.CertificateProxy.load_from_pem(self.module, cert_pem=b"private data")

    def test_invalid_pem_still_raises_parsing_error(self):
        with mock.patch.object(base.x509, "load_pem_x509_certificate", side_effect=ValueError("invalid PEM")):
            with self.assertRaisesRegex(ValueError, "invalid PEM"):
                base.CertificateProxy.load_from_pem(self.module, cert_pem=b"invalid")

    def test_unsupported_pem_loader_reports_prerequisite_without_key_data(self):
        with mock.patch.object(base.x509, "load_pem_x509_csr", side_effect=base.UnsupportedAlgorithm("secret")):
            with self.assertRaises(_FailJson) as failure:
                base.CertificateProxy.load_from_pem(self.module, csr_pem=b"secret")
        self.assertIn("ML-DSA-capable backend", failure.exception.kwargs["msg"])
        self.assertNotIn("secret", failure.exception.kwargs["msg"])


class TestCertmongerKeyType(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="key type '")
        self.addCleanup(self.tmp.cleanup)
        self.name = os.path.join(self.tmp.name, "subject ' key")
        self.params = {
            "name": self.name,
            "directory": self.tmp.name,
            "provider_config_directory": self.tmp.name,
            "ca": "self-sign",
            "booted": False,
            "wait": True,
            "key_size": None,
            "key_type": None,
            "key_usage": ["digitalSignature"],
            "auto_renew": True,
            "__header": "# managed",
        }
        self.module = _FakeModule(self.params)
        self.provider = certmonger.CertificateRequestCertmongerProvider(self.module)
        self.provider._version = certmonger.CertificateVersion("0.80.1")
        self.dbus = _FakeDBus()
        self.provider._certmonger_dbus = self.dbus
        self.params["booted"] = True
        crypto_patch = mock.patch.object(cryptography, "__version__", "49.0.0")
        mldsa_patch = mock.patch.object(asymmetric, "mldsa", FAKE_MLDSA, create=True)
        crypto_patch.start()
        mldsa_patch.start()
        self.addCleanup(crypto_patch.stop)
        self.addCleanup(mldsa_patch.stop)

    def tracked(self, key_type="ML-DSA-65", with_key=True, issued=True):
        self.provider._certmonger_metadata = {
            "key-file": self.name + ".key", "nickname": "test", "ca": "local"
        }
        if with_key:
            with open(self.name + ".key", "w") as stream:
                stream.write("original key")
        self.provider._existing_certificate = _proxy(self.module, key_type=key_type) if issued else False

    def request_command(self):
        return self.module.commands[-1][0]

    def test_certmonger_dbus_queries_supported_types(self):
        api = mock.Mock()
        api.get_supported_key_types.return_value = ["ML-DSA-65"]
        bus = certmonger.CertmongerDBus.__new__(certmonger.CertmongerDBus)
        bus._certmonger_bus_obj = api
        self.assertEqual(bus.get_supported_key_types(), ["ML-DSA-65"])
        api.get_supported_key_types.assert_called_once_with(dbus_interface=bus.DBUS_CM_IF)

    def test_old_versions_are_rejected_before_mutation(self):
        self.params["key_type"] = "ML-DSA-65"
        for version in ("0.79.9", "0.80.0"):
            with self.subTest(version=version):
                self.provider._version = certmonger.CertificateVersion(version)
                with self.assertRaises(_FailJson) as failure:
                    self.provider.module_input_validation()
                self.assertIn("certmonger >= 0.80.1", failure.exception.kwargs["msg"])
                self.assertIn(version, failure.exception.kwargs["msg"])
                self.assertEqual(self.dbus.calls, 0)
                self.assertEqual(self.module.commands, [])

    def test_cryptography_version_and_backend_are_required(self):
        self.params["key_type"] = "ML-DSA-65"
        with mock.patch.object(cryptography, "__version__", "48.0.0"):
            with self.assertRaisesRegex(_FailJson, "installed version is 48.0.0"):
                self.provider.module_input_validation()
        with mock.patch.object(FAKE_MLDSA, "is_supported", return_value=False):
            with self.assertRaisesRegex(_FailJson, "ML-DSA-capable backend"):
                self.provider.module_input_validation()
        self.assertEqual(self.module.commands, [])
        self.assertEqual(self.dbus.calls, 0)

    def test_compiled_capability_and_nonbooted_defer(self):
        self.params["key_type"] = "ML-DSA-87"
        self.dbus.supported = ["ML-DSA-65"]
        with self.assertRaisesRegex(_FailJson, "does not support key_type ML-DSA-87"):
            self.provider.module_input_validation()
        self.assertEqual(self.dbus.calls, 1)
        self.params["booted"] = False
        self.provider.module_input_validation()
        self.assertEqual(self.dbus.calls, 1)

    def test_invalid_size_and_usages_fail_before_capability_check(self):
        self.params.update(key_type="ML-DSA-65", key_size=65)
        with self.assertRaisesRegex(_FailJson, "key_size must not be set for ML-DSA"):
            self.provider.module_input_validation()
        self.params.update(key_size=None, key_usage=["digitalSignature", "keyEncipherment"])
        with self.assertRaisesRegex(_FailJson, "keyEncipherment"):
            self.provider.module_input_validation()
        self.assertEqual(self.dbus.calls, 0)
        self.assertEqual(self.module.commands, [])

    def test_untracked_existing_key_and_dangling_link_are_untouched(self):
        self.params["key_type"] = "RSA"
        path = self.name + ".key"
        with open(path, "w") as stream:
            stream.write("original key")
        with self.assertRaisesRegex(_FailJson, "untracked existing key"):
            self.provider.module_input_validation()
        with open(path) as stream:
            self.assertEqual(stream.read(), "original key")
        os.unlink(path)
        os.symlink(os.path.join(self.tmp.name, "absent"), path)
        with self.assertRaisesRegex(_FailJson, "untracked existing key"):
            self.provider.module_input_validation()
        self.assertTrue(os.path.islink(path))
        self.assertEqual(self.module.commands, [])

    def test_tracked_missing_key_and_in_flight_request_fail(self):
        self.params["key_type"] = "RSA"
        self.tracked(with_key=False)
        with self.assertRaisesRegex(_FailJson, "without the private key"):
            self.provider.module_input_validation()
        with self.assertRaisesRegex(_FailJson, "without the private key"):
            self.provider.request_certificate()
        self.provider._existing_certificate = False
        with self.assertRaisesRegex(_FailJson, "wait for issuance or inspect certmonger"):
            self.provider.module_input_validation()
        self.assertEqual(self.module.commands, [])

    def test_tracked_unknown_key_type_is_rejected(self):
        self.params["key_type"] = "RSA"
        self.tracked(key_type=None)
        with self.assertRaisesRegex(_FailJson, "Cannot identify"):
            self.provider.module_input_validation()

    def test_new_request_uses_key_type_and_all_requested_attributes(self):
        self.params.update(
            key_type="ML-DSA-65", common_name="example.test", dns=["example.test"],
            ip=["192.0.2.1"], email=["admin@example.test"], issuer="CN=Issuer",
            principal=["service/host@EXAMPLE.TEST"], key_usage=["digitalSignature"],
            extended_key_usage=["id-kp-serverAuth"], run_before="before", run_after="after",
        )
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1:4], ["request", "-G", "ML-DSA-65"])
        for flag, value in (("-N", "CN=example.test"), ("-c", "local"), ("-X", "CN=Issuer"),
                            ("-D", "example.test"), ("-A", "192.0.2.1"),
                            ("-E", "admin@example.test"), ("-K", "service/host@EXAMPLE.TEST"),
                            ("-u", "digitalSignature"), ("-U", "1.3.6.1.5.5.7.3.1"),
                            ("-k", self.name + ".key"), ("-f", self.name + ".crt")):
            self.assertEqual(_flag_value(cmd, flag), value)
        self.assertIn("-w", cmd)
        self.assertIn("-r", cmd)
        self.assertEqual(_flag_value(cmd, "-B"), self.provider.pre_run_script_path)
        self.assertEqual(_flag_value(cmd, "-C"), self.provider.post_run_script_path)
        self.assertNotIn("-g", cmd)
        self.assertTrue(self.provider.changed)
        self.assertTrue(self.module.commands[-1][1]["check_rc"])

    def test_resubmit_preserves_key_and_rekey_carries_simultaneous_changes(self):
        self.tracked()
        self.params.update(
            key_type="ML-DSA-65", common_name="updated.test", issuer="CN=New", wait=False,
            dns=["updated.test"], ip=["192.0.2.2"], email=["new@example.test"],
            key_usage=["digitalSignature"], extended_key_usage=["id-kp-clientAuth"],
            run_before="before", run_after="after", auto_renew=False,
        )
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1], "resubmit")
        self.assertNotIn("-G", cmd)
        self.assertNotIn("-g", cmd)
        self.assertNotIn("-w", cmd)
        self.assertEqual(_flag_value(cmd, "-N"), "CN=updated.test")
        self.params.update(key_type="ML-DSA-87", wait=True)
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1:4], ["rekey", "-G", "ML-DSA-87"])
        for flag, value in (("-N", "CN=updated.test"), ("-c", "local"), ("-X", "CN=New"),
                            ("-D", "updated.test"), ("-A", "192.0.2.2"),
                            ("-E", "new@example.test"), ("-u", "digitalSignature"),
                            ("-U", "1.3.6.1.5.5.7.3.2"),
                            ("-B", self.provider.pre_run_script_path),
                            ("-C", self.provider.post_run_script_path)):
            self.assertEqual(_flag_value(cmd, flag), value)
        self.assertIn("-w", cmd)
        self.assertNotIn("-g", cmd)
        self.assertNotIn("-k", cmd)
        tracking = self.module.commands[-2][0]
        self.assertEqual(tracking[1], "start-tracking")
        self.assertIn("-R", tracking)

    def test_classical_rekey_from_mldsa_uses_safe_default_size(self):
        self.tracked()
        for key_type, size in (("RSA", "2048"), ("EC", "256")):
            with self.subTest(key_type=key_type):
                self.params.update(key_type=key_type, key_size=None)
                self.provider.request_certificate()
                cmd = self.request_command()
                self.assertEqual(cmd[1:4], ["rekey", "-G", key_type])
                self.assertEqual(_flag_value(cmd, "-g"), size)
        self.params.update(key_type="RSA", key_size=3072)
        self.provider.request_certificate()
        self.assertEqual(_flag_value(self.request_command(), "-g"), "3072")

    def test_omitted_type_retains_legacy_request_and_resubmit(self):
        self.params["key_size"] = 2048
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1], "request")
        self.assertNotIn("-G", cmd)
        self.assertEqual(_flag_value(cmd, "-g"), "2048")
        self.tracked(key_type="RSA")
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1], "resubmit")
        self.assertNotIn("-G", cmd)
        self.assertEqual(_flag_value(cmd, "-g"), "2048")

    def test_omitted_type_and_size_retain_legacy_command(self):
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1], "request")
        self.assertNotIn("-G", cmd)
        self.assertEqual(_flag_value(cmd, "-g"), "None")

    def test_omitted_type_on_tracked_mldsa_does_not_send_size(self):
        self.tracked()
        self.provider.request_certificate()
        cmd = self.request_command()
        self.assertEqual(cmd[1], "resubmit")
        self.assertNotIn("-G", cmd)
        self.assertNotIn("-g", cmd)
        self.params["key_size"] = 2048
        with self.assertRaisesRegex(_FailJson, "key_size cannot be applied"):
            self.provider.module_input_validation()

    def test_getcert_failure_is_not_suppressed(self):
        self.params["key_type"] = "ML-DSA-65"
        with mock.patch.object(self.module, "run_command", side_effect=RuntimeError("issuance failed")):
            with self.assertRaisesRegex(RuntimeError, "issuance failed"):
                self.provider.request_certificate()
        self.assertFalse(self.provider.changed)

    def test_first_boot_guard_is_quoted_and_protects_late_keys(self):
        self.params.update(booted=False, key_type="ML-DSA-65")
        with mock.patch.object(self.provider, "command_systemd") as deferred:
            self.provider.request_certificate()
        command = deferred.call_args.args[0]
        self.assertEqual(command[:2], ["/bin/sh", "-c"])
        self.assertEqual(command[3:5], ["sh", self.name + ".key"])
        self.assertEqual(command[5:9], ["/usr/bin/getcert", "request", "-G", "ML-DSA-65"])
        # Use the actual systemd serializer, but do not touch system files.
        file_open = mock.mock_open()
        with mock.patch("builtins.open", file_open), mock.patch.object(certmonger.os.path, "exists", return_value=True):
            self.provider.command_systemd(command)
        serialized = file_open().write.call_args.args[0]
        self.assertEqual(shlex.split(serialized), command)
        # Execute the serialized guard with a harmless command at an adversarial path.
        safe_command = command[:5] + ["/usr/bin/true"]
        shell_line = " ".join(shlex.quote(arg) for arg in safe_command)
        self.assertEqual(subprocess.call(["/bin/sh", "-c", shell_line]), 0)
        with open(self.name + ".key", "w") as stream:
            stream.write("late key")
        rejected = subprocess.run(["/bin/sh", "-c", shell_line], capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("untracked existing key", rejected.stderr)
        with open(self.name + ".key") as stream:
            self.assertEqual(stream.read(), "late key")
        os.unlink(self.name + ".key")
        os.symlink(os.path.join(self.tmp.name, "missing"), self.name + ".key")
        rejected = subprocess.run(["/bin/sh", "-c", shell_line], capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertTrue(os.path.islink(self.name + ".key"))

    def test_check_mode_type_change_alone_predicts_change(self):
        self.tracked()
        self.provider._existing_certificate = _proxy(
            self.module, key_type="ML-DSA-65", key_usage={"digitalSignature"}, auto_renew=True
        )
        self.params["key_type"] = "ML-DSA-87"
        self.module.check_mode = True
        cert_path = self.name + ".crt"
        with open(cert_path, "w") as stream:
            stream.write("original certificate")
        with self.assertRaises(_ExitJson) as result:
            self.provider.run(check_mode=True)
        self.assertTrue(result.exception.kwargs["changed"])
        with open(self.name + ".key") as stream:
            self.assertEqual(stream.read(), "original key")
        with open(cert_path) as stream:
            self.assertEqual(stream.read(), "original certificate")
        self.assertEqual(self.module.commands, [])
        self.params["key_type"] = "ML-DSA-65"
        self.provider._csr = None
        self.provider.changed = False
        with self.assertRaises(_ExitJson) as result:
            self.provider.run(check_mode=True)
        self.assertFalse(result.exception.kwargs["changed"])
        self.assertEqual(self.module.commands, [])

    def test_check_mode_predicts_rekey_without_mutating_files_or_hook(self):
        self.tracked()
        self.params.update(key_type="ML-DSA-87", run_before=None)
        self.module.check_mode = True
        cert_path = self.name + ".crt"
        with open(cert_path, "w") as stream:
            stream.write("original certificate")
        hook_path = self.provider.pre_run_script_path
        os.makedirs(os.path.dirname(hook_path))
        with open(hook_path, "w") as stream:
            stream.write("original hook")
        with self.assertRaises(_ExitJson) as result:
            self.provider.run(check_mode=True)
        self.assertTrue(result.exception.kwargs["changed"])
        for path, expected in ((self.name + ".key", "original key"), (cert_path, "original certificate"),
                               (hook_path, "original hook")):
            with open(path) as stream:
                self.assertEqual(stream.read(), expected)
        self.assertEqual(self.module.commands, [])

    def test_check_mode_still_rejects_unsupported_capability(self):
        self.params["key_type"] = "ML-DSA-44"
        self.dbus.supported = []
        self.module.check_mode = True
        with self.assertRaisesRegex(_FailJson, "does not support key_type ML-DSA-44"):
            self.provider.run(check_mode=True)
        self.assertEqual(self.module.commands, [])

    def test_check_mode_still_rejects_untracked_existing_key(self):
        self.params["key_type"] = "RSA"
        self.module.check_mode = True
        with open(self.name + ".key", "w") as stream:
            stream.write("original")
        with self.assertRaisesRegex(_FailJson, "untracked existing key"):
            self.provider.run(check_mode=True)
        with open(self.name + ".key") as stream:
            self.assertEqual(stream.read(), "original")
        self.assertEqual(self.module.commands, [])


if __name__ == "__main__":
    unittest.main()
