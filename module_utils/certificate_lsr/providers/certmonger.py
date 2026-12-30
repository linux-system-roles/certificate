# -*- coding: utf-8 -*-

# SPDX-License-Identifier: MIT

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import traceback

try:
    from shlex import quote as shell_quote
except ImportError:
    from pipes import quote as shell_quote

# Yes, yes, yes - distutils is deprecated - but we still have to support
# older platforms which do not have packaging.version - so tell ansible-test
# with newer python to shut up
try:
    from packaging.version import Version as CertificateVersion
except ImportError:
    import warnings

    warnings.filterwarnings("ignore", category=DeprecationWarning)
    try:
        from distutils.version import StrictVersion as CertificateVersion
    except ImportError:
        HAS_PACKAGING = False
        PACKAGING_IMPORT_ERROR = traceback.format_exc()
    else:
        HAS_PACKAGING = True
        PACKAGING_IMPORT_ERROR = None
    # re-enable deprecation warnings for other code
    warnings.filterwarnings("default", category=DeprecationWarning)
else:
    HAS_PACKAGING = True
    PACKAGING_IMPORT_ERROR = None

try:
    import dbus
except ImportError:
    HAS_DBUS = False
    DBUS_IMPORT_ERROR = traceback.format_exc()
else:
    HAS_DBUS = True
    DBUS_IMPORT_ERROR = None

import os

from ansible.module_utils.certificate_lsr.providers import base


class CertmongerDBus:
    """Read Certmonger requests information from DBUS."""

    # pylint: disable=too-few-public-methods

    DBUS_CM_PATH = "/org/fedorahosted/certmonger"
    DBUS_CM_IF = "org.fedorahosted.certmonger"
    DBUS_CM_CA_IF = "org.fedorahosted.certmonger.ca"
    DBUS_CM_REQUEST_IF = "org.fedorahosted.certmonger.request"
    DBUS_PROPERTY_IF = "org.freedesktop.DBus.Properties"

    def __init__(self):
        self._sysbus = dbus.SystemBus()
        self._certmonger_bus_obj = self._sysbus.get_object(
            self.DBUS_CM_IF, self.DBUS_CM_PATH
        )

    def _get_ca_name_from_path(self, path):
        ca_bus_obj = self._sysbus.get_object(self.DBUS_CM_IF, path)
        return str(ca_bus_obj.get_nickname(dbus_interface=self.DBUS_CM_CA_IF))

    def _get_request_from_path(self, path):
        request_bus = self._sysbus.get_object(self.DBUS_CM_IF, path)
        request_interface = dbus.Interface(request_bus, self.DBUS_PROPERTY_IF)
        request_properties = request_interface.getAll(self.DBUS_CM_REQUEST_IF)
        ca_path = request_properties.get("ca").replace("requests", "cas")
        request_properties["ca"] = self._get_ca_name_from_path(ca_path)
        return dict(request_properties)

    def get_requests(self):
        """Return a list of Certmonger requests.

        Each Certmonger request is represented in a dict.
        """
        request_paths = self._certmonger_bus_obj.get_requests(
            dbus_interface=self.DBUS_CM_IF
        )
        return [
            self._get_request_from_path(request_path) for request_path in request_paths
        ]

    def get_supported_key_types(self):
        """Return the key types supported by the certmonger daemon."""
        return self._certmonger_bus_obj.get_supported_key_types(
            dbus_interface=self.DBUS_CM_IF
        )


class CertificateRequestCertmongerProvider(base.CertificateRequestBaseProvider):
    """Certmonger provider for certificate Linux System Role."""

    def __init__(self, *args, **kwargs):
        super(CertificateRequestCertmongerProvider, self).__init__(*args, **kwargs)
        self._version = None

        if self.module.params.get("booted"):
            self._certmonger_dbus = CertmongerDBus()
            self._certmonger_metadata = self._get_certmonger_request()
        else:
            self._certmonger_dbus = None
            # in a container build we assume a pristine state, i.e. no existing requests
            self._certmonger_metadata = {}

    @property
    def certmonger_version(self):
        """Return the certmonger version (the first found in PATH)."""
        if self._version is None:
            certmonger_bin = self.module.get_bin_path("certmonger", required=True)
            certmonger_version_cmd = [certmonger_bin, "--version"]
            ret, out, err = self._run_command(certmonger_version_cmd, check_rc=False)
            if ret == 0 and not err:
                version_str = out.split(" ")[1]
                self._version = CertificateVersion(version_str)
            else:
                self.module.fail_json(
                    msg="Could not get certmonger version using '{0}'".format(
                        " ".join(certmonger_version_cmd),
                    )
                )

        return self._version

    def module_input_validation(self):
        """Validate module input."""
        principal = self.module.params.get("principal") or []
        ca = self.module.params.get("ca")
        key_type = self.module.params.get("key_type") or ""
        if key_type.startswith("ML-DSA-"):
            if self.module.params.get("key_size") is not None:
                self.module.fail_json(
                    msg="key_size must not be set for ML-DSA; select the parameter set using key_type"
                )
            allowed = {"digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"}
            invalid = set(self.module.params.get("key_usage") or []) - allowed
            if invalid:
                self.module.fail_json(
                    msg="ML-DSA key_usage permits only digitalSignature, nonRepudiation, "
                    "keyCertSign, cRLSign; remove: {0}".format(", ".join(sorted(invalid)))
                )

            version = self.certmonger_version
            if version < CertificateVersion("0.80.1"):
                self.module.fail_json(
                    msg="ML-DSA requires certmonger >= 0.80.1; installed version is {0}".format(
                        version
                    )
                )
            try:
                import cryptography
            except ImportError:
                self.module.fail_json(
                    msg="ML-DSA requires managed-node Python cryptography >= 49.0.0 "
                    "with an ML-DSA-capable backend; cryptography is not installed"
                )
            crypto_version = cryptography.__version__
            if CertificateVersion(crypto_version) < CertificateVersion("49.0.0"):
                self.module.fail_json(
                    msg="ML-DSA requires managed-node Python cryptography >= 49.0.0 "
                    "with an ML-DSA-capable backend; installed version is {0}".format(
                        crypto_version
                    )
                )
            try:
                from cryptography.hazmat.primitives.asymmetric import mldsa
            except ImportError:
                self.module.fail_json(
                    msg="ML-DSA requires managed-node Python cryptography >= 49.0.0 "
                    "with an ML-DSA-capable backend"
                )
            is_supported = getattr(mldsa, "is_supported", None)
            if is_supported is not None and not is_supported():
                self.module.fail_json(
                    msg="ML-DSA requires managed-node Python cryptography >= 49.0.0 "
                    "with an ML-DSA-capable backend; installed version is {0}".format(
                        crypto_version
                    )
                )
            if self.module.params.get("booted"):
                if key_type not in self._certmonger_dbus.get_supported_key_types():
                    self.module.fail_json(
                        msg="The installed certmonger does not support key_type {0}".format(
                            key_type
                        )
                    )

        if key_type:
            if self.exists_in_certmonger:
                if not self.existing_certificate:
                    self.module.fail_json(
                        msg="The tracked request has no issued certificate; wait for "
                        "issuance or inspect certmonger before selecting key_type"
                    )
                self._validate_tracked_key()
            elif os.path.lexists(self.certificate_key_path):
                self.module.fail_json(
                    msg="Cannot select key_type for an untracked existing key; "
                    "choose a new certificate name or remove the key explicitly"
                )
            if self.existing_certificate and not self.existing_certificate.cert_data.get(
                "key_type"
            ):
                self.module.fail_json(
                    msg="Cannot identify the existing certificate subject key type; "
                    "cannot safely select key_type"
                )
        elif (
            self.module.params.get("key_size") is not None
            and self.exists_in_certmonger
            and self.existing_certificate
            and (self.existing_certificate.cert_data.get("key_type") or "").startswith(
                "ML-DSA-"
            )
        ):
            self.module.fail_json(
                msg="key_size cannot be applied to an existing ML-DSA key; omit "
                "key_size or select a classical key_type"
            )

        # 'IPA' CA requires principal to be set
        if ca.lower() == "ipa" and not principal:
            self.module.fail_json(
                msg=("Principal parameter is mandatory for 'ipa' CA.")
            )

        # Validate principal format
        for single_principal in principal:
            try:
                primary, instance_realm = single_principal.split("/")
                instance, realm = instance_realm.split("@")
            except ValueError:
                invalid_principal = True
            else:
                invalid_principal = False

            if invalid_principal or not all([primary, instance, realm]):
                self.module.fail_json(
                    msg=(
                        "Invalid principal '{0}'. It should be formatted as "
                        "'primary/instance@REALM'".format(single_principal)
                    )
                )

    def _get_certmonger_request(self):
        """Search for certificate metadata in Certmonger using DBUS."""
        for request in self._certmonger_dbus.get_requests():
            if request["cert-file"] == self.certificate_file_path:
                self.module.debug(
                    "Certmonger Metadata for existing certificate: {0}".format(request)
                )
                return request
        return {}

    def get_existing_csr_pem_data(self):
        """Read CSR PEM data from certmonger metadata."""
        csr = self._certmonger_metadata.get("csr")
        if not csr:
            return None
        return csr.encode("utf-8")

    def get_existing_certificate_auto_renew_flag(self):
        """Check if the existing certificate is configured for auto renew."""
        return bool(int(self._certmonger_metadata.get("autorenew", "0")))

    def _get_certmonger_ca_from_params(self):
        ca = self.module.params.get("ca")
        if ca == "self-sign":
            ca = "local"
        elif ca.upper() == "IPA":
            ca = "IPA"
        return ca

    def _get_certmonger_ca_for_existing_cert(self):
        return self._certmonger_metadata.get("ca")

    def _get_certmonger_issuer_from_params(self):
        return self.module.params.get("issuer")

    def _get_certmonger_issuer_for_existing_cert(self):
        return self._certmonger_metadata.get("template-issuer")

    @property
    def cert_needs_update(self):
        """Check if the existing_certificate needs update.

        Since the provider base class doesn't know about CA this method
        needs to add the verification for CA change.
        """
        needs_update = super(
            CertificateRequestCertmongerProvider, self
        ).cert_needs_update
        ca_from_params = self._get_certmonger_ca_from_params()
        ca_from_existing_cert = self._get_certmonger_ca_for_existing_cert()
        self.module.debug(
            "ca_from_params == ca_from_existing_cert: {0}".format(
                ca_from_params == ca_from_existing_cert
            )
        )

        issuer_from_params = self._get_certmonger_issuer_from_params()
        issuer_from_existing_cert = self._get_certmonger_issuer_for_existing_cert()
        issuer_needs_update = (
            issuer_from_params is not None
            and issuer_from_params != issuer_from_existing_cert
        )
        self.module.debug(
            "issuer_from_params == issuer_from_existing_cert: {0}".format(
                issuer_from_params == issuer_from_existing_cert
            )
        )

        if (
            needs_update
            or ca_from_params != ca_from_existing_cert
            or issuer_needs_update
        ):
            return True

        return False

    @property
    def exists_in_certmonger(self):
        """Check if certificate is tracked by certmonger."""
        if self._certmonger_metadata:
            return True
        return False

    def set_auto_renew(self, auto_renew):
        """Set the auto_renew flag using the appropriate getcert command."""
        if not self.exists_in_certmonger:
            # When creating a new cert just set the auto/no-auto renew param
            if auto_renew:
                command = ["-r"]
            else:
                command = ["-R"]
            return command

        # we should never get here in non-booted mode
        if not self.module.params.get("booted"):
            raise AssertionError("Should be unreachable in non-booted mode")

        # If certificate exists in certmonger it will require a different
        #   command to update the auto_renew flag
        getcert_bin = self.module.get_bin_path("getcert", required=True)
        track_command = [
            getcert_bin,
            "start-tracking",
            "-f",
            self.certificate_file_path,
        ]
        if auto_renew:
            track_command += ["-r"]
        else:
            track_command += ["-R"]
        self._run_command(track_command, check_rc=True)

        return []

    def _set_user_and_group_if_different(self):
        if not self.module.params.get("booted"):
            owner, group, mode = self._get_permissions()
            if not any([owner, group, mode]):
                return False
            if getattr(self.module, "check_mode", False):
                return True
            if owner:
                self.command_systemd(
                    [
                        "chown",
                        owner,
                        self.certificate_file_path,
                        self.certificate_key_path,
                    ]
                )
            if group:
                self.command_systemd(
                    [
                        "chgrp",
                        group,
                        self.certificate_file_path,
                        self.certificate_key_path,
                    ]
                )
            if mode:
                if isinstance(mode, int):
                    mode_str = "%o" % mode
                else:
                    mode_str = mode

                self.command_systemd(
                    [
                        "chmod",
                        mode_str,
                        self.certificate_file_path,
                        self.certificate_key_path,
                    ]
                )
            return True

        if self.module.params.get("wait"):
            return super(
                CertificateRequestCertmongerProvider,
                self,
            )._set_user_and_group_if_different()

        if self.module.params.get("owner") or self.module.params.get("group"):
            self.module.fail_json(
                msg=(
                    "Cannot set 'owner' or 'group' when "
                    "'wait=no' and provider='certmonger'."
                )
            )

        return False

    def _validate_tracked_key(self):
        # Reissuing without the private key can hang certmonger (RHEL-69043).
        keyfile = self._certmonger_metadata.get("key-file")
        if keyfile and not os.path.isfile(keyfile):
            self.module.fail_json(
                msg="Resubmitting a request without the private key file may hang "
                "certmonger. Please, stop monitoring certificate '{0}' before "
                "reissuing.".format(self._certmonger_metadata.get("nickname"))
            )

    def request_certificate(self):
        """Issue or update a certificate using certmonger."""
        # pylint: disable=useless-else-on-loop
        getcert_bin = self.module.get_bin_path("getcert", required=True)
        command = [getcert_bin]
        key_type = self.module.params.get("key_type")

        if self.exists_in_certmonger:
            self._validate_tracked_key()
            if key_type and key_type != self.existing_certificate.cert_data["key_type"]:
                command += ["rekey", "-G", key_type]
            else:
                command += ["resubmit"]
        else:
            if key_type and os.path.lexists(self.certificate_key_path):
                self.module.fail_json(
                    msg="Cannot select key_type for an untracked existing key; "
                    "choose a new certificate name or remove the key explicitly"
                )
            command += ["request"]
            if key_type:
                command += ["-G", key_type]

        # Set common name
        if self.csr.subject:
            command += ["-N", self.csr.subject]

        # Set CA
        command += ["-c", self._get_certmonger_ca_from_params()]

        # Set issuer
        if self.module.params.get("issuer"):
            command += ["-X", self.module.params.get("issuer")]

        # Wait for cert if required
        if self.module.params["wait"]:
            command += ["-w"]

        # Set certificate locations
        if not self.exists_in_certmonger:
            command += ["-k", self.certificate_key_path]
        command += ["-f", self.certificate_file_path]

        # Set Domains
        for dns in self.csr.dns:
            command += ["-D", dns]
        else:
            command += ["-D", ""]

        for ip in self.csr.ip:
            command += ["-A", str(ip)]
        else:
            command += ["-A", ""]

        for email in self.csr.email:
            command += ["-E", email]
        else:
            command += ["-E", ""]

        # Set auto_renew
        command += self.set_auto_renew(self.csr.auto_renew)

        # ML-DSA parameter sets are selected by -G, not the bit-size option.
        key_size = self.module.params.get("key_size")
        effective_key_type = key_type
        if self.exists_in_certmonger and self.existing_certificate:
            observed_type = self.existing_certificate.cert_data.get("key_type") or ""
            if not effective_key_type:
                effective_key_type = observed_type
            elif (
                observed_type.startswith("ML-DSA-")
                and key_type in ("RSA", "EC")
                and key_size is None
            ):
                # certmonger retains the ML-DSA generation size on a type change.
                key_size = 2048 if key_type == "RSA" else 256
        if not (effective_key_type or "").startswith("ML-DSA-"):
            allow_key_size_update = self.certmonger_version >= CertificateVersion(
                "0.79.0"
            )
            if key_size is not None and not allow_key_size_update:
                self.module.fail_json(
                    msg="Your certmonger version does not support attribute 'key_size'"
                )
            if (not key_type or key_size is not None) and (
                not self.exists_in_certmonger or allow_key_size_update
            ):
                command += ["-g", str(key_size)]

        self.module.debug("Certmonger command: {0}".format(command))

        # Set Kerberos principal
        for principal in self.csr.principal:
            command += ["-K", principal]
        else:
            command += ["-K", ""]

        # Set key_usage
        for key_usage in self.csr.key_usage:
            command += ["-u", key_usage]

        # Set extended_key_usage
        for extended_key_usage in self.csr.extended_key_usage:
            command += ["-U", extended_key_usage]
        else:
            command += ["-U", ""]

        if self.module.params.get("run_before"):
            command += ["-B", self.pre_run_script_path]
        else:
            command += ["-B", ""]

        if self.module.params.get("run_after"):
            command += ["-C", self.post_run_script_path]
        else:
            command += ["-C", ""]

        if self.module.params.get("booted"):
            self._run_command(command, check_rc=True)
        else:
            if key_type and not self.exists_in_certmonger:
                command = [
                    "/bin/sh",
                    "-c",
                    'key=$1; shift; if test -e "$key" || test -L "$key"; then '
                    'echo "Cannot select key_type for an untracked existing key" >&2; '
                    'exit 1; fi; exec "$@"',
                    "sh",
                    self.certificate_key_path,
                ] + command
            self.command_systemd(command)
        self.changed = True

    def command_systemd(self, command):
        """Run command on next boot through a systemd unit."""

        # accumulate the commands; there might be multiple certificates
        # or multiple role invocations
        commands_file = "/var/lib/certmonger/system-roles-create.commands"
        with open(commands_file, "a") as f:
            f.write(" ".join(shell_quote(arg) for arg in command) + "\n")

        # Create systemd unit content
        unit_name = "system-roles-certmonger-create.service"
        unit_path = "/etc/systemd/system/" + unit_name

        if os.path.exists(unit_path):
            self.module.debug(
                "Unit file {0} already exists, skipping creation.".format(unit_path)
            )
            return

        with open(unit_path, "w") as f:
            # fmt: off
            f.write("""[Unit]
Description=Request certificates via certmonger from System Role
Documentation=https://github.com/linux-system-roles/certificate/
ConditionFileExists={commands_file}
Wants=certmonger.service
After=certmonger.service

[Service]
Type=oneshot
ExecStart=/bin/sh -e {commands_file}
ExecStartPost=/bin/rm {commands_file}

[Install]
WantedBy=multi-user.target
""".format(commands_file=commands_file))

        # Enable the service
        systemctl_cmd = ["systemctl", "enable", unit_name]
        self._run_command(systemctl_cmd, check_rc=True)

        self.module.debug("Created certificate creation service: " + unit_path)
