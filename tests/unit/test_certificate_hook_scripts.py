# -*- coding: utf-8 -*-

# SPDX-License-Identifier: MIT
# Assisted by Claude Code using model Claude Opus 5.6
"""Unit tests for the pre/post run scripts of the certificate providers."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import shutil
import tempfile
import unittest

from certificate_lsr.providers.base import CertificateRequestBaseProvider


class _FakeModule(object):
    def __init__(self, directory):
        # run_before and run_after are not set
        self.params = {
            "name": "mycert",
            "directory": directory,
            "provider_config_directory": directory,
        }


class RemovedHookScriptsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)
        self.provider = CertificateRequestBaseProvider(_FakeModule(self.directory))
        self.scripts = [
            self.provider.pre_run_script_path,
            self.provider.post_run_script_path,
        ]
        for script in self.scripts:
            os.mkdir(os.path.dirname(script))
            with open(script, "w") as script_file:
                script_file.write("#!/bin/bash\n")

    def _existing_scripts(self):
        return [script for script in self.scripts if os.path.exists(script)]

    def test_check_mode_keeps_scripts(self):
        self.assertTrue(self.provider.create_or_update_hook_scripts(True))
        self.assertEqual(self._existing_scripts(), self.scripts)

    def test_scripts_are_removed(self):
        self.assertTrue(self.provider.create_or_update_hook_scripts(False))
        self.assertEqual(self._existing_scripts(), [])
        self.assertFalse(self.provider.create_or_update_hook_scripts(False))


if __name__ == "__main__":
    unittest.main()
