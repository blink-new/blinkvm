from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest
from langchain_tests.integration_tests import SandboxIntegrationTests

from langchain_blinkvm import BlinkVMSandbox

if TYPE_CHECKING:
    from collections.abc import Iterator

    from deepagents.backends.protocol import SandboxBackendProtocol

pytestmark = pytest.mark.skipif(
    not (os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("BLINKVM_API_KEY")),
    reason="set BLINK_SANDBOX_API_KEY to run against BlinkVM",
)


# langchain-tests 1.2.0 predates two deepagents 0.7.53 changes in `BaseSandbox` (not in this
# backend): `glob` returns absolute paths and `write` overwrites an existing file.
_UPSTREAM_SKEW = pytest.mark.xfail(
    reason="langchain-tests 1.2.0 expects relative glob paths and write-once files", strict=False
)


class TestBlinkVMSandboxStandard(SandboxIntegrationTests):
    @pytest.fixture(scope="class")
    def sandbox(self) -> Iterator[SandboxBackendProtocol]:
        backend = BlinkVMSandbox.create(lifetime=900, metadata={"purpose": "langchain-blinkvm-tests"})
        try:
            yield backend
        finally:
            backend.close()

    test_glob = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob)
    test_glob_basic_pattern = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob_basic_pattern)
    test_glob_with_directories = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob_with_directories)
    test_glob_hidden_files_explicitly = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob_hidden_files_explicitly)
    test_glob_with_character_class = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob_with_character_class)
    test_glob_with_question_mark = _UPSTREAM_SKEW(SandboxIntegrationTests.test_glob_with_question_mark)
    test_write_existing_file_fails = _UPSTREAM_SKEW(SandboxIntegrationTests.test_write_existing_file_fails)
