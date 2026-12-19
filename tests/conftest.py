"""Shared test fixtures.

The AI models are loaded ONCE for the whole test run and shared by all test
files. Loading a separate copy in every file used more than 1 GB of RAM, which
made a 4 GB laptop swap to disk and the tests very slow.
"""
import pytest


@pytest.fixture(scope="session")
def model_bundle():
    from modules.detector import ModelBundle

    return ModelBundle()
