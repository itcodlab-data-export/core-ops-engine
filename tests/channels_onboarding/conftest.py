"""Fixtures for the CORE-022 suites."""
import os

import pytest

from core_os.cluster import channel_loader as cl
from core_os.onboarding import dns_check
from core_os.onboarding.pipeline import OnboardingPipeline
from core_os.secret_broker import KeyRing, SecretBroker

from .helpers_d4 import request


@pytest.fixture()
def broker():
    return SecretBroker(KeyRing({1: os.urandom(32)}))


@pytest.fixture()
def domains():
    return dns_check.DomainRegistry()


@pytest.fixture()
def make(broker, domains):
    contract = cl.load_all().require("email")
    return lambda req=None, c=contract: OnboardingPipeline(req or request(), c, broker, domains)
