import pytest
from fastapi.testclient import TestClient

from phishsift.api import app


@pytest.fixture(scope="session")
def client():
    return TestClient(app)
