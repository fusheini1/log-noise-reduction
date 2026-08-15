"""Smoke tests to verify the package is importable and versioned."""

import log_noise_reduction


def test_version() -> None:
    """The package must expose version 1.0.0."""
    assert log_noise_reduction.__version__ == "1.0.0"
