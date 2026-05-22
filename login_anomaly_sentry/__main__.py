"""CLI entry point for Login Anomaly Sentry."""

import sys
from pathlib import Path

# Add parent directory (login-anomaly-sentry/) to path so we can import src.*
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.cli.app import app

if __name__ == "__main__":
    app()