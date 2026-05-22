"""Login Anomaly Sentry - 医院HIS/SSO登录行为异常检测系统

A tool for detecting anomalous login behavior in hospital HIS/SSO systems
using Isolation Forest and SPC control charts.
"""

import sys
from pathlib import Path

# Add parent directory to path so we can import src.*
sys.path.insert(0, str(Path(__file__).parent.parent))

__version__ = "0.1.0"

from src.cli.app import app

def main():
    """主程序入口"""
    app()

__all__ = ["main", "app"]