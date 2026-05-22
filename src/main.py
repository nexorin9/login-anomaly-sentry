"""Login Anomaly Sentry - 医院HIS/SSO登录行为异常检测系统"""

__version__ = "0.1.0"

from .cli.app import app

def main():
    """主程序入口"""
    app()

__all__ = ["main", "app"]