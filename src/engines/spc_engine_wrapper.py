"""SPC Engine wrapper for login anomaly detection."""

from typing import Dict, List
from .spc_engine import (
    login_frequency_spc,
    ip_change_spc,
    time_anomaly_spc,
)


class SPCEngine:
    """SPC (Statistical Process Control) engine for login anomaly detection.

    Uses EWMA control charts to detect significant deviations in login features
    such as login frequency, IP changes, and time anomalies.
    """

    def __init__(self, lambda_: float = 0.3):
        """Initialize SPC engine.

        Args:
            lambda_: EWMA smoothing factor (0 < lambda_ <= 1).
                     Smaller values make the chart more sensitive to recent changes.
        """
        self.lambda_ = lambda_

    def detect_login_frequency(self, login_times: List[int]) -> tuple[bool, float, str]:
        """Detect login frequency anomalies.

        Args:
            login_times: List of login timestamps (e.g., minutes from midnight)

        Returns:
            Tuple of (is_anomaly, ewma_value, description)
        """
        return login_frequency_spc(login_times, self.lambda_)

    def detect_ip_change(self, ip_changes: List[int]) -> tuple[bool, float, str]:
        """Detect IP change frequency anomalies (异地登录 detection).

        Args:
            ip_changes: List of IP change counts per time period

        Returns:
            Tuple of (is_anomaly, ewma_value, description)
        """
        return ip_change_spc(ip_changes, self.lambda_)

    def detect_time_anomaly(self, login_hours: List[int]) -> tuple[bool, float, str]:
        """Detect login time anomalies (e.g., 凌晨登录).

        Args:
            login_hours: List of login hours (0-23)

        Returns:
            Tuple of (is_anomaly, ewma_value, description)
        """
        return time_anomaly_spc(login_hours, self.lambda_)

    def detect_all_features(
        self,
        account_features: Dict
    ) -> Dict[str, List[str]]:
        """Run SPC detection on all accounts.

        Args:
            account_features: Dict mapping account -> AccountFeatureVector

        Returns:
            Dict mapping account -> list of SPC alert descriptions
        """
        spc_results = {}

        for account, features in account_features.items():
            alerts = []

            # Login frequency analysis - use IP count changes over time
            if hasattr(features, 'ip_features'):
                ip_changes = []
                # Simplified: use unique IP count as proxy for IP changes
                unique_ips = features.ip_features.unique_ip_count if hasattr(features.ip_features, 'unique_ip_count') else 0
                if unique_ips > 1:
                    is_anomaly, ewma_val, desc = self.detect_ip_change([unique_ips])
                    if is_anomaly:
                        alerts.append(desc)

            # Time anomaly detection
            if hasattr(features, 'time_features'):
                night_ratio = features.time_features.night_ratio if hasattr(features.time_features, 'night_ratio') else 0
                if night_ratio > 0.3:  # More than 30% logins at night
                    alerts.append(f"异常时间段登录: 深夜登录占比 {night_ratio:.1%}")

            # Device anomaly detection
            if hasattr(features, 'device_features'):
                device_switch_rate = features.device_features.device_switch_rate if hasattr(features.device_features, 'device_switch_rate') else 0
                if device_switch_rate > 0.5:  # More than 50% device switches
                    alerts.append(f"多设备切换异常: 切换率 {device_switch_rate:.1%}")

            # IP anomaly detection (too many IPs)
            if hasattr(features, 'ip_features'):
                unique_ip_count = features.ip_features.unique_ip_count if hasattr(features.ip_features, 'unique_ip_count') else 0
                if unique_ip_count > 5:  # More than 5 unique IPs
                    alerts.append(f"多IP登录异常: {unique_ip_count}个不同IP")

            spc_results[account] = alerts

        return spc_results