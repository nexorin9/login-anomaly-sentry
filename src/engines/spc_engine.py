"""SPC (Statistical Process Control) engine for login anomaly detection.

Uses EWMA (Exponentially Weighted Moving Average) control charts to detect
significant deviations in single-dimensional login features.
"""

from dataclasses import dataclass
from typing import List, Optional, Tuple
import math


@dataclass
class EWMAParams:
    """EWMA chart parameters."""
    lambda_: float = 0.3  # Smoothing factor (0 < lambda <= 1)
    target: Optional[float] = None  # Target/center line (auto-computed if None)
    sigma: Optional[float] = None  # Standard deviation (auto-computed if None)
    UCL: Optional[float] = None  # Upper Control Limit (auto-computed if None)
    LCL: Optional[float] = None  # Lower Control Limit (auto-computed if None)


class EWMAChart:
    """EWMA (Exponentially Weighted Moving Average) control chart.

    Detects shifts in process mean by computing exponentially weighted
    moving averages and comparing them to control limits.
    """

    def __init__(self, lambda_: float = 0.3, L: float = 3.0):
        """Initialize EWMA chart.

        Args:
            lambda_: Smoothing factor (0 < lambda_ <= 1). Smaller values
                     make the chart more sensitive to recent changes.
            L: Multiplier for sigma to compute control limits (default 3.0)
        """
        if not 0 < lambda_ <= 1:
            raise ValueError("lambda_ must be in (0, 1]")
        if L <= 0:
            raise ValueError("L must be positive")

        self.lambda_ = lambda_
        self.L = L
        self.history: List[float] = []
        self.ewma_values: List[float] = []
        self.target: Optional[float] = None
        self.sigma: Optional[float] = None
        self.UCL: Optional[float] = None
        self.LCL: Optional[float] = None
        self._initialized = False

    def update(self, value: float) -> float:
        """Add a value and compute its EWMA.

        Args:
            value: New observation

        Returns:
            The EWMA value for this observation
        """
        self.history.append(value)

        if not self._initialized:
            self.target = value
            self.sigma = 0.0
            ewma = value
        else:
            # Compute EWMA recursively: S_t = lambda * x_t + (1 - lambda) * S_{t-1}
            ewma = self.lambda_ * value + (1 - self.lambda_) * self.ewma_values[-1]

        self.ewma_values.append(ewma)
        return ewma

    def compute_limits(self, historical_data: Optional[List[float]] = None) -> Tuple[float, float]:
        """Compute control limits based on historical data.

        Args:
            historical_data: Optional list of historical values to compute
                            target and sigma. If None, uses accumulated history.

        Returns:
            Tuple of (UCL, LCL)
        """
        if historical_data is not None:
            data = historical_data
        else:
            data = self.history

        if len(data) < 2:
            raise ValueError("Need at least 2 data points to compute limits")

        # Compute target (mean) and sigma (standard deviation)
        n = len(data)
        mean = sum(data) / n
        variance = sum((x - mean) ** 2 for x in data) / (n - 1)
        sigma = math.sqrt(variance) if variance > 0 else 0.0

        self.target = mean
        self.sigma = sigma

        # For EWMA, the control limits are:
        # UCL = target + L * sigma * sqrt(lambda / (2 - lambda))
        # LCL = target - L * sigma * sqrt(lambda / (2 - lambda))
        factor = math.sqrt(self.lambda_ / (2 - self.lambda_))
        self.UCL = self.target + self.L * sigma * factor
        self.LCL = self.target - self.L * sigma * factor

        self._initialized = True
        return self.UCL, self.LCL

    def detect_outlier(self, value: float) -> bool:
        """Detect if a value is an outlier based on current control limits.

        Args:
            value: Value to check

        Returns:
            True if the EWMA of this value falls outside control limits
        """
        if not self._initialized:
            raise RuntimeError("Must call compute_limits before detect_outlier")

        ewma = self.update(value)

        # Check if EWMA exceeds control limits
        if ewma > self.UCL or ewma < self.LCL:
            return True
        return False


def calculate_ewma(values: List[float], lambda_: float) -> List[float]:
    """Calculate EWMA for a series of values.

    Args:
        values: List of observations
        lambda_: Smoothing factor (0 < lambda_ <= 1)

    Returns:
        List of EWMA values
    """
    if not values:
        return []

    ewma_values = [values[0]]
    for i in range(1, len(values)):
        ewma = lambda_ * values[i] + (1 - lambda_) * ewma_values[-1]
        ewma_values.append(ewma)

    return ewma_values


def compute_control_limits(
    values: List[float],
    lambda_: float,
    L: float = 3.0
) -> Tuple[float, float, float, float]:
    """Compute EWMA control limits for a series of values.

    Args:
        values: List of observations
        lambda_: Smoothing factor
        L: Control limit multiplier

    Returns:
        Tuple of (target, sigma, UCL, LCL)
    """
    if len(values) < 2:
        raise ValueError("Need at least 2 data points")

    n = len(values)
    target = sum(values) / n
    variance = sum((x - target) ** 2 for x in values) / (n - 1)
    sigma = math.sqrt(variance) if variance > 0 else 0.0

    factor = math.sqrt(lambda_ / (2 - lambda_))
    UCL = target + L * sigma * factor
    LCL = target - L * sigma * factor

    return target, sigma, UCL, LCL


def login_frequency_spc(
    login_times: List[int],
    lambda_: float = 0.3,
    threshold: int = 5
) -> Tuple[bool, float, str]:
    """SPC detection for login frequency anomalies.

    Detects short-term multiple logins that deviate from normal frequency.

    Args:
        login_times: List of login timestamps (e.g., minutes from midnight)
        lambda_: EWMA smoothing factor
        threshold: Maximum allowed consecutive deviations before flagging

    Returns:
        Tuple of (is_anomaly, ewma_value, description)
    """
    if len(login_times) < 2:
        return False, 0.0, "数据不足，无法检测"

    chart = EWMAChart(lambda_=lambda_)
    target, sigma, UCL, LCL = compute_control_limits(login_times, lambda_)

    anomalies = 0
    last_ewma = 0.0
    for val in login_times:
        ewma = chart.update(val)
        last_ewma = ewma
        if ewma > UCL or ewma < LCL:
            anomalies += 1

    is_anomaly = anomalies >= threshold
    desc = f"登录频率异常: 检测到{anomalies}次偏离控制限" if is_anomaly else f"登录频率正常: {anomalies}次轻微偏离"
    return is_anomaly, last_ewma, desc


def ip_change_spc(
    ip_changes: List[int],
    lambda_: float = 0.3
) -> Tuple[bool, float, str]:
    """SPC detection for IP change frequency (异地登录 detection).

    Args:
        ip_changes: List of IP change counts per time period
        lambda_: EWMA smoothing factor

    Returns:
        Tuple of (is_anomaly, ewma_value, description)
    """
    if len(ip_changes) < 2:
        return False, 0.0, "数据不足，无法检测"

    chart = EWMAChart(lambda_=lambda_)
    target, sigma, UCL, LCL = compute_control_limits(ip_changes, lambda_)

    last_ewma = 0.0
    is_anomaly = False
    for val in ip_changes:
        ewma = chart.update(val)
        last_ewma = ewma
        if ewma > UCL or ewma < LCL:
            is_anomaly = True

    if is_anomaly:
        desc = f"IP变化异常(异地登录嫌疑): EWMA={last_ewma:.2f}, 控制限=[{LCL:.2f}, {UCL:.2f}]"
    else:
        desc = f"IP变化正常: EWMA={last_ewma:.2f}"
    return is_anomaly, last_ewma, desc


def time_anomaly_spc(
    login_hours: List[int],
    lambda_: float = 0.3
) -> Tuple[bool, float, str]:
    """SPC detection for login time anomalies (e.g., 凌晨登录).

    Detects logins at unusual hours (e.g., between 0-6 AM).

    Args:
        login_hours: List of login hours (0-23)
        lambda_: EWMA smoothing factor

    Returns:
        Tuple of (is_anomaly, ewma_value, description)
    """
    if len(login_hours) < 2:
        return False, 0.0, "数据不足，无法检测"

    # Convert to binary: 1 if unusual hour (0-6), 0 otherwise
    unusual_hours = [1 if 0 <= h < 6 else 0 for h in login_hours]

    chart = EWMAChart(lambda_=lambda_)
    target, sigma, UCL, LCL = compute_control_limits(unusual_hours, lambda_)

    last_ewma = 0.0
    is_anomaly = False
    for val in unusual_hours:
        ewma = chart.update(val)
        last_ewma = ewma
        if ewma > UCL or ewma < LCL:
            is_anomaly = True

    if is_anomaly:
        unusual_count = sum(unusual_hours)
        desc = f"异常时间段登录(凌晨{unusual_count}次): EWMA={last_ewma:.2f}"
    else:
        desc = f"登录时间段正常"
    return is_anomaly, last_ewma, desc