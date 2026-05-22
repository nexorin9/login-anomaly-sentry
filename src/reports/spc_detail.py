"""SPC告警详情格式化模块"""

from typing import List, Tuple


def format_spc_alerts(
    spc_alerts: List[str],
    include_summary: bool = True
) -> str:
    """将SPC告警列表格式化为可读文本。

    Args:
        spc_alerts: SPC告警列表
        include_summary: 是否包含告警统计摘要

    Returns:
        格式化的告警文本
    """
    if not spc_alerts:
        return "无 SPC 告警"

    lines = []

    if include_summary:
        lines.append(f"SPC 告警详情（共 {len(spc_alerts)} 项）：")
        lines.append("-" * 40)

    for i, alert in enumerate(spc_alerts, 1):
        lines.append(f"  {i}. {alert}")

    return "\n".join(lines)


def describe_anomaly_type(
    anomaly_type: str,
    details: dict = None
) -> str:
    """生成异常类型的可读描述。

    Args:
        anomaly_type: 异常类型标识
        details: 异常详情字典

    Returns:
        异常类型描述文本
    """
    descriptions = {
        "remote_login": "异地登录嫌疑",
        "multi_device": "多设备切换异常",
        "unusual_time": "异常时间段登录",
        "high_frequency": "登录频率异常",
        "ip_change": "IP变化频繁",
    }

    base_desc = descriptions.get(anomaly_type, anomaly_type)

    if not details:
        return base_desc

    # 根据异常类型添加具体描述
    if anomaly_type == "remote_login":
        ip_count = details.get("unique_ip_count", 0)
        ip_list = details.get("ip_list", [])
        if ip_list:
            locations = ", ".join(ip_list[:3])
            if len(ip_list) > 3:
                locations += f" 等{len(ip_list)}个"
            return f"异地登录嫌疑：检测到 {ip_count} 个不同IP（{locations}）"
        return f"异地登录嫌疑：检测到 {ip_count} 个不同IP"

    elif anomaly_type == "multi_device":
        device_count = details.get("unique_device_count", 0)
        switch_rate = details.get("device_switch_rate", 0)
        return f"多设备切换异常：使用 {device_count} 种设备，切换率 {switch_rate:.1%}"

    elif anomaly_type == "unusual_time":
        night_ratio = details.get("night_ratio", 0)
        return f"异常时间段登录：凌晨/深夜登录占比 {night_ratio:.1%}"

    elif anomaly_type == "high_frequency":
        login_count = details.get("login_count", 0)
        time_window = details.get("time_window_hours", 0)
        return f"登录频率异常：{time_window}小时内登录 {login_count} 次"

    elif anomaly_type == "ip_change":
        change_rate = details.get("ip_change_rate", 0)
        return f"IP变化频繁：变化率 {change_rate:.1%}"

    return base_desc


def get_anomaly_category(alert_text: str) -> str:
    """从告警文本推断异常类别。

    Args:
        alert_text: 告警文本

    Returns:
        异常类别标识
    """
    alert_lower = alert_text.lower()

    if "异地" in alert_text or "ip" in alert_lower and "异常" in alert_lower:
        return "remote_login"
    elif "设备" in alert_text or "多设备" in alert_text:
        return "multi_device"
    elif "凌晨" in alert_text or "深夜" in alert_text or "时间段" in alert_text:
        return "unusual_time"
    elif "频率" in alert_text:
        return "high_frequency"
    elif "ip" in alert_lower and "变化" in alert_lower:
        return "ip_change"

    return "unknown"


def categorize_alerts(spc_alerts: List[str]) -> dict:
    """将告警列表按类型分类。

    Args:
        spc_alerts: SPC告警列表

    Returns:
        按类别分组的告警字典
    """
    categories = {
        "remote_login": [],
        "multi_device": [],
        "unusual_time": [],
        "high_frequency": [],
        "ip_change": [],
        "other": [],
    }

    for alert in spc_alerts:
        category = get_anomaly_category(alert)
        if category in categories:
            categories[category].append(alert)
        else:
            categories["other"].append(alert)

    # Remove empty categories
    return {k: v for k, v in categories.items() if v}