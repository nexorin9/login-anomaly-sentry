"""异常账户登录时间线生成器"""

from datetime import datetime
from typing import Dict, List, Tuple


def generate_timeline(
    account: str,
    records: List[Dict],
    sort_key: str = "login_time"
) -> List[Dict]:
    """生成账户登录时间线。

    Args:
        account: 账户标识
        records: 账户的登录记录列表
        sort_key: 排序键（默认login_time）

    Returns:
        按时间排序的登录记录列表
    """
    if not records:
        return []

    # 按时间排序
    sorted_records = sorted(
        records,
        key=lambda x: x.get(sort_key, x.get('login_time', '')),
        reverse=False
    )

    return sorted_records


def timeline_to_text(
    account: str,
    timeline: List[Dict],
    show_ip: bool = True,
    show_device: bool = True
) -> str:
    """将时间线转换为可读文本格式。

    Args:
        account: 账户标识
        timeline: 登录时间线记录
        show_ip: 是否显示IP
        show_device: 是否显示设备类型

    Returns:
        格式化的文本时间线
    """
    if not timeline:
        return f"账户 {account}: 无登录记录"

    lines = [f"账户 {account} 登录时间线（共 {len(timeline)} 条记录）"]
    lines.append("=" * 60)

    for i, record in enumerate(timeline, 1):
        login_time = record.get('login_time', '')
        if isinstance(login_time, datetime):
            time_str = login_time.strftime("%Y-%m-%d %H:%M:%S")
        else:
            time_str = str(login_time)

        parts = [f"[{i:03d}] {time_str}"]

        if show_ip and 'ip' in record:
            parts.append(f"IP: {record['ip']}")

        if show_device and 'device_type' in record:
            parts.append(f"设备: {record['device_type']}")

        if 'auth_result' in record:
            result = record['auth_result']
            # 标记异常结果
            if result != 'success':
                parts.append(f"结果: {result} ⚠")
            else:
                parts.append(f"结果: {result}")

        lines.append(" | ".join(parts))

    lines.append("=" * 60)
    lines.append(f"总计: {len(timeline)} 条登录记录")

    return "\n".join(lines)


def get_timeline_summary(timeline: List[Dict]) -> Dict:
    """获取时间线统计摘要。

    Args:
        timeline: 登录时间线记录

    Returns:
        统计摘要字典
    """
    if not timeline:
        return {
            "total_records": 0,
            "unique_ips": 0,
            "unique_devices": 0,
            "success_count": 0,
            "failed_count": 0,
            "first_login": None,
            "last_login": None,
        }

    ips = set()
    devices = set()
    success_count = 0
    failed_count = 0
    login_times = []

    for record in timeline:
        if 'ip' in record:
            ips.add(record['ip'])
        if 'device_type' in record:
            devices.add(record['device_type'])

        auth_result = record.get('auth_result', '')
        if auth_result == 'success':
            success_count += 1
        else:
            failed_count += 1

        login_time = record.get('login_time')
        if isinstance(login_time, datetime):
            login_times.append(login_time)

    return {
        "total_records": len(timeline),
        "unique_ips": len(ips),
        "unique_devices": len(devices),
        "success_count": success_count,
        "failed_count": failed_count,
        "first_login": min(login_times) if login_times else None,
        "last_login": max(login_times) if login_times else None,
    }