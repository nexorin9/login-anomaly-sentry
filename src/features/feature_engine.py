"""特征工程 - 登录行为特征向量提取

为每个账户建立登录行为特征向量（登录时间分布、IP地理分布、设备类型分布、常用地）
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Tuple
from collections import defaultdict
import math


@dataclass
class TimeFeatures:
    """登录时间特征"""
    morning_ratio: float = 0.0       # 上班时间(8-12)登录占比
    afternoon_ratio: float = 0.0     # 下午时间(12-18)登录占比
    evening_ratio: float = 0.0       # 晚间时间(18-22)登录占比
    night_ratio: float = 0.0         # 凌晨深夜(22-8)登录占比
    weekend_ratio: float = 0.0       # 周末登录占比
    avg_login_hour: float = 12.0     # 平均登录小时


@dataclass
class IPFeatures:
    """IP特征"""
    unique_ip_count: int = 0         # 独立IP数量
    ip_change_rate: float = 0.0      # IP变化频率（每次登录IP与上次不同占比）
    first_login_ip: str = ""         # 首次登录IP


@dataclass
class DeviceFeatures:
    """设备特征"""
    unique_device_count: int = 0     # 独立设备数量
    device_switch_rate: float = 0.0  # 设备切换频率
    pc_ratio: float = 0.0            # PC占比
    mobile_ratio: float = 0.0        # 移动设备占比
    other_ratio: float = 0.0         # 其他设备占比


@dataclass
class GeoFeatures:
    """地理位置特征"""
    unique_location_count: int = 0    # 独立地点数量（基于IP反解）
    common_locations: List[str] = field(default_factory=list)  # 常用登录地
    cross_region_ratio: float = 0.0  # 跨区域登录比例


@dataclass
class AccountFeatureVector:
    """账户特征向量"""
    account: str
    time_features: TimeFeatures = field(default_factory=TimeFeatures)
    ip_features: IPFeatures = field(default_factory=IPFeatures)
    device_features: DeviceFeatures = field(default_factory=DeviceFeatures)
    geo_features: GeoFeatures = field(default_factory=GeoFeatures)

    def to_dict(self) -> Dict:
        """转换为字典"""
        return {
            "account": self.account,
            "morning_ratio": self.time_features.morning_ratio,
            "afternoon_ratio": self.time_features.afternoon_ratio,
            "evening_ratio": self.time_features.evening_ratio,
            "night_ratio": self.time_features.night_ratio,
            "weekend_ratio": self.time_features.weekend_ratio,
            "avg_login_hour": self.time_features.avg_login_hour,
            "unique_ip_count": self.ip_features.unique_ip_count,
            "ip_change_rate": self.ip_features.ip_change_rate,
            "unique_device_count": self.device_features.unique_device_count,
            "device_switch_rate": self.device_features.device_switch_rate,
            "pc_ratio": self.device_features.pc_ratio,
            "mobile_ratio": self.device_features.mobile_ratio,
            "cross_region_ratio": self.geo_features.cross_region_ratio,
        }

    def to_vector(self) -> List[float]:
        """转换为特征向量（用于Isolation Forest）"""
        return [
            self.time_features.morning_ratio,
            self.time_features.afternoon_ratio,
            self.time_features.evening_ratio,
            self.time_features.night_ratio,
            self.time_features.weekend_ratio,
            self.time_features.avg_login_hour / 24.0,  # 归一化到0-1
            math.log1p(self.ip_features.unique_ip_count),  # 对数变换
            self.ip_features.ip_change_rate,
            math.log1p(self.device_features.unique_device_count),
            self.device_features.device_switch_rate,
            self.device_features.pc_ratio,
            self.device_features.mobile_ratio,
            self.geo_features.cross_region_ratio,
        ]


class FeatureEngine:
    """特征工程引擎"""

    def __init__(self):
        self.account_features: Dict[str, AccountFeatureVector] = {}
        self.account_records: Dict[str, List] = defaultdict(list)

    def add_records(self, records: List) -> None:
        """添加登录记录"""
        from ..data_adapter import LogRecord
        for record in records:
            if isinstance(record, LogRecord):
                self.account_records[record.account].append(record)

    def extract_time_features(self, records: List) -> TimeFeatures:
        """提取登录时间段特征

        分类规则：
        - 上班时间：8:00-12:00
        - 下午时间：12:00-18:00
        - 晚间时间：18:00-22:00
        - 凌晨深夜：22:00-8:00
        """
        if not records:
            return TimeFeatures()

        total = len(records)
        morning = afternoon = evening = night = 0
        weekend = 0
        hour_sum = 0

        for record in records:
            if not isinstance(record.login_time, datetime):
                continue
            hour = record.login_time.hour
            minute = record.login_time.minute
            hour_sum += hour + minute / 60.0

            # 时间段统计
            if 8 <= hour < 12:
                morning += 1
            elif 12 <= hour < 18:
                afternoon += 1
            elif 18 <= hour < 22:
                evening += 1
            else:
                night += 1

            # 周末统计（周六=5，周日=6）
            if record.login_time.weekday() >= 5:
                weekend += 1

        avg_hour = hour_sum / total if total > 0 else 12.0

        return TimeFeatures(
            morning_ratio=morning / total,
            afternoon_ratio=afternoon / total,
            evening_ratio=evening / total,
            night_ratio=night / total,
            weekend_ratio=weekend / total,
            avg_login_hour=avg_hour,
        )

    def extract_ip_features(self, records: List) -> IPFeatures:
        """提取IP特征

        统计IP数量、IP变化频率（每次登录IP与上次不同占比）
        """
        if not records:
            return IPFeatures()

        unique_ips = set()
        ip_list = []
        changes = 0
        first_ip = ""

        for record in records:
            if not hasattr(record, 'ip') or not record.ip:
                continue
            ip = record.ip
            unique_ips.add(ip)
            ip_list.append(ip)

        if ip_list:
            first_ip = ip_list[0]
            for i in range(1, len(ip_list)):
                if ip_list[i] != ip_list[i - 1]:
                    changes += 1

        ip_change_rate = changes / (len(ip_list) - 1) if len(ip_list) > 1 else 0.0

        return IPFeatures(
            unique_ip_count=len(unique_ips),
            ip_change_rate=ip_change_rate,
            first_login_ip=first_ip,
        )

    def extract_device_features(self, records: List) -> DeviceFeatures:
        """提取设备类型特征

        统计设备类型分布、多设备切换频率
        """
        if not records:
            return DeviceFeatures()

        unique_devices = set()
        device_list = []
        switches = 0
        pc_count = mobile_count = other_count = 0

        for record in records:
            if not hasattr(record, 'device_type') or not record.device_type:
                continue
            device = record.device_type.lower()
            unique_devices.add(device)
            device_list.append(device)

            # 设备类型计数
            if "pc" in device or "desktop" in device or "电脑" in device:
                pc_count += 1
            elif "mobile" in device or "phone" in device or "平板" in device or "pad" in device:
                mobile_count += 1
            else:
                other_count += 1

        total = len(device_list)
        if total > 1:
            for i in range(1, len(device_list)):
                if device_list[i] != device_list[i - 1]:
                    switches += 1
        device_switch_rate = switches / (total - 1) if total > 1 else 0.0

        return DeviceFeatures(
            unique_device_count=len(unique_devices),
            device_switch_rate=device_switch_rate,
            pc_ratio=pc_count / total,
            mobile_ratio=mobile_count / total,
            other_ratio=other_count / total,
        )

    def extract_geo_features(self, records: List) -> GeoFeatures:
        """提取地理位置特征（基于IP反解）

        注意：这里简化处理，实际项目中可接入IP库
        """
        if not records:
            return GeoFeatures()

        # 简化：以IP前缀作为地理位置标识
        locations = set()
        for record in records:
            if not hasattr(record, 'ip') or not record.ip:
                continue
            ip = record.ip
            # 取IP前两段作为地理位置（简化）
            parts = ip.split('.')
            if len(parts) >= 2:
                locations.add(f"{parts[0]}.{parts[1]}")

        # 计算跨区域比例（简化：超过3个不同地点视为跨区域）
        unique_count = len(locations)
        cross_region_ratio = 0.0
        if unique_count > 3:
            cross_region_ratio = min(1.0, (unique_count - 3) / unique_count)

        return GeoFeatures(
            unique_location_count=unique_count,
            common_locations=list(locations)[:5],  # 取最多5个常用地
            cross_region_ratio=cross_region_ratio,
        )

    def build_feature_vector(self, account: str) -> AccountFeatureVector:
        """构建账户特征向量"""
        records = self.account_records.get(account, [])
        if not records:
            return AccountFeatureVector(account=account)

        # 按时间排序
        sorted_records = sorted(
            [r for r in records if isinstance(r.login_time, datetime)],
            key=lambda x: x.login_time
        )

        time_feats = self.extract_time_features(sorted_records)
        ip_feats = self.extract_ip_features(sorted_records)
        device_feats = self.extract_device_features(sorted_records)
        geo_feats = self.extract_geo_features(sorted_records)

        feature_vector = AccountFeatureVector(
            account=account,
            time_features=time_feats,
            ip_features=ip_feats,
            device_features=device_feats,
            geo_features=geo_feats,
        )

        self.account_features[account] = feature_vector
        return feature_vector

    def get_all_feature_vectors(self) -> Dict[str, AccountFeatureVector]:
        """获取所有账户的特征向量"""
        for account in self.account_records.keys():
            if account not in self.account_features:
                self.build_feature_vector(account)
        return self.account_features

    def get_batch_feature_vectors(self, accounts: List[str]) -> Dict[str, AccountFeatureVector]:
        """批量获取指定账户的特征向量"""
        result = {}
        for account in accounts:
            if account not in self.account_features:
                self.build_feature_vector(account)
            result[account] = self.account_features[account]
        return result