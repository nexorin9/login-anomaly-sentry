"""数据适配层 - 多格式日志解析器

支持HIS/SSO标准日志格式（JSON、CSV）的读取与标准化
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional, Dict, Any
import json
import csv
from pathlib import Path


@dataclass
class LogRecord:
    """统一日志记录数据类"""
    account: str
    login_time: datetime
    ip: str
    device_type: str
    auth_result: str
    extra: Optional[Dict[str, Any]] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LogRecord":
        """从字典创建LogRecord"""
        login_time = data.get("login_time") or data.get("loginTime") or data.get("time")
        if isinstance(login_time, str):
            login_time = datetime.fromisoformat(login_time.replace("Z", "+00:00"))

        return cls(
            account=str(data.get("account") or data.get("user") or data.get("username", "")),
            login_time=login_time,
            ip=str(data.get("ip") or data.get("ip_address") or data.get("clientIp", "0.0.0.0")),
            device_type=str(data.get("device_type") or data.get("deviceType") or data.get("device", "unknown")),
            auth_result=str(data.get("auth_result") or data.get("authResult") or data.get("status", "unknown")),
            extra=data.get("extra"),
        )


class BaseLogParser(ABC):
    """日志解析器抽象基类"""

    @abstractmethod
    def parse(self, file_path: str) -> List[LogRecord]:
        """解析日志文件，返回统一日志记录列表"""
        pass

    @abstractmethod
    def supports(self, file_path: str) -> bool:
        """判断是否支持该文件格式"""
        pass


class JSONLogParser(BaseLogParser):
    """HIS标准JSON格式日志解析器

    支持格式:
    - {"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"}
    - JSONL格式（每行一条记录）
    """

    def supports(self, file_path: str) -> bool:
        path = Path(file_path)
        return path.suffix in (".json", ".jsonl")

    def parse(self, file_path: str) -> List[LogRecord]:
        records = []
        path = Path(file_path)

        with open(path, "r", encoding="utf-8") as f:
            if path.suffix == ".jsonl":
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        records.append(LogRecord.from_dict(data))
                    except (json.JSONDecodeError, KeyError) as e:
                        continue
            else:
                content = json.load(f)
                if isinstance(content, list):
                    for item in content:
                        try:
                            records.append(LogRecord.from_dict(item))
                        except (KeyError, ValueError):
                            continue
                elif isinstance(content, dict):
                    records.append(LogRecord.from_dict(content))

        return records


class CSVLogParser(BaseLogParser):
    """CSV格式日志解析器

    支持格式（需包含account, login_time, ip, device_type, auth_result列）:
    account,login_time,ip,device_type,auth_result
    A00001,2024-01-15 08:30:00,192.168.1.100,PC,success
    """

    COLUMN_MAPPING = {
        "account": ["account", "user", "username", "用户名"],
        "login_time": ["login_time", "loginTime", "time", "登录时间"],
        "ip": ["ip", "ip_address", "clientIp", "IP地址"],
        "device_type": ["device_type", "deviceType", "device", "设备类型"],
        "auth_result": ["auth_result", "authResult", "status", "认证结果"],
    }

    def supports(self, file_path: str) -> bool:
        return Path(file_path).suffix == ".csv"

    def parse(self, file_path: str) -> List[LogRecord]:
        records = []
        path = Path(file_path)

        with open(path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    normalized = self._normalize_row(row)
                    records.append(LogRecord.from_dict(normalized))
                except (KeyError, ValueError):
                    continue

        return records

    def _normalize_row(self, row: Dict[str, str]) -> Dict[str, Any]:
        """将CSV列名映射为标准字段名"""
        normalized = {}
        for std_name, aliases in self.COLUMN_MAPPING.items():
            for alias in aliases:
                if alias in row and row[alias]:
                    normalized[std_name] = row[alias]
                    break

        # 解析login_time
        if "login_time" in normalized:
            login_time_str = normalized["login_time"]
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    normalized["login_time"] = datetime.strptime(login_time_str, fmt)
                    break
                except ValueError:
                    continue

        return normalized


class SSOLogParser(BaseLogParser):
    """SSO格式日志解析器

    支持格式（含token、IP、设备指纹字段）:
    - {"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100",
       "device_type": "PC", "auth_result": "success", "token": "xxx", "fingerprint": "xxx"}
    - SSO特有字段：token、fingerprint、session_id、auth_method
    """

    def supports(self, file_path: str) -> bool:
        path = Path(file_path)
        name = path.stem.lower()
        return "sso" in name or "sso" in str(path)

    def parse(self, file_path: str) -> List[LogRecord]:
        records = []
        path = Path(file_path)

        with open(path, "r", encoding="utf-8") as f:
            content = f.read()

        # 尝试JSONL
        if path.suffix == ".jsonl":
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    records.append(self._parse_sso_record(data))
                except (json.JSONDecodeError, KeyError):
                    continue
        else:
            try:
                data = json.loads(content)
                if isinstance(data, list):
                    for item in data:
                        try:
                            records.append(self._parse_sso_record(item))
                        except (KeyError, ValueError):
                            continue
                elif isinstance(data, dict):
                    records.append(self._parse_sso_record(data))
            except json.JSONDecodeError:
                # 尝试CSV格式
                reader = csv.DictReader(content.splitlines())
                for row in reader:
                    try:
                        normalized = self._normalize_sso_row(row)
                        records.append(LogRecord.from_dict(normalized))
                    except (KeyError, ValueError):
                        continue

        return records

    def _parse_sso_record(self, data: Dict[str, Any]) -> LogRecord:
        """解析SSO记录"""
        login_time = data.get("login_time") or data.get("loginTime") or data.get("timestamp")
        if isinstance(login_time, str):
            login_time = datetime.fromisoformat(login_time.replace("Z", "+00:00"))

        extra = {}
        for key in ("token", "fingerprint", "session_id", "auth_method"):
            if key in data:
                extra[key] = data[key]

        return LogRecord(
            account=str(data.get("account") or data.get("user") or data.get("username", "")),
            login_time=login_time,
            ip=str(data.get("ip") or data.get("ip_address") or data.get("client_ip", "0.0.0.0")),
            device_type=str(data.get("device_type") or data.get("device") or data.get("device_fingerprint", "unknown")),
            auth_result=str(data.get("auth_result") or data.get("status") or data.get("result", "unknown")),
            extra=extra if extra else None,
        )

    def _normalize_sso_row(self, row: Dict[str, str]) -> Dict[str, Any]:
        """将SSO CSV行映射为标准字段"""
        mapping = {
            "account": ["account", "user", "username"],
            "login_time": ["login_time", "timestamp", "time"],
            "ip": ["ip", "client_ip"],
            "device_type": ["device", "device_type"],
            "auth_result": ["status", "result", "auth_result"],
        }

        normalized = {}
        for std_name, aliases in mapping.items():
            for alias in aliases:
                if alias in row and row[alias]:
                    normalized[std_name] = row[alias]
                    break

        if "login_time" in normalized:
            login_time_str = normalized["login_time"]
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S"):
                try:
                    normalized["login_time"] = datetime.strptime(login_time_str, fmt)
                    break
                except ValueError:
                    continue

        return normalized


def create_log_parser(file_path: str) -> Optional[BaseLogParser]:
    """根据文件路径自动选择合适的解析器（兼容性别名）"""
    return get_parser(file_path)


def get_parser(file_path: str) -> Optional[BaseLogParser]:
    """根据文件路径自动选择合适的解析器"""
    parsers = [JSONLogParser(), CSVLogParser(), SSOLogParser()]
    for parser in parsers:
        if parser.supports(file_path):
            return parser
    return None


def parse_log_file(file_path: str) -> List[LogRecord]:
    """解析日志文件，自动选择解析器"""
    parser = get_parser(file_path)
    if parser is None:
        raise ValueError(f"Unsupported file format: {file_path}")
    return parser.parse(file_path)