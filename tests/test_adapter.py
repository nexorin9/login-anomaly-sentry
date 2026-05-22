"""数据适配层单元测试"""

import pytest
import json
import tempfile
import os
from datetime import datetime
from pathlib import Path

from src.data_adapter import (
    LogRecord,
    JSONLogParser,
    CSVLogParser,
    SSOLogParser,
    get_parser,
    parse_log_file,
)


class TestLogRecord:
    """日志记录测试"""

    def test_from_dict_basic(self):
        """测试基本字典创建"""
        data = {
            "account": "A00001",
            "login_time": "2024-01-15T08:30:00",
            "ip": "192.168.1.100",
            "device_type": "PC",
            "auth_result": "success",
        }
        record = LogRecord.from_dict(data)

        assert record.account == "A00001"
        assert record.ip == "192.168.1.100"
        assert record.device_type == "PC"
        assert record.auth_result == "success"

    def test_from_dict_with_aliases(self):
        """测试字段别名"""
        data = {
            "user": "A00002",
            "loginTime": "2024-01-15T08:30:00",
            "clientIp": "192.168.1.101",
            "device": "Mobile",
            "status": "failed",
        }
        record = LogRecord.from_dict(data)

        assert record.account == "A00002"
        assert record.ip == "192.168.1.101"
        assert record.device_type == "Mobile"
        assert record.auth_result == "failed"


class TestJSONLogParser:
    """JSON解析器测试"""

    def test_parse_jsonl(self):
        """测试JSONL格式解析"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False, encoding='utf-8') as f:
            f.write('{"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"}\n')
            f.write('{"account": "A00002", "login_time": "2024-01-15T09:00:00", "ip": "192.168.1.101", "device_type": "Mobile", "auth_result": "success"}\n')
            temp_path = f.name

        try:
            parser = JSONLogParser()
            records = parser.parse(temp_path)

            assert len(records) == 2
            assert records[0].account == "A00001"
            assert records[1].account == "A00002"
        finally:
            os.unlink(temp_path)

    def test_parse_json_array(self):
        """测试JSON数组格式解析"""
        data = [
            {"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"},
            {"account": "A00002", "login_time": "2024-01-15T09:00:00", "ip": "192.168.1.101", "device_type": "Mobile", "auth_result": "success"},
        ]

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(data, f)
            temp_path = f.name

        try:
            parser = JSONLogParser()
            records = parser.parse(temp_path)

            assert len(records) == 2
        finally:
            os.unlink(temp_path)

    def test_supports(self):
        """测试文件格式支持"""
        parser = JSONLogParser()
        assert parser.supports("test.json")
        assert parser.supports("test.jsonl")
        assert not parser.supports("test.csv")


class TestCSVLogParser:
    """CSV解析器测试"""

    def test_parse_csv(self):
        """测试CSV格式解析"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, encoding='utf-8') as f:
            f.write("account,login_time,ip,device_type,auth_result\n")
            f.write("A00001,2024-01-15 08:30:00,192.168.1.100,PC,success\n")
            f.write("A00002,2024-01-15 09:00:00,192.168.1.101,Mobile,failed\n")
            temp_path = f.name

        try:
            parser = CSVLogParser()
            records = parser.parse(temp_path)

            assert len(records) == 2
            assert records[0].account == "A00001"
            assert records[0].device_type == "PC"
            assert records[1].account == "A00002"
            assert records[1].auth_result == "failed"
        finally:
            os.unlink(temp_path)

    def test_parse_csv_with_aliases(self):
        """测试CSV列名别名"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, encoding='utf-8') as f:
            f.write("user,time,ip_address,device,status\n")
            f.write("A00001,2024-01-15 08:30:00,192.168.1.100,PC,success\n")
            temp_path = f.name

        try:
            parser = CSVLogParser()
            records = parser.parse(temp_path)

            assert len(records) == 1
            assert records[0].account == "A00001"
        finally:
            os.unlink(temp_path)

    def test_supports(self):
        """测试文件格式支持"""
        parser = CSVLogParser()
        assert parser.supports("test.csv")
        assert not parser.supports("test.json")


class TestSSOLogParser:
    """SSO解析器测试"""

    def test_supports(self):
        """测试文件格式支持"""
        parser = SSOLogParser()
        assert parser.supports("sso_log.jsonl")
        assert parser.supports("test_sso.json")
        assert not parser.supports("test.json")

    def test_parse_sso_jsonl(self):
        """测试SSO JSONL格式"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False, encoding='utf-8') as f:
            f.write('{"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success", "token": "abc123", "fingerprint": "fp123"}\n')
            temp_path = f.name

        try:
            parser = SSOLogParser()
            records = parser.parse(temp_path)

            assert len(records) == 1
            assert records[0].account == "A00001"
            assert records[0].extra is not None
            assert records[0].extra["token"] == "abc123"
        finally:
            os.unlink(temp_path)


class TestGetParser:
    """解析器工厂测试"""

    def test_get_parser_json(self):
        """测试获取JSON解析器"""
        parser = get_parser("test.json")
        assert isinstance(parser, JSONLogParser)

    def test_get_parser_jsonl(self):
        """测试获取JSONL解析器"""
        parser = get_parser("test.jsonl")
        assert isinstance(parser, JSONLogParser)

    def test_get_parser_csv(self):
        """测试获取CSV解析器"""
        parser = get_parser("test.csv")
        assert isinstance(parser, CSVLogParser)

    def test_get_parser_unknown(self):
        """测试未知格式返回None"""
        parser = get_parser("test.txt")
        assert parser is None


class TestParseLogFile:
    """解析入口测试"""

    def test_parse_log_file_jsonl(self):
        """测试解析JSONL文件"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False, encoding='utf-8') as f:
            f.write('{"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"}\n')
            temp_path = f.name

        try:
            records = parse_log_file(temp_path)

            assert len(records) == 1
            assert records[0].account == "A00001"
        finally:
            os.unlink(temp_path)

    def test_parse_log_file_unsupported(self):
        """测试不支持的文件格式"""
        with pytest.raises(ValueError, match="Unsupported file format"):
            parse_log_file("test.txt")


if __name__ == '__main__':
    pytest.main([__file__, '-v'])