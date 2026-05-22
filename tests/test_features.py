"""特征工程模块单元测试"""

import pytest
from datetime import datetime
from src.features.feature_engine import FeatureEngine, TimeFeatures, IPFeatures, DeviceFeatures
from src.data_adapter import LogRecord


class TestFeatureEngine:
    """特征工程引擎测试"""

    def setup_method(self):
        """每个测试前初始化特征引擎"""
        self.engine = FeatureEngine()

    def test_extract_time_features_morning(self):
        """测试早上时间段识别"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 9, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 11, 30), ip='192.168.1.1', device_type='PC', auth_result='success'),
        ]
        time_feats = self.engine.extract_time_features(records)
        assert time_feats.morning_ratio == 1.0
        assert time_feats.afternoon_ratio == 0.0

    def test_extract_time_features_night(self):
        """测试凌晨时间段识别"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 3, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 5, 30), ip='192.168.1.1', device_type='PC', auth_result='success'),
        ]
        time_feats = self.engine.extract_time_features(records)
        assert time_feats.night_ratio == 1.0

    def test_extract_time_features_weekend(self):
        """测试周末识别"""
        # 2024-01-06 是周六
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 6, 10, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 7, 10, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),  # 周日
        ]
        time_feats = self.engine.extract_time_features(records)
        assert time_feats.weekend_ratio == 1.0

    def test_extract_ip_features_single(self):
        """测试单IP场景"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 9, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 10, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
        ]
        ip_feats = self.engine.extract_ip_features(records)
        assert ip_feats.unique_ip_count == 1
        assert ip_feats.ip_change_rate == 0.0

    def test_extract_ip_features_multiple(self):
        """测试多IP变化率计算"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 9, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 10, 0), ip='192.168.1.2', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 11, 0), ip='192.168.1.3', device_type='PC', auth_result='success'),
        ]
        ip_feats = self.engine.extract_ip_features(records)
        assert ip_feats.unique_ip_count == 3
        assert ip_feats.ip_change_rate == 1.0  # 所有登录IP都不同

    def test_extract_device_features(self):
        """测试设备类型识别"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 9, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 10, 0), ip='192.168.1.1', device_type='Mobile', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 11, 0), ip='192.168.1.1', device_type='Mobile', auth_result='success'),
        ]
        device_feats = self.engine.extract_device_features(records)
        assert device_feats.unique_device_count == 2
        assert device_feats.device_switch_rate == pytest.approx(0.5, rel=0.01)

    def test_build_feature_vector(self):
        """测试特征向量构建"""
        records = [
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 9, 0), ip='192.168.1.1', device_type='PC', auth_result='success'),
            LogRecord(account='TEST', login_time=datetime(2024, 1, 1, 10, 0), ip='192.168.1.2', device_type='Mobile', auth_result='success'),
        ]
        self.engine.add_records(records)
        fv = self.engine.build_feature_vector('TEST')

        assert fv.account == 'TEST'
        assert isinstance(fv.to_vector(), list)
        assert len(fv.to_vector()) == 13  # 13维特征向量

    def test_feature_vector_empty(self):
        """测试空账户特征向量"""
        fv = self.engine.build_feature_vector('NONEXISTENT')
        assert fv.account == 'NONEXISTENT'
        vec = fv.to_vector()
        # 空账户返回默认特征向量（13维）
        assert len(vec) == 13


if __name__ == '__main__':
    pytest.main([__file__, '-v'])