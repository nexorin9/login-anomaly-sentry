"""Isolation Forest引擎单元测试"""

import pytest
import numpy as np
from src.engines.iforest_detector import IsolationForestDetector
from src.engines.anomaly_scorer import AnomalyScorer


class TestIsolationForestDetector:
    """Isolation Forest检测引擎测试"""

    def setup_method(self):
        """每个测试前初始化检测器"""
        self.detector = IsolationForestDetector(n_estimators=100, contamination=0.1)

    def test_detect_single_anomaly(self):
        """测试单个异常向量识别"""
        # 正常数据：集中在0附近
        normal_data = np.random.randn(100, 5)

        # 训练
        self.detector.fit(normal_data)

        # 异常数据：远离正常中心
        anomaly_data = np.array([[10.0, 10.0, 10.0, 10.0, 10.0]])

        # 使用score()获取异常分数（lower=more anomalous）
        scores = self.detector.score(anomaly_data)
        assert scores[0] < 0, f"异常数据分数应<0，实际={scores[0]}"

    def test_detect_batch(self):
        """测试批量检测"""
        # 正常数据和异常数据混合 - 训练用正常数据，测试用混合数据
        normal_data = np.random.randn(90, 5)
        test_anomaly_data = np.random.randn(10, 5) * 5 + 10  # 异常数据
        test_data = np.vstack([normal_data[:50], test_anomaly_data])  # 只用部分正常数据训练

        detector = IsolationForestDetector(n_estimators=50, contamination=0.1)
        detector.fit(test_data)

        # 所有数据检测
        all_data = np.vstack([normal_data[50:], test_anomaly_data])
        labels = detector.detect(all_data)
        scores = detector.score(all_data)

        # 异常数据的分数应该低于正常数据
        assert np.mean(scores[len(normal_data[50:]):]) < np.mean(scores[:len(normal_data[50:])])

    def test_threshold_parameter(self):
        """测试不同contamination参数"""
        # 创建明显可分的数据
        normal_data = np.random.randn(100, 3) * 0.5
        anomaly_data = np.random.randn(50, 3) * 3 + 5
        train_data = np.vstack([normal_data, anomaly_data])

        # 低contamination
        detector_low = IsolationForestDetector(n_estimators=50, contamination=0.01)
        detector_low.fit(train_data)
        labels_low, scores_low = detector_low.predict(train_data)

        # 高contamination
        detector_high = IsolationForestDetector(n_estimators=50, contamination=0.3)
        detector_high.fit(train_data)
        labels_high, scores_high = detector_high.predict(train_data)

        # 高contamination应该检测出更多异常
        assert np.sum(labels_high == -1) > np.sum(labels_low == -1)

    def test_score_vs_detect(self):
        """测试score和detect方法的区别"""
        normal_data = np.random.randn(50, 5)
        self.detector.fit(normal_data)

        test_data = np.array([[10.0, 10.0, 10.0, 10.0, 10.0]])
        labels = self.detector.detect(test_data)
        scores = self.detector.score(test_data)

        # detect返回标签(-1或1)，score返回分数（lower=more anomalous）
        assert labels[0] == -1, "异常数据应被标记为-1"
        assert scores[0] < 0, "异常数据分数应<0"

    def test_predict_method(self):
        """测试predict方法返回(labels, scores)"""
        normal_data = np.random.randn(50, 5)
        self.detector.fit(normal_data)

        test_data = np.array([[10.0, 10.0, 10.0, 10.0, 10.0], [0.0, 0.0, 0.0, 0.0, 0.0]])
        labels, scores = self.detector.predict(test_data)

        assert len(labels) == 2
        assert len(scores) == 2
        assert labels[0] == -1, "第一个样本是异常应标记为-1"
        assert labels[1] == 1, "第二个样本是正常应标记为1"


class TestAnomalyScorer:
    """异常评分器测试"""

    def test_normalize_scores(self):
        """测试异常评分归一化"""
        scorer = AnomalyScorer()

        # 原始异常分数（来自IF，lower=more anomalous）
        raw_scores = np.array([-0.5, -0.3, -0.1, 0.0, 0.2])
        normalized = scorer.normalize_scores(raw_scores, direction="lower_anomaly")

        # 归一化后应该在0-1范围
        assert np.all(normalized >= 0)
        assert np.all(normalized <= 1)
        # 最低分(-0.5)应变成最高分(1.0)，最高分(0.2)应变成最低分(0.0)
        assert normalized[0] > normalized[-1]

    def test_combine_scores(self):
        """测试多维度分数融合"""
        scorer = AnomalyScorer()

        scores_list = [
            np.array([0.1, 0.2, 0.3]),
            np.array([0.3, 0.2, 0.1]),
        ]
        weights = [0.5, 0.5]
        combined = scorer.combine_scores(scores_list, weights)

        expected = np.array([0.2, 0.2, 0.2])
        np.testing.assert_array_almost_equal(combined, expected)

    def test_classify_risk(self):
        """测试风险分级"""
        scorer = AnomalyScorer()

        scores = np.array([0.0, 0.3, 0.5, 0.7, 0.9, 1.0])
        labels = scorer.classify_risk(scores, thresholds=(0.7, 0.4))

        # 0=低风险, 1=中风险, 2=高风险
        assert labels[0] == 0  # 0.0 < 0.4 -> 低风险
        assert labels[1] == 0  # 0.3 < 0.4 -> 低风险
        assert labels[2] == 1  # 0.4 <= 0.5 < 0.7 -> 中风险
        assert labels[3] == 2  # 0.7 >= 0.7 -> 高风险 (边界值)
        assert labels[4] == 2  # 0.9 >= 0.7 -> 高风险
        assert labels[5] == 2  # 1.0 >= 0.7 -> 高风险

    def test_rank_accounts(self):
        """测试账户排名"""
        scorer = AnomalyScorer()

        accounts = ["A", "B", "C", "D"]
        scores = np.array([0.1, 0.3, 0.2, 0.5])
        ranked = scorer.rank_accounts(accounts, scores)

        assert ranked[0] == ("D", 0.5)  # 最高分排第一
        assert ranked[1] == ("B", 0.3)
        assert ranked[2] == ("C", 0.2)
        assert ranked[3] == ("A", 0.1)  # 最低分排最后

    def test_rank_accounts_top_k(self):
        """测试只返回top_k账户"""
        scorer = AnomalyScorer()

        accounts = ["A", "B", "C", "D"]
        scores = np.array([0.1, 0.3, 0.2, 0.5])
        ranked = scorer.rank_accounts(accounts, scores, top_k=2)

        assert len(ranked) == 2
        assert ranked[0] == ("D", 0.5)
        assert ranked[1] == ("B", 0.3)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])