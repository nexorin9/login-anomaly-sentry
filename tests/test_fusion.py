"""融合评分模块单元测试"""

import pytest
from src.engines.fusion_scorer import (
    FusionScorer,
    normalize_scores,
    combine_with_spc,
    risk_level_classification,
)


class TestNormalizeScores:
    """归一化分数测试"""

    def test_normalize_scores_basic(self):
        """测试基本归一化"""
        scores = [-0.5, -0.3, -0.1, 0.0, 0.2]
        normalized = normalize_scores(scores)

        assert len(normalized) == 5
        assert all(0 <= n <= 1 for n in normalized)
        # 最低分应变成最高归一化分数
        assert normalized[0] > normalized[-1]

    def test_normalize_scores_empty(self):
        """测试空输入"""
        assert normalize_scores([]) == []

    def test_normalize_scores_same_value(self):
        """测试所有值相同"""
        scores = [0.5, 0.5, 0.5]
        normalized = normalize_scores(scores)
        assert all(n == 0.5 for n in normalized)


class TestCombineWithSPC:
    """SPC融合测试"""

    def test_combine_no_alerts(self):
        """测试无SPC告警"""
        combined = combine_with_spc(0.5, [], if_weight=0.6, spc_weight=0.4)
        assert combined == 0.3  # 0.6 * 0.5 + 0.4 * 0

    def test_combine_with_alerts(self):
        """测试有SPC告警"""
        combined = combine_with_spc(0.5, ["alert1", "alert2", "alert3"], if_weight=0.6, spc_weight=0.4)
        # SPC contribution = min(3 * 0.2, 1.0) = 0.6
        expected = 0.6 * 0.5 + 0.4 * 0.6
        assert abs(combined - expected) < 1e-6

    def test_combine_max_spc_contribution(self):
        """测试SPC贡献上限"""
        combined = combine_with_spc(0.5, ["a"] * 10, if_weight=0.6, spc_weight=0.4)
        # SPC贡献上限为1.0
        expected = 0.6 * 0.5 + 0.4 * 1.0
        assert abs(combined - expected) < 1e-6


class TestRiskLevelClassification:
    """风险分级测试"""

    def test_high_risk(self):
        """测试高风险"""
        level, color = risk_level_classification(0.8)
        assert level == "高风险"
        assert color == "red"

    def test_medium_risk(self):
        """测试中风险"""
        level, color = risk_level_classification(0.5)
        assert level == "中风险"
        assert color == "yellow"

    def test_low_risk(self):
        """测试低风险"""
        level, color = risk_level_classification(0.2)
        assert level == "低风险"
        assert color == "green"

    def test_threshold_boundary(self):
        """测试阈值边界"""
        level, _ = risk_level_classification(0.7)
        assert level == "高风险"

        level, _ = risk_level_classification(0.69)
        assert level == "中风险"

        level, _ = risk_level_classification(0.4)
        assert level == "中风险"

        level, _ = risk_level_classification(0.39)
        assert level == "低风险"


class TestFusionScorer:
    """融合评分器测试"""

    def setup_method(self):
        """每个测试前初始化"""
        self.scorer = FusionScorer(if_weight=0.6, spc_weight=0.4)

    def test_score_account(self):
        """测试单账户评分"""
        result = self.scorer.score_account(-0.3, ["alert1", "alert2"])

        assert "normalized_if_score" in result
        assert "combined_score" in result
        assert "risk_level" in result
        assert "risk_color" in result
        assert "spc_alert_count" in result
        assert result["spc_alert_count"] == 2

    def test_score_account_high_risk(self):
        """测试高风险账户"""
        result = self.scorer.score_account(0.5, ["alert1", "alert2", "alert3", "alert4", "alert5"])
        assert result["risk_level"] == "高风险"

    def test_score_account_low_risk(self):
        """测试低风险账户"""
        result = self.scorer.score_account(-0.5, [])
        assert result["risk_level"] == "低风险"

    def test_score_all_accounts(self):
        """测试批量评分"""
        if_results = {
            "A001": -0.5,
            "A002": -0.3,
            "A003": 0.2,
        }
        spc_results = {
            "A001": [],
            "A002": ["alert1"],
            "A003": ["alert1", "alert2", "alert3"],
        }

        scores = self.scorer.score_all_accounts(if_results, spc_results)

        assert len(scores) == 3
        assert "A001" in scores
        assert "A002" in scores
        assert "A003" in scores

    def test_get_high_risk_accounts(self):
        """测试高风险账户筛选"""
        scores = {
            "A001": {"combined_score": 0.8, "risk_level": "高风险"},
            "A002": {"combined_score": 0.5, "risk_level": "中风险"},
            "A003": {"combined_score": 0.9, "risk_level": "高风险"},
        }

        high_risk = self.scorer.get_high_risk_accounts(scores, min_score=0.7)

        assert len(high_risk) == 2
        assert high_risk[0][0] == "A003"  # 最高分排第一
        assert high_risk[1][0] == "A001"


if __name__ == '__main__':
    pytest.main([__file__, '-v'])