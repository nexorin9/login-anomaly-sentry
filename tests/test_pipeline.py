"""集成测试：验证完整分析流程"""

import sys
from pathlib import Path

# 确保导入路径正确
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.data_adapter import get_parser, parse_log_file
from src.features.feature_engine import FeatureEngine
from src.engines.iforest_detector import IsolationForestDetector
from src.engines.spc_engine_wrapper import SPCEngine
from src.engines.fusion_scorer import FusionScorer
from src.reports.report_generator import ReportGenerator

import numpy as np


def test_pipeline():
    """测试完整分析流程"""
    # 1. 解析日志
    log_file = Path(__file__).parent.parent / "data" / "mock_login_logs.jsonl"
    parser = get_parser(str(log_file))
    assert parser is not None, "无法获取解析器"

    records = parser.parse(str(log_file))
    print(f"解析记录数: {len(records)}")
    assert len(records) > 0, "未解析到任何记录"

    # 2. 特征工程
    feature_engine = FeatureEngine()
    feature_engine.add_records(records)
    account_features = feature_engine.get_all_feature_vectors()
    print(f"特征提取账户数: {len(account_features)}")
    assert len(account_features) > 0, "未提取到特征"

    # 3. Isolation Forest检测
    iforest = IsolationForestDetector(contamination=0.1)
    feature_vecs = {}
    for acc, feat_vec in account_features.items():
        if hasattr(feat_vec, 'to_vector'):
            feature_vecs[acc] = feat_vec.to_vector()
        else:
            feature_vecs[acc] = []
    accounts_list = list(feature_vecs.keys())
    if accounts_list:
        X = np.array([feature_vecs[acc] for acc in accounts_list])
        iforest.fit(X)
        labels, scores = iforest.predict(X)
        if_results = {acc: scores[i] for i, acc in enumerate(accounts_list)}
        print(f"Isolation Forest检测完成，异常账户数: {sum(1 for s in if_results.values() if s > 0.5)}")

    # 4. SPC检测
    spc = SPCEngine()
    spc_results = spc.detect_all_features(account_features)
    print(f"SPC检测完成，告警账户数: {len(spc_results)}")

    # 5. 融合评分
    fusion_scorer = FusionScorer()
    all_scores = fusion_scorer.score_all_accounts(if_results, spc_results)
    print(f"融合评分完成，账户总数: {len(all_scores)}")

    # 6. 生成报告
    report_gen = ReportGenerator(min_risk_score=0.5)
    anomalies = []
    for acc, details in all_scores.items():
        if details["combined_score"] >= 0.5:
            anomalies.append({
                "account": acc,
                "risk_level": details["risk_level"],
                "combined_score": details["combined_score"]
            })
    print(f"检测到异常账户数: {len(anomalies)}")

    print("\n集成测试通过!")
    return True


if __name__ == "__main__":
    success = test_pipeline()
    sys.exit(0 if success else 1)