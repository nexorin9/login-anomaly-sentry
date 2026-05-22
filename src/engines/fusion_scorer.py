"""Fusion scoring engine that combines Isolation Forest and SPC results."""

from typing import Dict, List, Optional, Tuple
import json


def normalize_scores(if_scores: List[float]) -> List[float]:
    """Normalize Isolation Forest scores to 0-1 range.

    Isolation Forest returns anomaly scores where lower = more anomalous.
    We normalize to 0-1 where higher = more anomalous.

    Args:
        if_scores: List of Isolation Forest anomaly scores

    Returns:
        List of normalized scores (0-1, higher = more anomalous)
    """
    if not if_scores:
        return []

    min_score = min(if_scores)
    max_score = max(if_scores)

    if max_score == min_score:
        # All scores are the same, return 0.5 (neutral)
        return [0.5] * len(if_scores)

    # Normalize: lower original score = higher anomaly = closer to 1
    # IF score range is typically (-0.5, 0.5) or similar
    normalized = [(max_score - s) / (max_score - min_score) for s in if_scores]
    return normalized


def combine_with_spc(
    normalized_if_score: float,
    spc_alerts: List[str],
    if_weight: float = 0.6,
    spc_weight: float = 0.4
) -> float:
    """Combine normalized Isolation Forest score with SPC alerts.

    Args:
        normalized_if_score: Normalized IF score (0-1, higher = more anomalous)
        spc_alerts: List of SPC alert messages
        if_weight: Weight for Isolation Forest score
        spc_weight: Weight for SPC alerts

    Returns:
        Combined risk score (0-1)
    """
    # SPC contributes based on number and severity of alerts
    spc_contribution = min(len(spc_alerts) * 0.2, 1.0)  # Max 1.0 from SPC

    combined = (if_weight * normalized_if_score) + (spc_weight * spc_contribution)
    return min(combined, 1.0)  # Cap at 1.0


def risk_level_classification(
    combined_score: float,
    high_threshold: float = 0.7,
    medium_threshold: float = 0.4
) -> Tuple[str, str]:
    """Classify risk level based on combined score.

    Args:
        combined_score: Combined risk score (0-1)
        high_threshold: Threshold for high risk
        medium_threshold: Threshold for medium risk

    Returns:
        Tuple of (risk_level, color_tag) where color_tag is for CLI display
    """
    if combined_score >= high_threshold:
        return "高风险", "red"
    elif combined_score >= medium_threshold:
        return "中风险", "yellow"
    else:
        return "低风险", "green"


class FusionScorer:
    """Unified anomaly scoring interface combining multiple detection methods."""

    def __init__(self, if_weight: float = 0.6, spc_weight: float = 0.4):
        """Initialize fusion scorer.

        Args:
            if_weight: Weight for Isolation Forest score
            spc_weight: Weight for SPC alerts
        """
        self.if_weight = if_weight
        self.spc_weight = spc_weight
        self.high_threshold = 0.7
        self.medium_threshold = 0.4

    def score_account(
        self,
        if_score: float,
        spc_alerts: List[str]
    ) -> Dict:
        """Score a single account.

        Args:
            if_score: Isolation Forest anomaly score
            spc_alerts: List of SPC alert descriptions

        Returns:
            Dict with normalized_if_score, combined_score, risk_level, risk_color
        """
        normalized_if = normalize_scores([if_score])[0]
        combined = combine_with_spc(normalized_if, spc_alerts, self.if_weight, self.spc_weight)
        risk_level, risk_color = risk_level_classification(
            combined, self.high_threshold, self.medium_threshold
        )

        return {
            "normalized_if_score": round(normalized_if, 3),
            "combined_score": round(combined, 3),
            "risk_level": risk_level,
            "risk_color": risk_color,
            "spc_alert_count": len(spc_alerts)
        }

    def score_all_accounts(
        self,
        if_results: Dict[str, float],
        spc_results: Dict[str, List[str]]
    ) -> Dict[str, Dict]:
        """Score all accounts.

        Args:
            if_results: Dict mapping account -> IF anomaly score
            spc_results: Dict mapping account -> list of SPC alerts

        Returns:
            Dict mapping account -> score details
        """
        all_scores = {}
        all_if_scores = list(if_results.values())
        normalized_if_scores = normalize_scores(all_if_scores)

        accounts = list(if_results.keys())
        for i, account in enumerate(accounts):
            spc_alerts = spc_results.get(account, [])
            score_details = self.score_account(if_results[account], spc_alerts)
            score_details["if_original_score"] = if_results[account]
            all_scores[account] = score_details

        return all_scores

    def get_high_risk_accounts(
        self,
        scores: Dict[str, Dict],
        min_score: float = 0.7
    ) -> List[Tuple[str, Dict]]:
        """Get accounts with risk score above threshold.

        Args:
            scores: Output from score_all_accounts
            min_score: Minimum combined score

        Returns:
            List of (account, score_details) tuples sorted by score descending
        """
        high_risk = [
            (account, details)
            for account, details in scores.items()
            if details["combined_score"] >= min_score
        ]
        high_risk.sort(key=lambda x: x[1]["combined_score"], reverse=True)
        return high_risk


def export_scores_json(scores: Dict[str, Dict], output_path: str) -> None:
    """Export scores to JSON file.

    Args:
        scores: Score results
        output_path: Output file path
    """
    output = {
        "total_accounts": len(scores),
        "high_risk_count": sum(1 for s in scores.values() if s["risk_level"] == "高风险"),
        "medium_risk_count": sum(1 for s in scores.values() if s["risk_level"] == "中风险"),
        "low_risk_count": sum(1 for s in scores.values() if s["risk_level"] == "低风险"),
        "anomalies": scores
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)


def export_scores_csv(scores: Dict[str, Dict], output_path: str) -> None:
    """Export scores to CSV file.

    Args:
        scores: Score results
        output_path: Output file path
    """
    import csv

    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["account", "risk_level", "combined_score", "normalized_if_score", "if_original_score", "spc_alert_count"])

        for account, details in sorted(scores.items(), key=lambda x: x[1]["combined_score"], reverse=True):
            writer.writerow([
                account,
                details["risk_level"],
                details["combined_score"],
                details["normalized_if_score"],
                details.get("if_original_score", 0),
                details["spc_alert_count"]
            ])