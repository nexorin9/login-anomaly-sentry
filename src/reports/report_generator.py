"""Report generation module for anomaly detection results."""

from typing import Dict, List, Optional
import json
import csv


def generate_anomaly_report(
    scores: Dict[str, Dict],
    min_score: float = 0.5
) -> List[Dict]:
    """Generate anomaly report from scores.

    Args:
        scores: Account scores from FusionScorer
        min_score: Minimum score to include in report

    Returns:
        List of anomaly records
    """
    anomalies = []
    for account, details in scores.items():
        if details["combined_score"] >= min_score:
            anomalies.append({
                "account": account,
                "risk_level": details["risk_level"],
                "combined_score": details["combined_score"],
                "normalized_if_score": details.get("normalized_if_score", 0),
                "if_original_score": details.get("if_original_score", 0),
                "spc_alert_count": details.get("spc_alert_count", 0),
                "spc_alerts": details.get("spc_alerts", [])
            })

    # Sort by combined score descending
    anomalies.sort(key=lambda x: x["combined_score"], reverse=True)
    return anomalies


def generate_detail_record(
    account: str,
    details: Dict,
    spc_alerts: Optional[List[str]] = None
) -> str:
    """Generate detailed text record for an account.

    Args:
        account: Account identifier
        details: Score details
        spc_alerts: Optional list of SPC alert descriptions

    Returns:
        Formatted string with account anomaly details
    """
    lines = [
        f"账户: {account}",
        f"  风险等级: {details['risk_level']}",
        f"  综合评分: {details['combined_score']:.3f}",
        f"  Isolation Forest评分: {details.get('normalized_if_score', 0):.3f} (原始: {details.get('if_original_score', 0):.3f})",
        f"  SPC告警数: {details.get('spc_alert_count', 0)}"
    ]

    if spc_alerts:
        lines.append("  SPC告警详情:")
        for alert in spc_alerts:
            lines.append(f"    - {alert}")

    return "\n".join(lines)


def output_json(anomalies: List[Dict], output_path: str) -> None:
    """Output anomaly report as JSON.

    Args:
        anomalies: List of anomaly records
        output_path: Output file path
    """
    output = {
        "summary": {
            "total_anomalies": len(anomalies),
            "high_risk": sum(1 for a in anomalies if a["risk_level"] == "高风险"),
            "medium_risk": sum(1 for a in anomalies if a["risk_level"] == "中风险"),
        },
        "anomalies": anomalies
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)


def output_csv(anomalies: List[Dict], output_path: str) -> None:
    """Output anomaly report as CSV.

    Args:
        anomalies: List of anomaly records
        output_path: Output file path
    """
    if not anomalies:
        return

    with open(output_path, "w", encoding="utf-8", newline="") as f:
        # Flatten spc_alerts for CSV
        fieldnames = ["account", "risk_level", "combined_score", "normalized_if_score",
                      "if_original_score", "spc_alert_count", "spc_alerts"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for anomaly in anomalies:
            row = {k: v for k, v in anomaly.items() if k in fieldnames}
            row["spc_alerts"] = "; ".join(anomaly.get("spc_alerts", []))
            writer.writerow(row)


class ReportGenerator:
    """Generates formatted reports from anomaly detection results."""

    def __init__(self, min_risk_score: float = 0.5):
        """Initialize report generator.

        Args:
            min_risk_score: Minimum combined score for inclusion
        """
        self.min_risk_score = min_risk_score

    def generate(
        self,
        scores: Dict[str, Dict],
        format: str = "console"
    ) -> str:
        """Generate report in specified format.

        Args:
            scores: Account scores from FusionScorer
            format: Output format (console/json/csv)

        Returns:
            Formatted report string (for console) or empty string (for file output)
        """
        anomalies = generate_anomaly_report(scores, self.min_risk_score)

        if format == "json":
            return ""
        elif format == "csv":
            return ""

        # Console format
        lines = []
        lines.append(f"\n{'='*60}")
        lines.append(f"异常账户检测报告")
        lines.append(f"{'='*60}")
        lines.append(f"总计检测账户: {len(scores)}")
        lines.append(f"异常账户数: {len(anomalies)}")
        lines.append(f"  高风险: {sum(1 for a in anomalies if a['risk_level'] == '高风险')}")
        lines.append(f"  中风险: {sum(1 for a in anomalies if a['risk_level'] == '中风险')}")
        lines.append(f"  低风险: {sum(1 for a in anomalies if a['risk_level'] == '低风险')}")
        lines.append(f"{'='*60}\n")

        if not anomalies:
            lines.append("未检测到异常账户")
            return "\n".join(lines)

        lines.append(f"{'账户':<15} {'风险等级':<10} {'综合评分':<10} {'IF评分':<10} {'SPC告警数':<10}")
        lines.append("-" * 60)

        for anomaly in anomalies:
            lines.append(
                f"{anomaly['account']:<15} "
                f"{anomaly['risk_level']:<10} "
                f"{anomaly['combined_score']:<10.3f} "
                f"{anomaly.get('normalized_if_score', 0):<10.3f} "
                f"{anomaly.get('spc_alert_count', 0):<10}"
            )

        return "\n".join(lines)

    def save(self, anomalies: List[Dict], output_path: str, format: str = "json") -> None:
        """Save anomaly report to file.

        Args:
            anomalies: List of anomaly records
            output_path: Output file path
            format: Output format (json/csv)
        """
        if format == "json":
            output_json(anomalies, output_path)
        elif format == "csv":
            output_csv(anomalies, output_path)