"""CLI application for Login Anomaly Sentry."""

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress
from typing import Optional
import json
import sys

from ..data_adapter import get_parser, parse_log_file
from ..features.feature_engine import FeatureEngine
from ..engines.iforest_detector import IsolationForestDetector
from ..engines.spc_engine_wrapper import SPCEngine
from ..engines.fusion_scorer import FusionScorer
from ..reports.report_generator import ReportGenerator

app = typer.Typer(
    name="login-anomaly-sentry",
    help="医院HIS/SSO登录行为异常检测系统"
)
console = Console()


@app.command()
def analyze(
    input: str = typer.Option(..., "--input", "-i", help="登录日志文件路径（JSONL/CSV格式）"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="报告输出文件路径"),
    format: str = typer.Option("console", "--format", "-f",
                              help="输出格式：console/json/csv"),
    threshold: float = typer.Option(0.1, "--threshold", "-t",
                                   help="Isolation Forest污染率参数（0.01-0.5）"),
    account: Optional[str] = typer.Option(None, "--account", "-a",
                                          help="指定账户过滤（可选）"),
    contamination: Optional[float] = typer.Option(None, "--contamination",
                                                   help="Isolation Forest contamination参数，覆盖threshold")
) -> None:
    """分析登录日志，检测异常账户。

    示例：
        python -m login_anomaly_sentry analyze --input data/logs.jsonl
        python -m login_anomaly_sentry analyze -i data/logs.jsonl -f json -o output.json
    """
    try:
        parser = get_parser(input)
        if parser is None:
            console.print(f"[red]不支持的文件格式: {input}[/red]")
            raise typer.Exit(1)
        records = parser.parse(input)

        if account:
            records = [r for r in records if r.account == account]
            console.print(f"[cyan]已过滤账户: {account}，剩余记录数: {len(records)}[/cyan]")

        if not records:
            console.print("[yellow]未找到日志记录[/yellow]")
            return

        # 特征工程
        console.print("[cyan]正在进行特征工程...[/cyan]")
        feature_engine = FeatureEngine()
        feature_engine.add_records(records)
        account_features = feature_engine.get_all_feature_vectors()

        if not account_features:
            console.print("[yellow]未能提取有效特征[/yellow]")
            return

        # Isolation Forest 检测
        contamination_value = contamination if contamination is not None else threshold
        console.print(f"[cyan]正在执行Isolation Forest异常检测 (contamination={contamination_value})...[/cyan]")
        iforest = IsolationForestDetector(contamination=contamination_value)
        # Build feature vectors for all accounts
        feature_vecs = {}
        for acc, feat_vec in account_features.items():
            if hasattr(feat_vec, 'to_vector'):
                feature_vecs[acc] = feat_vec.to_vector()
            else:
                feature_vecs[acc] = []
        # Convert to numpy array for detection
        import numpy as np
        accounts_list = list(feature_vecs.keys())
        if accounts_list:
            X = np.array([feature_vecs[acc] for acc in accounts_list])
            iforest.fit(X)
            labels, scores = iforest.predict(X)
            if_results = {acc: scores[i] for i, acc in enumerate(accounts_list)}

        # SPC 控制图检测
        console.print("[cyan]正在执行SPC统计过程控制检测...[/cyan]")
        spc = SPCEngine()
        spc_results = spc.detect_all_features(account_features)

        # 融合评分
        console.print("[cyan]正在计算融合风险评分...[/cyan]")
        fusion_scorer = FusionScorer()
        all_scores = fusion_scorer.score_all_accounts(if_results, spc_results)

        # 生成报告
        report_gen = ReportGenerator(min_risk_score=0.5)
        anomalies = []
        for acc, details in all_scores.items():
            if details["combined_score"] >= 0.5:
                anomalies.append({
                    "account": acc,
                    "risk_level": details["risk_level"],
                    "combined_score": details["combined_score"],
                    "normalized_if_score": details.get("normalized_if_score", 0),
                    "if_original_score": details.get("if_original_score", 0),
                    "spc_alert_count": details.get("spc_alert_count", 0),
                    "spc_alerts": spc_results.get(acc, [])
                })

        anomalies.sort(key=lambda x: x["combined_score"], reverse=True)

        # 输出结果
        if format == "json" and output:
            output_data = {
                "summary": {
                    "total_accounts": len(all_scores),
                    "total_anomalies": len(anomalies),
                    "high_risk": sum(1 for a in anomalies if a["risk_level"] == "高风险"),
                    "medium_risk": sum(1 for a in anomalies if a["risk_level"] == "中风险"),
                    "low_risk": sum(1 for a in anomalies if a["risk_level"] == "低风险")
                },
                "anomalies": anomalies
            }
            with open(output, "w", encoding="utf-8") as f:
                json.dump(output_data, f, ensure_ascii=False, indent=2)
            console.print(f"[green]报告已保存至: {output}[/green]")

        elif format == "csv" and output:
            import csv
            with open(output, "w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=[
                    "account", "risk_level", "combined_score",
                    "normalized_if_score", "if_original_score",
                    "spc_alert_count", "spc_alerts"
                ])
                writer.writeheader()
                for anomaly in anomalies:
                    row = {k: v for k, v in anomaly.items()}
                    row["spc_alerts"] = "; ".join(anomaly.get("spc_alerts", []))
                    writer.writerow(row)
            console.print(f"[green]报告已保存至: {output}[/green]")

        else:
            # Console output with Rich
            print_report(all_scores, anomalies)

    except Exception as e:
        console.print(f"[red]错误: {str(e)}[/red]")
        raise typer.Exit(1)


def print_report(scores: dict, anomalies: list) -> None:
    """Print report to console with Rich formatting."""
    console.print()
    console.print(f"[bold cyan]{'='*70}[/bold cyan]")
    console.print(f"[bold cyan]登录异常检测报告[/bold cyan]")
    console.print(f"[bold cyan]{'='*70}[/bold cyan]")

    total_accounts = len(scores)
    console.print(f"总计检测账户: [yellow]{total_accounts}[/yellow]")

    if anomalies:
        high_risk = sum(1 for a in anomalies if a["risk_level"] == "高风险")
        medium_risk = sum(1 for a in anomalies if a["risk_level"] == "中风险")
        low_risk = sum(1 for a in anomalies if a["risk_level"] == "低风险")

        console.print(f"异常账户数: [red]{len(anomalies)}[/red]")
        console.print(f"  高风险: [red]{high_risk}[/red]")
        console.print(f"  中风险: [yellow]{medium_risk}[/yellow]")
        console.print(f"  低风险: [green]{low_risk}[/green]")
    else:
        console.print("异常账户数: [green]0[/green]")

    console.print()

    if anomalies:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("账户", style="cyan", width=12)
        table.add_column("风险等级", width=10)
        table.add_column("综合评分", justify="right", width=10)
        table.add_column("IF评分", justify="right", width=10)
        table.add_column("SPC告警", justify="right", width=8)

        for anomaly in anomalies:
            risk_style = {
                "高风险": "red",
                "中风险": "yellow",
                "低风险": "green"
            }.get(anomaly["risk_level"], "white")

            table.add_row(
                f"[{risk_style}]{anomaly['account']}[/{risk_style}]",
                f"[{risk_style}]{anomaly['risk_level']}[/{risk_style}]",
                f"[{risk_style}]{anomaly['combined_score']:.3f}[/{risk_style}]",
                f"[{risk_style}]{anomaly.get('normalized_if_score', 0):.3f}[/{risk_style}]",
                f"[{risk_style}]{anomaly.get('spc_alert_count', 0)}[/{risk_style}]"
            )

        console.print(table)
    else:
        console.print("[green]未检测到异常账户[/green]")

    console.print()


@app.command()
def version() -> None:
    """显示版本信息。"""
    console.print("[cyan]Login Anomaly Sentry v0.1.0[/cyan]")
    console.print("[cyan]医院HIS/SSO登录行为异常检测系统[/cyan]")


if __name__ == "__main__":
    app()