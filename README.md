# Login-Anomaly-Sentry

医院HIS/SSO登录行为异常检测系统 — 用Isolation Forest + SPC组合检测异常登录（异地登录、短时多设备、异常时间），输出高风险账户清单供信息安全科复核。

## 核心模块

- **数据适配层**：多格式日志解析器（JSON/CSV/SSO）
- **特征工程**：为每个账户建立登录行为特征向量（登录时间分布、IP地理分布、设备类型分布、常用地）
- **Isolation Forest引擎**：对高维登录特征向量进行无监督异常检测
- **SPC控制图引擎**：用EWMA控制图对单维登录特征建立控制图，检测显著偏离
- **融合评分报告生成器**：将Isolation Forest异常分数与SPC告警融合为统一风险评分
- **Rich CLI接口**：支持多种输出格式（JSON/CSV/Console）

## 技术栈

- Python 3.8+
- scikit-learn（Isolation Forest）
- pandas/numpy（数据处理）
- python-rich（彩色终端输出）
- typer（CLI框架）

## 安装

### 环境要求

- Python 3.8 或更高版本
- pip 包管理器

### 安装步骤

1. 克隆项目后，进入项目目录
2. 创建虚拟环境（推荐）：
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Linux/Mac
   # 或
   .venv\Scripts\activate  # Windows
   ```
3. 安装依赖：
   ```bash
   pip install -r requirements.txt
   ```

### 依赖列表

```
scikit-learn>=1.0.0
pandas>=1.3.0
numpy>=1.21.0
rich>=10.0.0
typer>=0.4.0
```

## 使用方法

### 基本用法

```bash
# 分析登录日志（控制台输出）
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format console

# 指定账户分析
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --account A00001

# 输出JSON格式
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format json --output result.json

# 输出CSV格式
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format csv --output result.csv

# 调整异常阈值（contamination参数）
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --threshold 0.05

# 使用不同的contamination值
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --contamination 0.1
```

### CLI参数说明

| 参数 | 短格式 | 说明 | 默认值 |
|------|--------|------|--------|
| `--input` | `-i` | 登录日志文件路径（JSONL/CSV格式） | 必填 |
| `--output` | `-o` | 报告输出文件路径 | 可选 |
| `--format` | `-f` | 输出格式：console/json/csv | console |
| `--threshold` | `-t` | Isolation Forest污染率参数（0.01-0.5） | 0.1 |
| `--account` | `-a` | 指定账户过滤（可选） | 全部 |
| `--contamination` | - | Isolation Forest contamination参数，覆盖threshold | - |

### 输入数据格式

系统支持以下输入格式：

**JSONL格式（推荐）**
```json
{"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"}
{"account": "A00001", "login_time": "2024-01-15T14:00:00", "ip": "192.168.1.101", "device_type": "Mobile", "auth_result": "success"}
```

**CSV格式**
```csv
account,login_time,ip,device_type,auth_result
A00001,2024-01-15 08:30:00,192.168.1.100,PC,success
A00001,2024-01-15 14:00:00,192.168.1.101,Mobile,success
```

## 输出说明

### 控制台输出

控制台输出包含：
- **异常账户清单**：包含账户、风险等级、综合评分、IF评分、SPC告警数
- **Rich表格**：彩色输出，高风险红色，中风险黄色，低风险绿色
- **进度条**：分析过程中显示进度

### JSON输出格式

```json
{
  "summary": {
    "total_accounts": 100,
    "total_anomalies": 4,
    "high_risk": 0,
    "medium_risk": 4,
    "low_risk": 0
  },
  "anomalies": [
    {
      "account": "A00037",
      "risk_level": "中风险",
      "combined_score": 0.54,
      "normalized_if_score": 0.5,
      "if_original_score": 0.097,
      "spc_alert_count": 3,
      "spc_alerts": [
        "异常时间段登录: 深夜登录占比 93.0%",
        "多设备切换异常: 切换率 53.6%",
        "多IP登录异常: 56个不同IP"
      ]
    }
  ]
}
```

### CSV输出格式

CSV文件包含以下列：
- `account`：账户ID
- `risk_level`：风险等级（高风险/中风险/低风险）
- `combined_score`：综合评分（0-1）
- `normalized_if_score`：归一化IF评分
- `if_original_score`：原始IF评分
- `spc_alert_count`：SPC告警数量
- `spc_alerts`：SPC告警详情（分号分隔）

### 风险等级说明

| 等级 | 评分范围 | 说明 |
|------|----------|------|
| 高风险 | ≥0.7 | 需要立即关注，可能存在账户被盗用 |
| 中风险 | 0.4-0.7 | 需要进一步调查核实 |
| 低风险 | <0.4 | 正常范围内，仅需常规关注 |

### SPC告警类型说明

- **异地登录**：检测到短时间内从多个不同地理位置登录
- **多设备切换**：同一账户短时间内切换使用多种设备
- **异常时间段登录**：在非正常工作时间（凌晨0-6点）频繁登录
- **登录频率异常**：短时间内登录次数异常增多
- **IP变化频繁**：IP地址变化频率超过正常基线

## 故障排查

### 常见问题

**Q: 提示"Missing option '--input'"**
A: 必须指定 `--input` 参数，指定要分析的日志文件路径。

**Q: 提示"Unsupported file format"**
A: 系统仅支持 `.jsonl`、`.json`、`.csv` 格式，请检查文件扩展名。

**Q: 分析结果为空**
A: 可能是以下原因：
- 日志文件中无有效数据
- 指定账户在日志中不存在
- contamination参数设置过高

**Q: Windows下彩色输出显示异常**
A: 建议使用 Windows Terminal 或 PowerShell 7+ 以获得最佳彩色输出体验。

### 调试模式

如需查看详细日志，可以设置环境变量：
```bash
set PYTHONVERBOSE=1
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl
```

## 项目结构

```
login-anomaly-sentry/
├── README.md
├── requirements.txt
├── .gitignore
├── buymeacoffee.png
├── data/
│   └── mock_login_logs.jsonl    # 示例数据
├── src/
│   ├── __init__.py
│   ├── main.py                 # 主程序入口
│   ├── data_adapter.py         # 数据适配层
│   ├── adapters/               # 数据适配器
│   ├── features/               # 特征工程
│   │   └── feature_engine.py
│   ├── engines/                # 检测引擎
│   │   ├── iforest_detector.py
│   │   ├── spc_engine.py
│   │   ├── anomaly_scorer.py
│   │   └── fusion_scorer.py
│   ├── reports/                # 报告生成
│   │   ├── report_generator.py
│   │   ├── timeline_generator.py
│   │   └── spc_detail.py
│   └── cli/                    # CLI入口
│       └── app.py
└── tests/                      # 测试套件
    ├── test_features.py
    ├── test_iforest.py
    ├── test_spc.py
    ├── test_fusion.py
    ├── test_adapter.py
    └── test_pipeline.py
```

## 算法说明

### Isolation Forest

Isolation Forest是一种无监督异常检测算法，通过递归地随机分割数据点来识别异常。异常点更容易被隔离，因此具有更短的路径长度。

**特点**：
- 无需标记数据即可检测异常
- 对高维数据有效
- 计算效率高

### SPC EWMA控制图

统计过程控制（SPC）使用指数加权移动平均（EWMA）控制图来检测单维特征偏离。

**参数说明**：
- `lambda`：平滑因子，控制对近期变化的敏感度
  - 较小值（0.1-0.2）：对近期变化更敏感
  - 较大值（0.3-0.5）：更稳定

### 融合评分

最终风险评分 = IF权重 × 归一化IF分数 + SPC权重 × SPC贡献度

- IF权重：0.6（默认）
- SPC权重：0.4（默认）
- SPC贡献度：基于告警数量和严重程度计算

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8qaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |