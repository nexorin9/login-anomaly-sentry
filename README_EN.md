# Login-Anomaly-Sentry

Hospital HIS/SSO Login Anomaly Detection System — Uses Isolation Forest + SPC combined detection for anomalous login behaviors (cross-region login, multi-device in short time, abnormal time slots), outputting high-risk account lists for the Information Security Department to review.

## Core Modules

- **Data Adapter Layer**: Multi-format log parser (JSON/CSV/SSO)
- **Feature Engineering**: Builds login behavior feature vectors for each account (login time distribution, IP geographic distribution, device type distribution, common locations)
- **Isolation Forest Engine**: Unsupervised anomaly detection on high-dimensional login feature vectors
- **SPC Control Chart Engine**: Uses EWMA control charts for single-dimension login features to detect significant deviations
- **Fusion Scoring Report Generator**: Fuses Isolation Forest anomaly scores with SPC alerts into a unified risk score
- **Rich CLI Interface**: Supports multiple output formats (JSON/CSV/Console)

## Tech Stack

- Python 3.8+
- scikit-learn (Isolation Forest)
- pandas/numpy (Data Processing)
- python-rich (Colorful Terminal Output)
- typer (CLI Framework)

## Installation

### Environment Requirements

- Python 3.8 or higher
- pip package manager

### Installation Steps

1. After cloning the project, enter the project directory
2. Create a virtual environment (recommended):
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Linux/Mac
   # or
   .venv\Scripts\activate  # Windows
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### Dependencies

```
scikit-learn>=1.0.0
pandas>=1.3.0
numpy>=1.21.0
rich>=10.0.0
typer>=0.4.0
```

## Usage

### Basic Usage

```bash
# Analyze login logs (console output)
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format console

# Specify account for analysis
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --account A00001

# Output in JSON format
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format json --output result.json

# Output in CSV format
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --format csv --output result.csv

# Adjust anomaly threshold (contamination parameter)
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --threshold 0.05

# Use different contamination value
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl --contamination 0.1
```

### CLI Parameters

| Parameter | Short | Description | Default |
|------|--------|------|--------|
| `--input` | `-i` | Login log file path (JSONL/CSV format) | Required |
| `--output` | `-o` | Report output file path | Optional |
| `--format` | `-f` | Output format: console/json/csv | console |
| `--threshold` | `-t` | Isolation Forest contamination parameter (0.01-0.5) | 0.1 |
| `--account` | `-a` | Filter by account (optional) | All |
| `--contamination` | - | Isolation Forest contamination parameter, overrides threshold | - |

### Input Data Format

The system supports the following input formats:

**JSONL Format (Recommended)**
```json
{"account": "A00001", "login_time": "2024-01-15T08:30:00", "ip": "192.168.1.100", "device_type": "PC", "auth_result": "success"}
{"account": "A00001", "login_time": "2024-01-15T14:00:00", "ip": "192.168.1.101", "device_type": "Mobile", "auth_result": "success"}
```

**CSV Format**
```csv
account,login_time,ip,device_type,auth_result
A00001,2024-01-15 08:30:00,192.168.1.100,PC,success
A00001,2024-01-15 14:00:00,192.168.1.101,Mobile,success
```

## Output Description

### Console Output

Console output includes:
- **Anomalous Account List**: Contains account, risk level, combined score, IF score, SPC alert count
- **Rich Tables**: Color-coded output, high-risk in red, medium-risk in yellow, low-risk in green
- **Progress Bar**: Shows progress during analysis

### JSON Output Format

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
      "risk_level": "medium_risk",
      "combined_score": 0.54,
      "normalized_if_score": 0.5,
      "if_original_score": 0.097,
      "spc_alert_count": 3,
      "spc_alerts": [
        "Abnormal time slot login: 93.0% late-night login ratio",
        "Multi-device switch anomaly: 53.6% switch rate",
        "Multi-IP login anomaly: 56 different IPs"
      ]
    }
  ]
}
```

### CSV Output Format

CSV file contains the following columns:
- `account`: Account ID
- `risk_level`: Risk level (high_risk/medium_risk/low_risk)
- `combined_score`: Combined score (0-1)
- `normalized_if_score`: Normalized IF score
- `if_original_score`: Raw IF score
- `spc_alert_count`: SPC alert count
- `spc_alerts`: SPC alert details (semicolon-separated)

### Risk Level Description

| Level | Score Range | Description |
|------|----------|------|
| High Risk | ≥0.7 | Requires immediate attention; possible account compromise |
| Medium Risk | 0.4-0.7 | Requires further investigation and verification |
| Low Risk | <0.4 | Within normal range; only routine attention needed |

### SPC Alert Types

- **Cross-region Login**: Detected login from multiple different geographic locations in a short time
- **Multi-device Switch**: Same account switching between multiple device types in a short time
- **Abnormal Time Slot Login**: Frequent login during non-working hours (0:00-6:00 AM)
- **Abnormal Login Frequency**: Unusually high login count in a short time
- **Frequent IP Changes**: IP address change frequency exceeds normal baseline

## Troubleshooting

### Common Issues

**Q: Shows "Missing option '--input'"**
A: Must specify `--input` parameter with the path to the log file to analyze.

**Q: Shows "Unsupported file format"**
A: System only supports `.jsonl`, `.json`, `.csv` formats. Please check the file extension.

**Q: Analysis results are empty**
A: Possible reasons:
- No valid data in log file
- Specified account does not exist in logs
- contamination parameter set too high

**Q: Color output displays abnormally on Windows**
A: It is recommended to use Windows Terminal or PowerShell 7+ for the best color output experience.

### Debug Mode

To view detailed logs, you can set an environment variable:
```bash
set PYTHONVERBOSE=1
python -m login_anomaly_sentry analyze --input data/mock_login_logs.jsonl
```

## Project Structure

```
login-anomaly-sentry/
├── README.md
├── requirements.txt
├── .gitignore
├── buymeacoffee.png
├── data/
│   └── mock_login_logs.jsonl    # Sample data
├── src/
│   ├── __init__.py
│   ├── main.py                 # Main program entry
│   ├── data_adapter.py         # Data adapter layer
│   ├── adapters/               # Data adapters
│   ├── features/               # Feature engineering
│   │   └── feature_engine.py
│   ├── engines/                # Detection engines
│   │   ├── iforest_detector.py
│   │   ├── spc_engine.py
│   │   ├── anomaly_scorer.py
│   │   └── fusion_scorer.py
│   ├── reports/                # Report generation
│   │   ├── report_generator.py
│   │   ├── timeline_generator.py
│   │   └── spc_detail.py
│   └── cli/                    # CLI entry
│       └── app.py
└── tests/                      # Test suite
    ├── test_features.py
    ├── test_iforest.py
    ├── test_spc.py
    ├── test_fusion.py
    ├── test_adapter.py
    └── test_pipeline.py
```

## Algorithm Description

### Isolation Forest

Isolation Forest is an unsupervised anomaly detection algorithm that identifies anomalies by recursively and randomly partitioning data points. Anomalous points are easier to isolate, thus having shorter path lengths.

**Characteristics**:
- Can detect anomalies without labeled data
- Effective on high-dimensional data
- High computational efficiency

### SPC EWMA Control Chart

Statistical Process Control (SPC) uses Exponential Weighted Moving Average (EWMA) control charts to detect deviations in single-dimension features.

**Parameter Description**:
- `lambda`: Smoothing factor, controls sensitivity to recent changes
  - Smaller values (0.1-0.2): More sensitive to recent changes
  - Larger values (0.3-0.5): More stable

### Fusion Scoring

Final Risk Score = IF Weight × Normalized IF Score + SPC Weight × SPC Contribution

- IF Weight: 0.6 (default)
- SPC Weight: 0.4 (default)
- SPC Contribution: Calculated based on alert count and severity