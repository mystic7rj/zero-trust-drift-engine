# Behavior-Aware Zero Trust Drift Engine

A production-grade prototype of a Policy Decision Point (PDP) for Zero Trust Architecture that evaluates workload behavior using drift detection and produces adaptive authorization decisions.

## Overview

This engine implements a behavioral analysis framework for Zero Trust environments. Instead of relying solely on static credentials or network location, it continuously evaluates service behavior across three dimensions to detect anomalies and make authorization decisions.

### Zero Trust Context

Traditional perimeter-based security assumes trust inside the network boundary. Zero Trust Architecture (ZTA) operates on the principle of "never trust, always verify." Every request requires validation, regardless of source.

This engine serves as a Policy Decision Point in a Zero Trust architecture, analyzing behavioral patterns to detect:
- Compromised service accounts
- Lateral movement attempts
- Data exfiltration
- Privilege escalation
- API abuse

## Architecture

The engine evaluates three types of behavioral drift:

### 1. Rate Drift (Weight: 20%)
Detects deviations in request rate compared to established baselines. Sudden spikes may indicate:
- DDoS attempts
- Compromised credentials
- Resource exhaustion attacks

### 2. Sequence Drift (Weight: 50%)
**The strongest signal.** Analyzes the order and pattern of API calls. Unexpected sequences indicate:
- Privilege escalation attempts
- Lateral movement
- Reconnaissance activity

### 3. Context Drift (Weight: 30%)
Evaluates request context across multiple dimensions:
- HTTP method misuse (e.g., DELETE on read-only endpoints)
- Payload anomalies (size, schema)
- Header inconsistencies
- Cross-tenant boundary violations
- Runtime security posture degradation

All three scores are fused into a **Total Risk Score (0-100)** using weighted aggregation.

## Decision Logic

The engine applies deterministic thresholds:

| Total Risk Score | Decision | Meaning |
|------------------|----------|---------|
| < 40 | **ALLOW** | Normal behavior, proceed |
| 40-59 | **STEP-UP** | Require additional authentication |
| 60-79 | **LIMIT** | Restrict access, apply rate limits |
| ≥ 80 | **DENY** | Block request, trigger alert |

All decisions are explainable with detailed reasoning.

## Project Structure

```
zero-trust-drift-engine/
│
├── README.md                    # This file
├── run.py                       # Entry point
│
├── engine/
│   ├── __init__.py
│   ├── drift_engine.py          # Drift detection logic
│   ├── decision_engine.py       # Risk fusion and thresholds
│   └── formatter.py             # Report generation
│
├── input/
│   ├── normal_request.yaml      # Baseline scenario
│   ├── rate_spike.yaml          # Rate anomaly
│   ├── sequence_attack.yaml     # Sequence violation
│   └── data_exfiltration.yaml   # Multi-vector attack
│
└── docs/
    ├── architecture.md          # Detailed architecture
    ├── drift-model.md           # Drift scoring methodology
    └── decision-logic.md        # Decision framework
```

## Prerequisites

- Python 3.10+
- PyYAML

Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Quick Start (Recommended for First-Time Users)

Simply run:
```bash
python run.py
```

You'll see a friendly menu with 3 options:

**1. Quick Pre-configured Scenarios** 🎯
- Try ready-made examples instantly
- See normal requests vs. attacks
- Perfect for understanding how it works

**2. Interactive Mode (Step-by-Step)** 👨‍🏫
- Guided experience with helpful explanations
- Learn what each input means
- Get real-time hints and examples
- Best for learning and experimentation

**3. Load from YAML File** 📁
- Use your own .yaml files
- Great for batch testing
- Advanced usage

### Advanced Usage (Command Line)

For direct file evaluation:
```bash
python run.py input/normal_request.yaml
python run.py input/rate_spike.yaml
python run.py input/sequence_attack.yaml
python run.py input/data_exfiltration.yaml
```

### Example Output

```
============================================================
ZERO TRUST DECISION REPORT
============================================================

Source Service : service-a (prod)
Target Service : service-b
Endpoint       : DELETE /inventory/items
Region         : ap-south-1

Drift Analysis:
  Rate Drift     : 100
  Sequence Drift : 100
  Context Drift  : 40

Total Risk Score: 82 / 100

Decision: DENY

Reasoning:
  - Abnormal request sequence detected
  - Unexpected HTTP method for endpoint
  - Payload characteristics indicate possible misuse
============================================================
```

## Input Format

Create YAML files following this schema:

```yaml
identity:
  service: service-name
  environment: prod

request:
  target_service: target-service
  method: GET
  path: /api/endpoint
  region: us-east-1

behavior:
  rate_per_minute: 30
  sequence:
    - login
    - read

payload:
  size_kb: 5
  schema_match: 0.95

context:
  header_anomalies: 0
  tenant_mismatch: false
  runtime_posture_score: 90
```

## Design Philosophy

### Production-Ready Patterns
- **Deterministic Logic**: No ML black boxes; all decisions are explainable
- **Clean Architecture**: Separation of concerns (drift detection, decision, formatting)
- **Extensibility**: Easy to add new drift dimensions or adjust weights
- **Observable**: Clear reasoning for every decision

### Intentional Limitations
- Uses simplified baselines (production systems would maintain learned profiles)
- No persistence layer (would integrate with policy stores)
- No real-time streaming (would connect to telemetry pipelines)
- Standalone evaluation (would be part of larger PDP/PEP infrastructure)

## Use Cases

1. **Service Mesh Authorization**: Integrate with Istio, Linkerd, or Consul
2. **API Gateway**: Enhance Kong, Ambassador, or AWS API Gateway
3. **Cloud Workload Protection**: Augment AWS IAM, Azure AD with behavior analysis
4. **Container Security**: Evaluate pod-to-pod communication in Kubernetes
5. **Microservices Defense**: Detect compromised service accounts in distributed systems

## Future Enhancements

- Machine learning for adaptive baseline learning
- Time-series analysis for temporal patterns
- Integration with SIEM/SOAR platforms
- Policy-as-Code integration (OPA, Cedar)
- Real-time streaming evaluation
- Distributed tracing correlation

## Documentation

See the `docs/` directory for detailed documentation:
- `architecture.md`: System design and components
- `drift-model.md`: Mathematical models and scoring
- `decision-logic.md`: Threshold selection rationale

## License

MIT License - This is a prototype for educational and portfolio purposes.

## Author

Created as a demonstration of Zero Trust architecture patterns and behavioral security analysis.