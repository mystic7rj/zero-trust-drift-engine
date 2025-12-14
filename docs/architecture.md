# Architecture

## System Overview

The Behavior-Aware Zero Trust Drift Engine implements a Policy Decision Point (PDP) in Zero Trust Architecture. It evaluates authorization requests by analyzing behavioral patterns rather than relying solely on identity credentials.

## Core Principles

### Zero Trust Architecture

Zero Trust eliminates the concept of trusted networks. Every request must be:
1. **Authenticated**: Verify identity
2. **Authorized**: Check permissions
3. **Evaluated**: Assess current behavior and context

This engine focuses on step 3: continuous behavioral evaluation.

### Behavioral Security Posture

Traditional authorization: "Does this service have permission?"

Behavioral authorization: "Does this service have permission AND is it behaving normally?"

## Component Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     Request Input                        │
│                    (YAML Format)                         │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────┐
│                   Drift Engine                           │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐     │
│  │ Rate Drift  │  │  Sequence   │  │  Context    │     │
│  │  Detector   │  │    Drift    │  │    Drift    │     │
│  │             │  │  Detector   │  │  Detector   │     │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘     │
│         │                │                │             │
│         └────────────────┴────────────────┘             │
│                          │                              │
└──────────────────────────┼──────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────┐
│                 Decision Engine                          │
│                                                          │
│  ┌────────────────────────────────────────────┐         │
│  │         Risk Score Fusion                  │         │
│  │    (Weighted: 20% / 50% / 30%)             │         │
│  └─────────────────┬──────────────────────────┘         │
│                    │                                     │
│  ┌─────────────────▼──────────────────────────┐         │
│  │      Threshold Application                 │         │
│  │   ALLOW / STEP-UP / LIMIT / DENY           │         │
│  └─────────────────┬──────────────────────────┘         │
│                    │                                     │
│  ┌─────────────────▼──────────────────────────┐         │
│  │       Reasoning Generation                 │         │
│  │    (Explainable Decisions)                 │         │
│  └────────────────────────────────────────────┘         │
└──────────────────────────┬──────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────┐
│                   Formatter                              │
│           (Human-Readable Report)                        │
└─────────────────────────────────────────────────────────┘
```

## Module Responsibilities

### 1. Drift Engine (`drift_engine.py`)

**Purpose**: Detect behavioral anomalies across three dimensions.

**Inputs**: Parsed request data (identity, request, behavior, payload, context)

**Outputs**: Three drift scores (0-100)

**Key Functions**:
- `_evaluate_rate_drift()`: Compare request rate to baseline
- `_evaluate_sequence_drift()`: Match sequences against known patterns
- `_evaluate_context_drift()`: Aggregate contextual anomalies

**Design Choices**:
- Deterministic scoring (no probabilistic models)
- Baseline values are constants (production would use learned profiles)
- Sequence matching uses exact pattern comparison
- Context evaluation aggregates multiple signals

### 2. Decision Engine (`decision_engine.py`)

**Purpose**: Fuse drift scores and apply authorization logic.

**Inputs**: Drift scores + request data

**Outputs**: Total risk score, decision, reasoning

**Key Functions**:
- `_calculate_total_risk()`: Weighted fusion of drift scores
- `_apply_thresholds()`: Map risk to decision
- `_generate_reasoning()`: Build explanation

**Design Choices**:
- Weighted aggregation (sequence drift is strongest signal at 50%)
- Four discrete decision levels
- Reasoning is conditional based on score thresholds
- Explanations reference specific anomalies detected

### 3. Formatter (`formatter.py`)

**Purpose**: Generate human-readable decision reports.

**Inputs**: Request data, drift scores, decision

**Outputs**: Formatted text report

**Design Choices**:
- Structured output with clear sections
- All key information visible at a glance
- Reasoning bullets for clarity
- Console-friendly formatting

## Data Flow

1. **Input Parsing**: `run.py` loads YAML and converts to dict
2. **Drift Evaluation**: Each detector runs independently
3. **Score Fusion**: Weighted combination produces total risk
4. **Decision Mapping**: Risk score maps to authorization action
5. **Reasoning**: System identifies which factors triggered decision
6. **Formatting**: Clean report generated for output

## Integration Points

This prototype is standalone but designed for integration:

### Policy Enforcement Point (PEP)
The engine would be called by a PEP (API gateway, service mesh sidecar, etc.):

```
Service A → PEP → [Check Drift Engine] → Service B
                       ↓
                   ALLOW/DENY
```

### Telemetry Pipeline
In production, behavioral data would come from:
- Request logs
- Distributed traces
- Metrics collectors
- Security agents

### Policy Store
Baselines and thresholds would be stored in:
- Configuration management (Consul, etcd)
- Policy engines (OPA, Cedar)
- Identity providers (Okta, Auth0)

## Scalability Considerations

### Stateless Design
- No session state maintained
- Each evaluation is independent
- Horizontal scaling is trivial

### Performance
- All computations are O(1) or O(n) where n is sequence length
- No I/O operations during evaluation
- Sub-millisecond latency achievable

### Distributed Deployment
- Can run as sidecar (Envoy filter)
- Can run as microservice (REST API)
- Can run in Lambda/FaaS

## Security Considerations

### Bypass Prevention
- Engine must be deployed in trusted compute
- Communication with PEP should be authenticated
- Decisions should be tamper-evident (signed)

### Baseline Poisoning
- Baselines must be protected from manipulation
- Learning periods should be monitored
- Anomalies during learning should be flagged

### Decision Overrides
- Emergency override mechanisms needed
- Override events must be audited
- Automatic rollback after override period

## Observability

### Metrics to Expose
- Decision distribution (ALLOW/DENY/etc.)
- Average drift scores
- High-risk request frequency
- Reasoning category distribution

### Logging
- All decisions with full context
- Drift score breakdown
- Request metadata
- Timestamp and correlation ID

### Alerting
- DENY decisions
- Sustained high drift scores
- Unusual reasoning patterns
- System health metrics

## Future Architecture Enhancements

### Machine Learning Integration
- Replace static baselines with learned profiles
- Use anomaly detection models (Isolation Forest, Autoencoders)
- Continuous learning from approved requests

### Real-Time Streaming
- Connect to Kafka/Kinesis for live evaluation
- Maintain sliding window statistics
- Update baselines dynamically

### Multi-Tenant Support
- Per-tenant baselines
- Tenant isolation guarantees
- Cross-tenant analytics

### Policy as Code
- Express thresholds and weights as policies
- Version control for policy changes
- A/B testing of policy variants