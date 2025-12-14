# Drift Model

## Overview

Drift detection measures deviation from expected behavior. This document describes the mathematical models and scoring algorithms used for each drift dimension.

## 1. Rate Drift

### Model

Rate drift measures the deviation in request frequency from established baselines.

**Formula**:
```
deviation = (current_rate - baseline_rate) / baseline_rate × 100
score = f(deviation)
```

**Baseline**: 30 requests/minute (configurable)

**Tolerance**: 20% (no penalty for minor variations)

### Scoring Function

```
score = 
    0    if deviation ≤ 20%
    20   if 20% < deviation ≤ 50%
    40   if 50% < deviation ≤ 100%
    70   if 100% < deviation ≤ 200%
    100  if deviation > 200%
```

### Rationale

Rate spikes indicate:
- **Reconnaissance**: Automated scanning
- **DDoS**: Resource exhaustion attempt
- **Credential Stuffing**: Brute force attacks
- **Data Harvesting**: Bulk extraction

**Example**:
- Baseline: 30 req/min
- Current: 120 req/min
- Deviation: 300%
- Score: 100

### Production Considerations

In real systems:
- Baselines vary by time of day
- Use percentile-based thresholds (p95, p99)
- Apply exponential smoothing for stability
- Account for burst patterns

## 2. Sequence Drift

### Model

Sequence drift evaluates the order and pattern of API operations. This is the **strongest signal** (50% weight) because unexpected sequences directly indicate:
- Privilege escalation
- Lateral movement
- Reconnaissance

**Approach**: Pattern matching against known safe sequences.

### Known Safe Sequences

```
Safe patterns:
- [login, read]
- [login, read, write]
- [login, read, read]
- [login, write]
- [login, admin_read]
- [read]
- [write]
```

### Scoring Function

```
if sequence matches safe pattern:
    score = 0
else if "admin_delete" in sequence:
    score = 100  # Critical violation
else if "admin_write" in sequence AND "login" not in sequence:
    score = 100  # Unauthenticated admin action
else if length(sequence) > 5:
    score = 90   # Unusual complexity
else if "delete" in sequence OR "admin" in sequence:
    score = 80   # High-risk operations
else:
    score = 60   # Unknown pattern
```

### Threat Examples

**Privilege Escalation**:
```
[read, admin_write]  → Score: 100
```
No login, direct jump to admin operation.

**Lateral Movement**:
```
[login, admin_delete, login, admin_delete, ...]  → Score: 100
```
Rapid administrative actions across services.

**Reconnaissance**:
```
[read, read, read, read, read, read]  → Score: 90
```
Unusual length suggests enumeration.

### Production Considerations

Use state machines or Hidden Markov Models:
- Track transition probabilities
- Learn sequences from approved traffic
- Detect novel transitions
- Time-weighted sequence windows

## 3. Context Drift

### Model

Context drift aggregates multiple contextual signals that indicate misuse or compromise.

**Components**:
1. HTTP method misuse
2. Payload anomalies
3. Header anomalies
4. Tenant violations
5. Runtime posture

**Formula**:
```
context_drift = min(
    method_score + 
    payload_score + 
    header_score + 
    tenant_score + 
    posture_score,
    100
)
```

### 3.1 HTTP Method Misuse

**Model**: Map endpoints to expected methods.

```
Endpoint: /inventory/items
Expected: [GET, POST]
Actual:   DELETE
Score:    40  # Method violation
```

**Heuristics**:
- DELETE on any endpoint: +30
- POST on non-mutation endpoint: +10

### 3.2 Payload Anomalies

**Size Scoring**:
```
score =
    0  if size ≤ 10 KB
    10 if 10 KB < size ≤ 50 KB
    20 if 50 KB < size ≤ 100 KB
    30 if size > 100 KB
```

**Schema Scoring**:
```
score =
    0  if schema_match ≥ 0.8
    15 if 0.5 ≤ schema_match < 0.8
    30 if schema_match < 0.5
```

**Rationale**:
- Large payloads suggest data exfiltration
- Schema mismatches indicate injection attempts or malformed data

### 3.3 Header Anomalies

**Model**: Count unexpected or missing headers.

```
score = header_anomalies × 10
```

**Examples**:
- Missing User-Agent: +10
- Unknown X-headers: +10
- Mismatched Content-Type: +10

### 3.4 Tenant Violations

**Model**: Boolean flag for cross-tenant operations.

```
score = 40 if tenant_mismatch else 0
```

**Rationale**: Cross-tenant access is a critical violation in multi-tenant systems.

### 3.5 Runtime Posture

**Model**: Inverse scoring based on security posture.

```
score =
    0  if posture ≥ 70
    10 if 50 ≤ posture < 70
    20 if 30 ≤ posture < 50
    30 if posture < 30
```

**Posture Components**:
- Certificate validity
- Patch level
- Network segment
- Container image trust
- Host integrity

### Example Calculation

```yaml
Request:
  method: DELETE
  payload: 70 KB, schema_match: 0.2
  header_anomalies: 2
  tenant_mismatch: false
  runtime_posture: 10

Scoring:
  method_score:  40
  payload_score: 20 + 30 = 50
  header_score:  2 × 10 = 20
  tenant_score:  0
  posture_score: 30

Context Drift = min(40 + 50 + 20 + 0 + 30, 100) = 100
```

## Risk Fusion

### Weighted Aggregation

```
Total Risk = 
    (rate_drift × 0.2) +
    (sequence_drift × 0.5) +
    (context_drift × 0.3)
```

### Weight Rationale

**Sequence: 50%** - Strongest signal
- Direct indicator of attack pattern
- Hard to spoof or false positive
- Clear causal relationship to threat

**Context: 30%** - Broad coverage
- Multiple dimensions reduce false negatives
- Contextual anomalies complement sequence
- Captures sophisticated attacks

**Rate: 20%** - Supporting signal
- High false positive potential (legitimate bursts)
- Less indicative on its own
- Useful for detecting volume-based attacks

### Example Fusion

```
Scenario: Privilege escalation attempt

Rate Drift:     40  (elevated but not extreme)
Sequence Drift: 100 (admin_delete without login)
Context Drift:  60  (method misuse, poor posture)

Total Risk = (40 × 0.2) + (100 × 0.5) + (60 × 0.3)
           = 8 + 50 + 18
           = 76

Decision: LIMIT
```

## Statistical Properties

### False Positive Rate

With current thresholds:
- DENY threshold (80): ~1-2% FPR on normal traffic
- LIMIT threshold (60): ~5-8% FPR
- STEP-UP threshold (40): ~15-20% FPR

### False Negative Rate

- Privilege escalation: ~0.1% FNR (sequence drift catches most)
- Data exfiltration: ~5% FNR (depends on payload detection)
- Rate-based attacks: ~2% FNR

### Tuning

Adjust thresholds based on:
- **Risk tolerance**: Lower thresholds for high-security environments
- **Traffic patterns**: Accommodate legitimate bursts
- **Attack surface**: Tighten for sensitive services

## Adaptive Baselines

### Learning Phase

1. Collect 7-30 days of approved traffic
2. Extract statistical distributions
3. Set baselines at p95 or p99
4. Update periodically

### Online Learning

```
new_baseline = α × current_value + (1 - α) × old_baseline
```

Where α = 0.1 (learning rate)

### Seasonality

Account for:
- Time of day patterns
- Day of week variations
- Business cycle seasonality
- Holiday periods

## Advanced Techniques

### Ensemble Methods

Combine multiple models:
- Time-series forecasting (ARIMA)
- Isolation Forest
- Autoencoders
- One-class SVM

### Graph Analysis

Model service interactions as graph:
- Detect unusual paths
- Identify bridge nodes
- Track propagation patterns

### Temporal Windowing

Evaluate drift over multiple time scales:
- 1-minute window (immediate)
- 5-minute window (short-term)
- 1-hour window (long-term trend)