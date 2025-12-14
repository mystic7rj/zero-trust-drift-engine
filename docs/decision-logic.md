# Decision Logic

## Overview

The decision logic maps total risk scores to authorization actions. This document explains threshold selection, decision semantics, and operational considerations.

## Decision Framework

### Four-Tier Model

```
Total Risk Score → Authorization Decision

[0,  40)   →   ALLOW
[40, 60)   →   STEP-UP
[60, 80)   →   LIMIT
[80, 100]  →   DENY
```

Each decision level has specific semantics and enforcement mechanisms.

## Decision Semantics

### ALLOW (Risk < 40)

**Meaning**: Request exhibits normal behavior; proceed without restriction.

**Action**: Grant full access to requested resource.

**Logging**: Standard request logging only.

**Example Scenario**:
```
Service-A → Service-B
- Rate: 25 req/min (baseline: 30)
- Sequence: [login, read]
- Context: Clean headers, valid schema
- Total Risk: 18

Decision: ALLOW
```

**Operational Notes**:
- No additional latency
- No user/service impact
- Monitor for patterns that approach threshold

---

### STEP-UP (40 ≤ Risk < 60)

**Meaning**: Moderate deviation detected; require additional verification.

**Action**: Challenge with additional authentication factor.

**Enforcement Options**:
1. **MFA Challenge**: Require second factor
2. **Token Refresh**: Force re-authentication
3. **Approval Workflow**: Human-in-the-loop for sensitive operations
4. **Rate Limiting**: Slow down request processing

**Example Scenario**:
```
Service-C → Service-D
- Rate: 85 req/min (elevated but not extreme)
- Sequence: [login, write]
- Context: Minor header anomaly
- Total Risk: 44

Decision: STEP-UP
Action: Require token refresh
```

**Operational Notes**:
- Adds latency (500ms - 2s)
- User/service experiences authentication challenge
- May impact automated workflows
- Log all step-up triggers for tuning

**Implementation**:
```python
if decision == "STEP-UP":
    challenge_result = mfa_provider.challenge(identity)
    if challenge_result.success:
        proceed_with_request()
    else:
        deny_and_log()
```

---

### LIMIT (60 ≤ Risk < 80)

**Meaning**: Significant anomaly detected; restrict access.

**Action**: Apply restrictive policies to reduce attack surface.

**Enforcement Options**:
1. **Rate Limiting**: Reduce to 10% of normal rate
2. **Read-Only Mode**: Block mutations
3. **Reduced Scope**: Limit data access to own records
4. **Quarantine**: Isolate to specific network segment
5. **Degraded Mode**: Disable advanced features

**Example Scenario**:
```
Service-X → Service-Y
- Rate: 150 req/min (significant spike)
- Sequence: [read, read, read, write] (unusual)
- Context: Large payload, schema mismatch
- Total Risk: 68

Decision: LIMIT
Action: Apply rate limit of 3 req/min + read-only
```

**Operational Notes**:
- Significant service degradation expected
- User-facing services may show error messages
- Temporary state - expire after cooldown period
- Trigger security investigation

**Implementation**:
```python
if decision == "LIMIT":
    apply_rate_limit(identity, rate=3)
    if request.method in ["POST", "PUT", "DELETE"]:
        return 403  # Block mutations
    else:
        proceed_with_monitoring()
```

---

### DENY (Risk ≥ 80)

**Meaning**: High-confidence attack detected; block immediately.

**Action**: Reject request and trigger incident response.

**Enforcement**:
1. **Immediate Block**: Return 403 Forbidden
2. **Alert**: Notify security team
3. **Session Termination**: Revoke all active tokens
4. **Quarantine**: Block source at network layer
5. **Investigation**: Capture full request context

**Example Scenario**:
```
Service-A → Service-B
- Rate: 120 req/min (excessive)
- Sequence: [login, admin_delete] (privilege escalation)
- Context: DELETE method, poor runtime posture
- Total Risk: 82

Decision: DENY
Action: Block + Alert + Terminate session
```

**Operational Notes**:
- Zero tolerance for false positives at this level
- Expect service disruption if legitimate
- Requires immediate security review
- May need emergency override mechanism

**Implementation**:
```python
if decision == "DENY":
    log_security_event(request, risk_score=82)
    alert_soc_team(identity, threat_type="privilege_escalation")
    revoke_tokens(identity)
    return 403
```

---

## Threshold Selection

### Methodology

Thresholds were selected based on:
1. **Risk Tolerance**: Security vs. operational impact
2. **False Positive Analysis**: Historical attack data
3. **Operational Overhead**: Cost of each decision type
4. **User Experience**: Acceptable friction levels

### Threshold Tuning

**Conservative (High Security)**:
```
ALLOW:   < 30
STEP-UP: 30-50
LIMIT:   50-70
DENY:    ≥ 70
```
Use for: Critical systems, PCI/HIPAA environments

**Balanced (Default)**:
```
ALLOW:   < 40
STEP-UP: 40-60
LIMIT:   60-80
DENY:    ≥ 80
```
Use for: Production services, standard risk tolerance

**Permissive (High Availability)**:
```
ALLOW:   < 50
STEP-UP: 50-70
LIMIT:   70-85
DENY:    ≥ 85
```
Use for: Development, non-critical systems

### Environment-Specific Tuning

```
Production: Standard thresholds
Staging:    +10 to all thresholds (more permissive)
Dev:        +20 to all thresholds (minimal friction)
```

## Decision Distribution

### Expected Distribution (Normal Traffic)

```
ALLOW:   ~85%
STEP-UP: ~10%
LIMIT:   ~4%
DENY:    ~1%
```

### Alert Thresholds

**Warning**:
- DENY rate > 2%
- LIMIT rate > 8%
- STEP-UP rate > 20%

**Critical**:
- DENY rate > 5%
- Sudden 10x increase in any decision type
- DENY decision for trusted services

## Explainability

### Reasoning Generation

All decisions include human-readable reasoning based on which drift dimensions triggered the decision.

**Example Reasoning Patterns**:

**High Sequence Drift**:
- "Abnormal request sequence detected"
- "Privilege escalation pattern identified"
- "Unexpected administrative operation"

**High Context Drift**:
- "HTTP method misuse detected"
- "Payload characteristics indicate misuse"
- "Cross-tenant boundary violation"

**High Rate Drift**:
- "Severe rate anomaly detected"
- "Request volume exceeds safe thresholds"

**Combined Factors**:
- "Multiple anomalies detected across rate, sequence, and context"
- "Behavioral signature matches known attack pattern"

### Audit Trail

Every decision must be logged with:
```json
{
  "timestamp": "2025-12-14T10:30:45Z",
  "request_id": "req-abc123",
  "source_service": "service-a",
  "target_service": "service-b",
  "drift_scores": {
    "rate": 40,
    "sequence": 100,
    "context": 60
  },
  "total_risk": 82,
  "decision": "DENY",
  "reasoning": [
    "Abnormal request sequence detected",
    "Unexpected HTTP method for endpoint"
  ],
  "enforced_actions": [
    "request_blocked",
    "tokens_revoked",
    "soc_alerted"
  ]
}
```

## Operational Workflows

### Normal Operation

```
Request → Evaluate → ALLOW → Log → Done
```

### Anomaly Detected

```
Request → Evaluate → STEP-UP → Challenge → Success → Log → Done
                              → Challenge → Failure → DENY
```

### High Risk Detected

```
Request → Evaluate → DENY → Block → Alert → Investigate
                          → Revoke Tokens
                          → Quarantine Source
```

### Investigation Flow

```
DENY Event
    ↓
1. Review drift scores
2. Examine request pattern
3. Check service history
4. Correlate with other events
5. Determine if legitimate
    ↓
    Legitimate? → Adjust baselines + Whitelist
    Attack? → Maintain block + Expand rules
```

## False Positive Management

### Detection

Monitor for:
- Repeated STEP-UP on same service
- DENY followed by user complaint
- LIMIT during known-good operations

### Mitigation

1. **Immediate**: Override/whitelist specific pattern
2. **Short-term**: Adjust thresholds for service
3. **Long-term**: Retrain baselines with approved traffic

### Override Mechanism

```yaml
overrides:
  - service: service-a
    target: service-b
    path: /admin/critical
    decision: ALLOW
    expiry: 2025-12-15T00:00:00Z
    reason: "Emergency deployment"
    approver: security-team
```

## Performance Considerations

### Latency Budget

```
Drift Evaluation:  < 5ms
Decision Logic:    < 1ms
Logging:          < 2ms (async)
Total:            < 10ms
```

### Caching Strategy

- Cache sequence patterns (5-minute TTL)
- Cache baselines (15-minute TTL)
- Never cache decisions (always fresh)

### Async Enforcement

For LIMIT/DENY:
1. Make decision synchronously
2. Block request immediately
3. Execute remediation actions asynchronously
4. Update policy stores in background

## Multi-Service Scenarios

### Service Mesh Integration

```
Service A → Envoy Sidecar → [Drift Engine] → Service B
                                    ↓
                              Decision (mTLS)
```

### Cascading Decisions

If Service A → Service B → Service C:
- Each hop evaluated independently
- Risk scores don't accumulate
- Trace ID correlates for investigation

### Tenant Isolation

Different tenants get:
- Separate baselines
- Independent thresholds
- Isolated decision histories

## Future Enhancements

### Dynamic Thresholds

Adjust thresholds based on:
- Time of day
- Recent attack activity
- Service criticality
- Business context

### Risk Scores

Add nuance beyond four tiers:
- Return numeric risk score to caller
- Allow caller to make context-aware decisions
- Support custom threshold overlays

### Feedback Loop

Incorporate decision outcomes:
- Track which DENY decisions were legitimate
- Learn from false positives
- Automatically adjust weights and thresholds