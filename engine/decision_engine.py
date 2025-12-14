"""
Decision Engine - Risk fusion and authorization decisions
"""

from typing import Dict, List


class DecisionEngine:
    """
    Fuses drift scores into total risk and applies decision thresholds.
    Produces explainable authorization decisions.
    """
    
    # Drift score weights
    WEIGHTS = {
        "rate_drift": 0.2,
        "sequence_drift": 0.5,  # Strongest signal
        "context_drift": 0.3
    }
    
    # Decision thresholds
    THRESHOLD_ALLOW = 40
    THRESHOLD_STEP_UP = 60
    THRESHOLD_LIMIT = 80
    
    def __init__(self):
        pass
    
    def decide(self, drift_scores: dict, request_data: dict) -> dict:
        """
        Make authorization decision based on drift scores.
        
        Returns:
            dict with keys: total_risk, decision, reasoning
        """
        # Calculate total risk score
        total_risk = self._calculate_total_risk(drift_scores)
        
        # Apply threshold logic
        decision = self._apply_thresholds(total_risk)
        
        # Generate reasoning
        reasoning = self._generate_reasoning(drift_scores, request_data, decision)
        
        return {
            "total_risk": total_risk,
            "decision": decision,
            "reasoning": reasoning
        }
    
    def _calculate_total_risk(self, drift_scores: dict) -> int:
        """
        Weighted fusion of drift scores.
        Returns total risk score 0-100.
        """
        rate_drift = drift_scores.get("rate_drift", 0)
        sequence_drift = drift_scores.get("sequence_drift", 0)
        context_drift = drift_scores.get("context_drift", 0)
        
        total = (
            rate_drift * self.WEIGHTS["rate_drift"] +
            sequence_drift * self.WEIGHTS["sequence_drift"] +
            context_drift * self.WEIGHTS["context_drift"]
        )
        
        return int(total)
    
    def _apply_thresholds(self, total_risk: int) -> str:
        """
        Apply deterministic decision thresholds.
        
        Returns: ALLOW, STEP-UP, LIMIT, or DENY
        """
        if total_risk < self.THRESHOLD_ALLOW:
            return "ALLOW"
        elif total_risk < self.THRESHOLD_STEP_UP:
            return "STEP-UP"
        elif total_risk < self.THRESHOLD_LIMIT:
            return "LIMIT"
        else:
            return "DENY"
    
    def _generate_reasoning(
        self,
        drift_scores: dict,
        request_data: dict,
        decision: str
    ) -> List[str]:
        """
        Generate human-readable reasoning for the decision.
        """
        reasons = []
        
        rate_drift = drift_scores.get("rate_drift", 0)
        sequence_drift = drift_scores.get("sequence_drift", 0)
        context_drift = drift_scores.get("context_drift", 0)
        
        # Sequence-based reasoning
        if sequence_drift >= 80:
            reasons.append("Abnormal request sequence detected")
        elif sequence_drift >= 60:
            reasons.append("Unknown or suspicious request pattern")
        elif sequence_drift >= 40:
            reasons.append("Request sequence shows minor deviation from baseline")
        
        # Rate-based reasoning
        if rate_drift >= 70:
            reasons.append("Severe rate anomaly detected")
        elif rate_drift >= 40:
            reasons.append("Elevated request rate observed")
        elif rate_drift >= 20:
            reasons.append("Minor rate increase noted")
        
        # Context-based reasoning
        if context_drift >= 60:
            self._add_context_details(reasons, request_data, high_severity=True)
        elif context_drift >= 40:
            self._add_context_details(reasons, request_data, high_severity=False)
        
        # If no specific reasons, provide default based on decision
        if not reasons:
            if decision == "ALLOW":
                reasons.append("Request behavior within acceptable parameters")
            elif decision == "STEP-UP":
                reasons.append("Moderate deviation from baseline requires additional verification")
            else:
                reasons.append("Request characteristics indicate potential risk")
        
        return reasons
    
    def _add_context_details(
        self,
        reasons: List[str],
        request_data: dict,
        high_severity: bool
    ):
        """Add specific context-related reasons."""
        request = request_data.get("request", {})
        payload = request_data.get("payload", {})
        context = request_data.get("context", {})
        
        method = request.get("method", "")
        size_kb = payload.get("size_kb", 0)
        schema_match = payload.get("schema_match", 1.0)
        header_anomalies = context.get("header_anomalies", 0)
        tenant_mismatch = context.get("tenant_mismatch", False)
        runtime_score = context.get("runtime_posture_score", 100)
        
        # Method issues
        if method in ["DELETE", "POST"] and high_severity:
            reasons.append("Unexpected HTTP method for endpoint")
        
        # Payload issues
        if size_kb > 50 or schema_match < 0.5:
            reasons.append("Payload characteristics indicate possible misuse")
        
        # Tenant mismatch (critical)
        if tenant_mismatch:
            reasons.append("Cross-tenant boundary violation detected")
        
        # Runtime posture
        if runtime_score < 50:
            reasons.append("Degraded runtime security posture")
        
        # Header anomalies
        if header_anomalies >= 2:
            reasons.append("Multiple header anomalies detected")