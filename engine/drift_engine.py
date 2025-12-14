"""
Drift Engine - Core drift detection and scoring logic
"""

from typing import Dict, List


class DriftEngine:
    """
    Evaluates behavioral drift across three dimensions:
    - Rate drift
    - Sequence drift
    - Context drift
    """
    
    # Baseline expectations (in production, these would be learned/configured)
    BASELINE_RATE_PER_MINUTE = 30
    RATE_TOLERANCE = 20
    
    # Known safe sequences (simplified state machine)
    SAFE_SEQUENCES = [
        ["login", "read"],
        ["login", "read", "write"],
        ["login", "read", "read"],
        ["login", "write"],
        ["login", "admin_read"],
        ["read"],
        ["write"]
    ]
    
    # Expected methods per endpoint pattern
    EXPECTED_METHODS = {
        "/inventory/items": ["GET", "POST"],
        "/admin": ["GET"],
        "/user/profile": ["GET", "PUT"],
        "/data/export": ["POST"]
    }
    
    def __init__(self):
        pass
    
    def evaluate(self, request_data: dict) -> dict:
        """
        Main evaluation function.
        Returns dict with rate_drift, sequence_drift, context_drift scores.
        """
        rate_score = self._evaluate_rate_drift(request_data)
        sequence_score = self._evaluate_sequence_drift(request_data)
        context_score = self._evaluate_context_drift(request_data)
        
        return {
            "rate_drift": rate_score,
            "sequence_drift": sequence_score,
            "context_drift": context_score
        }
    
    def _evaluate_rate_drift(self, request_data: dict) -> int:
        """
        Evaluate rate drift based on deviation from baseline.
        Returns score 0-100.
        """
        behavior = request_data.get("behavior", {})
        current_rate = behavior.get("rate_per_minute", 0)
        
        # Calculate deviation percentage
        if current_rate <= self.BASELINE_RATE_PER_MINUTE:
            return 0
        
        deviation = current_rate - self.BASELINE_RATE_PER_MINUTE
        deviation_pct = (deviation / self.BASELINE_RATE_PER_MINUTE) * 100
        
        # Score calculation
        if deviation_pct <= self.RATE_TOLERANCE:
            score = 0
        elif deviation_pct <= 50:
            score = 20
        elif deviation_pct <= 100:
            score = 40
        elif deviation_pct <= 200:
            score = 70
        else:
            score = 100
        
        return score
    
    def _evaluate_sequence_drift(self, request_data: dict) -> int:
        """
        Evaluate sequence drift by comparing against known safe patterns.
        This is the strongest signal - unexpected sequences are highly suspicious.
        Returns score 0-100.
        """
        behavior = request_data.get("behavior", {})
        sequence = behavior.get("sequence", [])
        
        if not sequence:
            return 0
        
        # Check if sequence matches any safe pattern
        sequence_safe = any(
            self._sequence_matches(sequence, safe_seq)
            for safe_seq in self.SAFE_SEQUENCES
        )
        
        if sequence_safe:
            return 0
        
        # Unsafe sequence detected
        # High-risk patterns
        if "admin_delete" in sequence:
            return 100
        if "admin_write" in sequence and "login" not in sequence:
            return 100
        if len(sequence) > 5:
            return 90
        
        # Medium-risk patterns
        if "delete" in sequence or "admin" in str(sequence):
            return 80
        
        # Unknown sequence
        return 60
    
    def _sequence_matches(self, actual: List[str], expected: List[str]) -> bool:
        """Check if actual sequence matches expected pattern."""
        if len(actual) != len(expected):
            return False
        return actual == expected
    
    def _evaluate_context_drift(self, request_data: dict) -> int:
        """
        Evaluate context drift across multiple dimensions:
        - HTTP method misuse
        - Payload anomalies
        - Header anomalies
        - Tenant mismatches
        - Runtime posture
        
        Returns score 0-100.
        """
        score = 0
        
        # Method validation
        method_score = self._check_method_misuse(request_data)
        score += method_score
        
        # Payload validation
        payload_score = self._check_payload_anomalies(request_data)
        score += payload_score
        
        # Context validation
        context_score = self._check_context_anomalies(request_data)
        score += context_score
        
        # Cap at 100
        return min(score, 100)
    
    def _check_method_misuse(self, request_data: dict) -> int:
        """Check if HTTP method is appropriate for endpoint."""
        request = request_data.get("request", {})
        method = request.get("method", "")
        path = request.get("path", "")
        
        # Check against expected methods
        for pattern, allowed_methods in self.EXPECTED_METHODS.items():
            if pattern in path:
                if method not in allowed_methods:
                    return 40  # Significant penalty for method misuse
                return 0
        
        # Unknown endpoint - apply heuristics
        if method == "DELETE":
            return 30
        if method == "POST" and "export" not in path and "data" not in path:
            return 10
        
        return 0
    
    def _check_payload_anomalies(self, request_data: dict) -> int:
        """Check payload size and schema match."""
        payload = request_data.get("payload", {})
        size_kb = payload.get("size_kb", 0)
        schema_match = payload.get("schema_match", 1.0)
        
        score = 0
        
        # Large payload detection
        if size_kb > 100:
            score += 30
        elif size_kb > 50:
            score += 20
        elif size_kb > 10:
            score += 10
        
        # Schema mismatch detection
        if schema_match < 0.5:
            score += 30
        elif schema_match < 0.8:
            score += 15
        
        return score
    
    def _check_context_anomalies(self, request_data: dict) -> int:
        """Check contextual anomalies like headers, tenant, runtime posture."""
        context = request_data.get("context", {})
        
        score = 0
        
        # Header anomalies
        header_anomalies = context.get("header_anomalies", 0)
        score += header_anomalies * 10
        
        # Tenant mismatch (critical)
        tenant_mismatch = context.get("tenant_mismatch", False)
        if tenant_mismatch:
            score += 40
        
        # Runtime posture (lower is worse)
        runtime_score = context.get("runtime_posture_score", 100)
        if runtime_score < 30:
            score += 30
        elif runtime_score < 50:
            score += 20
        elif runtime_score < 70:
            score += 10
        
        return score