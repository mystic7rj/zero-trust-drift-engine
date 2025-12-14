"""
Formatter - Human-readable decision reports
"""


class DecisionFormatter:
    """
    Formats authorization decisions into clear, readable reports.
    """
    
    def format_report(
        self,
        request_data: dict,
        drift_scores: dict,
        decision: dict
    ) -> str:
        """
        Generate formatted decision report.
        """
        identity = request_data.get("identity", {})
        request = request_data.get("request", {})
        
        # Extract values
        source_service = identity.get("service", "unknown")
        environment = identity.get("environment", "unknown")
        target_service = request.get("target_service", "unknown")
        method = request.get("method", "unknown")
        path = request.get("path", "unknown")
        region = request.get("region", "unknown")
        
        rate_drift = drift_scores.get("rate_drift", 0)
        sequence_drift = drift_scores.get("sequence_drift", 0)
        context_drift = drift_scores.get("context_drift", 0)
        
        total_risk = decision.get("total_risk", 0)
        decision_result = decision.get("decision", "UNKNOWN")
        reasoning = decision.get("reasoning", [])
        
        # Build report
        lines = []
        lines.append("=" * 60)
        lines.append("ZERO TRUST DECISION REPORT")
        lines.append("=" * 60)
        lines.append("")
        
        # Identity and target
        lines.append(f"Source Service : {source_service} ({environment})")
        lines.append(f"Target Service : {target_service}")
        lines.append(f"Endpoint       : {method} {path}")
        lines.append(f"Region         : {region}")
        lines.append("")
        
        # Drift analysis
        lines.append("Drift Analysis:")
        lines.append(f"  Rate Drift     : {rate_drift}")
        lines.append(f"  Sequence Drift : {sequence_drift}")
        lines.append(f"  Context Drift  : {context_drift}")
        lines.append("")
        
        # Total risk and decision
        lines.append(f"Total Risk Score: {total_risk} / 100")
        lines.append("")
        lines.append(f"Decision: {decision_result}")
        lines.append("")
        
        # Reasoning
        if reasoning:
            lines.append("Reasoning:")
            for reason in reasoning:
                lines.append(f"  - {reason}")
        
        lines.append("=" * 60)
        
        return "\n".join(lines)