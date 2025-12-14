#!/usr/bin/env python3
"""
Behavior-Aware Zero Trust Drift Engine
Unified entry point with both file-based and interactive modes
"""

import sys
import yaml
from pathlib import Path
from engine.drift_engine import DriftEngine
from engine.decision_engine import DecisionEngine
from engine.formatter import DecisionFormatter


# ============================================================================
# FILE-BASED MODE (YAML FILES)
# ============================================================================

def load_request_from_file(filepath: str) -> dict:
    """Load and parse YAML request file."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Request file not found: {filepath}")
    
    with open(path, 'r') as f:
        return yaml.safe_load(f)


# ============================================================================
# INTERACTIVE MODE (USER INPUT)
# ============================================================================

def print_banner():
    """Print welcome banner."""
    print("\n" + "=" * 75)
    print("           🛡️  ZERO TRUST DRIFT ENGINE 🛡️")
    print("      Behavior-Aware Authorization Decision System")
    print("=" * 75)


def print_section(title, icon=""):
    """Print section header with icon."""
    print(f"\n{icon} {title}")
    print("─" * 75)


def get_input_safe(prompt, default=None, input_type=str, help_text=None):
    """
    Get user input with validation, defaults, and help text.
    Super user-friendly!
    """
    # Show help text if provided
    if help_text:
        print(f"  💡 {help_text}")
    
    # Build prompt
    if default is not None:
        full_prompt = f"  ➤ {prompt} [default: {default}]: "
    else:
        full_prompt = f"  ➤ {prompt}: "
    
    while True:
        user_input = input(full_prompt).strip()
        
        # Use default if empty
        if not user_input and default is not None:
            return default
        
        # Require input if no default
        if not user_input:
            print("  ❌ Input required. Please enter a value.")
            continue
        
        # Try to convert to required type
        try:
            return input_type(user_input)
        except ValueError:
            print(f"  ❌ Invalid input. Please enter a valid {input_type.__name__}.")


def get_yes_no(prompt, default=True):
    """Get yes/no input with clear defaults."""
    default_str = "Y/n" if default else "y/N"
    response = input(f"  ➤ {prompt} [{default_str}]: ").strip().lower()
    
    if not response:
        return default
    
    return response in ['y', 'yes', 'true', '1', 'ok']


def show_welcome_menu():
    """Show main menu and get user choice."""
    print_banner()
    
    print("\n📋 Choose how you want to evaluate requests:\n")
    print("  1️⃣  Use Quick Pre-configured Scenarios")
    print("      → Fast! Try examples: Normal request, Attack, Data theft, etc.")
    print()
    print("  2️⃣  Interactive Mode (Step-by-Step)")
    print("      → Guided! I'll ask you questions and help you understand")
    print()
    print("  3️⃣  Load from YAML File")
    print("      → Advanced! If you have a .yaml file ready")
    print()
    
    while True:
        choice = input("  ➤ Select option (1, 2, or 3): ").strip()
        if choice in ['1', '2', '3']:
            return choice
        print("  ❌ Please enter 1, 2, or 3")


def show_quick_scenarios():
    """Show and select from pre-configured scenarios."""
    print_section("Quick Scenarios", "🎯")
    
    print("\n  Choose a scenario to see how the engine works:\n")
    print("  1️⃣  Normal Request")
    print("      → A legitimate service doing normal operations")
    print("      → Expected Result: ✅ ALLOW")
    print()
    print("  2️⃣  Suspicious Rate Spike")
    print("      → Service making too many requests too fast")
    print("      → Expected Result: ⚠️  STEP-UP or LIMIT")
    print()
    print("  3️⃣  Privilege Escalation Attack")
    print("      → Hacker trying to delete things they shouldn't")
    print("      → Expected Result: 🚫 DENY")
    print()
    print("  4️⃣  Data Exfiltration (Data Theft)")
    print("      → Attacker trying to steal large amounts of data")
    print("      → Expected Result: 🚫 DENY")
    print()
    
    while True:
        choice = input("  ➤ Select scenario (1-4): ").strip()
        if choice in ['1', '2', '3', '4']:
            scenarios = {
                '1': ('Normal Request', create_normal_scenario()),
                '2': ('Rate Spike', create_rate_spike_scenario()),
                '3': ('Privilege Escalation', create_attack_scenario()),
                '4': ('Data Exfiltration', create_exfiltration_scenario())
            }
            name, data = scenarios[choice]
            print(f"\n  ✅ Loaded scenario: {name}")
            return data
        print("  ❌ Please enter 1, 2, 3, or 4")


def create_normal_scenario():
    """Normal, legitimate request."""
    return {
        "identity": {"service": "payment-service", "environment": "prod"},
        "request": {
            "target_service": "inventory-service",
            "method": "GET",
            "path": "/inventory/items",
            "region": "us-east-1"
        },
        "behavior": {
            "rate_per_minute": 25,
            "sequence": ["login", "read"]
        },
        "payload": {
            "size_kb": 2,
            "schema_match": 0.98
        },
        "context": {
            "header_anomalies": 0,
            "tenant_mismatch": False,
            "runtime_posture_score": 95
        }
    }


def create_rate_spike_scenario():
    """Suspicious rate increase."""
    return {
        "identity": {"service": "analytics-service", "environment": "prod"},
        "request": {
            "target_service": "database-service",
            "method": "POST",
            "path": "/data/query",
            "region": "us-west-2"
        },
        "behavior": {
            "rate_per_minute": 85,
            "sequence": ["login", "write"]
        },
        "payload": {
            "size_kb": 15,
            "schema_match": 0.85
        },
        "context": {
            "header_anomalies": 1,
            "tenant_mismatch": False,
            "runtime_posture_score": 75
        }
    }


def create_attack_scenario():
    """Privilege escalation attack."""
    return {
        "identity": {"service": "compromised-service", "environment": "prod"},
        "request": {
            "target_service": "admin-service",
            "method": "DELETE",
            "path": "/inventory/items",
            "region": "ap-south-1"
        },
        "behavior": {
            "rate_per_minute": 120,
            "sequence": ["login", "admin_delete"]
        },
        "payload": {
            "size_kb": 70,
            "schema_match": 0.2
        },
        "context": {
            "header_anomalies": 2,
            "tenant_mismatch": False,
            "runtime_posture_score": 10
        }
    }


def create_exfiltration_scenario():
    """Data exfiltration attack."""
    return {
        "identity": {"service": "suspicious-service", "environment": "prod"},
        "request": {
            "target_service": "data-warehouse",
            "method": "POST",
            "path": "/data/export",
            "region": "eu-west-1"
        },
        "behavior": {
            "rate_per_minute": 200,
            "sequence": ["read", "read", "read", "admin_read", "delete", "write"]
        },
        "payload": {
            "size_kb": 500,
            "schema_match": 0.1
        },
        "context": {
            "header_anomalies": 5,
            "tenant_mismatch": True,
            "runtime_posture_score": 5
        }
    }


# ============================================================================
# INTERACTIVE INPUT MODE (STEP-BY-STEP)
# ============================================================================

def collect_identity_info():
    """Collect identity information with helpful guidance."""
    print_section("Step 1: Identity Information", "👤")
    
    print("\n  Let's start with WHO is making the request.\n")
    
    service = get_input_safe(
        "Source service name",
        default="my-service",
        help_text="Example: payment-service, user-api, data-processor"
    )
    
    print("\n  Now, which environment is this service running in?\n")
    print("  💡 Environments: prod (production), staging (testing), dev (development)")
    environment = get_input_safe(
        "Environment",
        default="prod",
        help_text="Usually: prod, staging, or dev"
    )
    
    return {"service": service, "environment": environment}


def collect_request_info():
    """Collect request information with helpful guidance."""
    print_section("Step 2: Request Details", "🌐")
    
    print("\n  Now let's specify WHAT service is being called.\n")
    
    target_service = get_input_safe(
        "Target service name",
        default="target-service",
        help_text="The service you're trying to access"
    )
    
    print("\n  What HTTP method (action type) is being used?\n")
    print("  Options:")
    print("    1 = GET (reading data)")
    print("    2 = POST (creating/sending data)")
    print("    3 = PUT (updating data)")
    print("    4 = DELETE (deleting data)")
    
    method_choice = get_input_safe("Select method (1-4)", default="1")
    methods = {"1": "GET", "2": "POST", "3": "PUT", "4": "DELETE"}
    method = methods.get(method_choice, "GET")
    
    print(f"\n  ✅ Selected: {method}")
    
    path = get_input_safe(
        "API endpoint path",
        default="/api/data",
        help_text="Example: /users/profile, /inventory/items, /admin/delete"
    )
    
    region = get_input_safe(
        "Region",
        default="us-east-1",
        help_text="Example: us-east-1, eu-west-1, ap-south-1"
    )
    
    return {
        "target_service": target_service,
        "method": method,
        "path": path,
        "region": region
    }


def collect_behavior_info():
    """Collect behavior information with helpful guidance."""
    print_section("Step 3: Behavior Patterns", "📊")
    
    print("\n  Let's analyze HOW OFTEN requests are being made.\n")
    print("  📌 Normal baseline: 30 requests per minute")
    print("  📌 Safe range: 20-40 requests/min")
    print("  ⚠️  Elevated: 50-100 requests/min")
    print("  🚨 Suspicious: 100+ requests/min")
    
    rate = get_input_safe(
        "Current request rate (requests per minute)",
        default=30,
        input_type=int,
        help_text="How many requests per minute? Try: 30 (normal), 85 (high), or 150 (suspicious)"
    )
    
    print("\n  Now let's define the SEQUENCE of operations.\n")
    print("  This is the order of actions being performed.\n")
    print("  💡 Common operations:")
    print("     - login, read, write, delete")
    print("     - admin_read, admin_write, admin_delete")
    print("\n  ✅ Safe sequences:")
    print("     [login, read] or [login, write]")
    print("  🚨 Dangerous sequences:")
    print("     [admin_delete] or [login, admin_delete]\n")
    
    print("  Enter operations one at a time. Press Enter on blank line when done.\n")
    
    sequence = []
    while True:
        op = input(f"  ➤ Operation {len(sequence) + 1} (or press Enter to finish): ").strip()
        
        if not op:
            break
        
        sequence.append(op)
        print(f"     ✅ Added: {op}")
    
    if not sequence:
        print("\n  No sequence entered, using default: [read]")
        sequence = ["read"]
    
    print(f"\n  📋 Final sequence: {sequence}")
    
    return {
        "rate_per_minute": rate,
        "sequence": sequence
    }


def collect_payload_info():
    """Collect payload information with helpful guidance."""
    print_section("Step 4: Payload Details", "📦")
    
    print("\n  Let's check the data being sent (payload).\n")
    print("  📌 Normal: 1-10 KB")
    print("  ⚠️  Large: 10-50 KB")
    print("  🚨 Very large: 50+ KB (could be data theft!)")
    
    size_kb = get_input_safe(
        "Payload size in KB",
        default=5,
        input_type=int,
        help_text="Try: 5 (small), 30 (medium), 200 (suspicious - data exfiltration?)"
    )
    
    print("\n  Now let's check if the data format matches expectations.\n")
    print("  📌 Schema Match Score:")
    print("     1.0 = Perfect match (exactly what we expect)")
    print("     0.8-0.9 = Minor differences (acceptable)")
    print("     0.5-0.7 = Some mismatches (concerning)")
    print("     < 0.5 = Major mismatch (possible injection attack!)")
    
    schema_match = get_input_safe(
        "Schema match score (0.0 to 1.0)",
        default=0.95,
        input_type=float,
        help_text="Try: 0.95 (good), 0.7 (okay), 0.3 (bad)"
    )
    
    return {
        "size_kb": size_kb,
        "schema_match": schema_match
    }


def collect_context_info():
    """Collect context information with helpful guidance."""
    print_section("Step 5: Security Context", "🔐")
    
    print("\n  Let's check for additional security signals.\n")
    print("  📌 Header Anomalies: Missing or weird HTTP headers")
    print("     Examples: Missing User-Agent, unknown headers, wrong Content-Type")
    
    header_anomalies = get_input_safe(
        "Number of header anomalies",
        default=0,
        input_type=int,
        help_text="Try: 0 (clean), 1-2 (minor issues), 3+ (suspicious)"
    )
    
    print("\n  📌 Tenant Mismatch: Accessing data from wrong customer/tenant")
    print("     This is CRITICAL - different tenants should never mix!")
    
    tenant_mismatch = get_yes_no(
        "Is there a tenant mismatch? (accessing wrong customer's data)",
        default=False
    )
    
    print("\n  📌 Runtime Posture Score: Overall security health of the system")
    print("     Factors: Patches installed, certificates valid, secure config")
    print("     90-100 = Excellent (fully patched & secure)")
    print("     70-89 = Good")
    print("     50-69 = Fair (some issues)")
    print("     < 50 = Poor (vulnerable, unpatched)")
    
    runtime_posture = get_input_safe(
        "Runtime posture score (0-100)",
        default=90,
        input_type=int,
        help_text="Try: 90 (secure), 60 (okay), 20 (compromised)"
    )
    
    return {
        "header_anomalies": header_anomalies,
        "tenant_mismatch": tenant_mismatch,
        "runtime_posture_score": runtime_posture
    }


def interactive_mode():
    """Full interactive mode with step-by-step guidance."""
    identity = collect_identity_info()
    request = collect_request_info()
    behavior = collect_behavior_info()
    payload = collect_payload_info()
    context = collect_context_info()
    
    return {
        "identity": identity,
        "request": request,
        "behavior": behavior,
        "payload": payload,
        "context": context
    }


# ============================================================================
# CORE EVALUATION ENGINE
# ============================================================================

def evaluate_request(request_data: dict):
    """Evaluate request and display results."""
    print_section("Evaluation in Progress", "⚙️")
    print("\n  🔍 Analyzing behavioral patterns...")
    print("  🧮 Calculating drift scores...")
    print("  ⚖️  Making authorization decision...")
    
    # Initialize engines
    drift_engine = DriftEngine()
    decision_engine = DecisionEngine()
    formatter = DecisionFormatter()
    
    # Calculate drift scores
    drift_scores = drift_engine.evaluate(request_data)
    
    # Make decision
    decision = decision_engine.decide(drift_scores, request_data)
    
    # Format and display report
    print("\n")
    report = formatter.format_report(request_data, drift_scores, decision)
    print(report)
    
    # Explain what the decision means
    explain_decision(decision['decision'])


def explain_decision(decision_type: str):
    """Explain what each decision type means in simple terms."""
    print("\n" + "─" * 75)
    print("📖 What does this mean?\n")
    
    explanations = {
        "ALLOW": """
  ✅ ALLOW - Request is Safe!
  The service is behaving normally. This request will be processed without
  any restrictions. No security concerns detected.""",
        
        "STEP-UP": """
  ⚠️  STEP-UP - Additional Verification Required
  The service is acting a bit unusual. Before processing this request, we need
  additional proof it's legitimate (like MFA, re-authentication, or approval).
  Not dangerous enough to block, but we want to be careful.""",
        
        "LIMIT": """
  ⚠️  LIMIT - Restricted Access Mode
  The service is showing concerning behavior. We'll allow limited access with
  restrictions (like: read-only mode, reduced rate, limited data scope).
  This prevents damage while we investigate.""",
        
        "DENY": """
  🚫 DENY - Request Blocked!
  The service is showing clear signs of attack or compromise. This request
  is BLOCKED immediately. Security team will be alerted. Session terminated.
  Better safe than sorry!"""
    }
    
    print(explanations.get(decision_type, "Unknown decision type"))
    print("─" * 75)


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main function with unified interface."""
    
    # Check if file path provided as command line argument
    if len(sys.argv) > 1:
        # File mode (backward compatible)
        input_file = sys.argv[1]
        try:
            request_data = load_request_from_file(input_file)
            print(f"\n✅ Loaded request from: {input_file}\n")
            evaluate_request(request_data)
        except Exception as e:
            print(f"❌ Error: {e}")
            sys.exit(1)
    else:
        # Interactive menu mode
        try:
            choice = show_welcome_menu()
            
            if choice == '1':
                # Quick scenarios
                request_data = show_quick_scenarios()
            elif choice == '2':
                # Full interactive mode
                request_data = interactive_mode()
            else:  # choice == '3'
                # File selection
                print_section("Load from File", "📁")
                print("\n  Available example files:")
                print("    - input/normal_request.yaml")
                print("    - input/rate_spike.yaml")
                print("    - input/sequence_attack.yaml")
                print("    - input/data_exfiltration.yaml")
                
                filepath = get_input_safe(
                    "Enter YAML file path",
                    default="input/normal_request.yaml",
                    help_text="Path to your .yaml file"
                )
                request_data = load_request_from_file(filepath)
            
            # Evaluate the request
            evaluate_request(request_data)
            
            # Ask to continue
            print("\n")
            if get_yes_no("Would you like to evaluate another request?", default=False):
                print("\n" * 2)
                main()  # Restart
            else:
                print("\n" + "=" * 75)
                print("  Thank you for using Zero Trust Drift Engine! 🛡️")
                print("  Stay secure! 🔒")
                print("=" * 75 + "\n")
        
        except KeyboardInterrupt:
            print("\n\n⚠️  Cancelled by user.")
            print("=" * 75 + "\n")
        except Exception as e:
            print(f"\n❌ Error: {e}")
            print("Please try again.\n")


if __name__ == "__main__":
    main()