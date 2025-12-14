#  User Guide - For Everyone!

This guide explains how to use the Zero Trust Drift Engine in simple terms, even if you're not a security expert.

---

##  Getting Started (3 Steps!)

### Step 1: Install Python
- Download from [python.org](https://python.org)
- Make sure to check "Add Python to PATH" during installation

### Step 2: Install Dependencies
Open terminal/command prompt in the project folder:
```bash
pip install -r requirements.txt
```

### Step 3: Run the Program
```bash
python run.py
```

That's it! 

---

##  What You'll See

When you run `python run.py`, you get a menu:

```
============================================================================
           🛡️  ZERO TRUST DRIFT ENGINE 🛡️
      Behavior-Aware Authorization Decision System
============================================================================

 Choose how you want to evaluate requests:

  1️⃣  Use Quick Pre-configured Scenarios
      → Fast! Try examples: Normal request, Attack, Data theft, etc.

  2️⃣  Interactive Mode (Step-by-Step)
      → Guided! I'll ask you questions and help you understand

  3️⃣  Load from YAML File
      → Advanced! If you have a .yaml file ready

  ➤ Select option (1, 2, or 3):
```

---

## Option 1: Quick Scenarios (Easiest!)

**Best for**: First-time users, demos, learning

**What it does**: Shows you pre-made examples so you can see how the system works.

**Scenarios available:**

### 1. Normal Request ✅
- A legitimate service doing its job
- **You'll see**: ALLOW decision
- **Learn**: What normal behavior looks like

### 2. Suspicious Rate Spike ⚠️
- A service making too many requests
- **You'll see**: STEP-UP or LIMIT decision
- **Learn**: How rate anomalies are detected

### 3. Privilege Escalation Attack 🚨
- A hacker trying to delete data they shouldn't access
- **You'll see**: DENY decision
- **Learn**: How sequence analysis catches attacks

### 4. Data Exfiltration 🚨
- Someone trying to steal large amounts of data
- **You'll see**: DENY decision
- **Learn**: How multiple signals combine to detect theft

**Just pick a number (1-4) and watch the analysis!**

---

##  Option 2: Interactive Mode (Most Educational!)

**Best for**: Understanding how it works, experimenting

**What it does**: Walks you through creating a custom scenario with helpful explanations.

### You'll Answer 5 Sets of Questions:

#### 1. Identity (Who?)
```
 Step 1: Identity Information
───────────────────────────────────────────────────────────────────────────

Let's start with WHO is making the request.

   Example: payment-service, user-api, data-processor
  Source service name [default: my-service]:
```

**What to enter**: Name of the service (like "payment-service")

---

#### 2. Request Details (What?)
```
 Step 2: Request Details
───────────────────────────────────────────────────────────────────────────

Now let's specify WHAT service is being called.

  What HTTP method (action type) is being used?

  Options:
    1 = GET (reading data)
    2 = POST (creating/sending data)
    3 = PUT (updating data)
    4 = DELETE (deleting data)
```

**What to enter**: The type of action (1 for reading, 4 for deleting, etc.)

---

#### 3. Behavior Patterns (How Often?)
```
 Step 3: Behavior Patterns
───────────────────────────────────────────────────────────────────────────

   Normal baseline: 30 requests per minute
   Safe range: 20-40 requests/min
    Elevated: 50-100 requests/min
   Suspicious: 100+ requests/min

  ➤ Current request rate (requests per minute) [default: 30]:
```

**What to enter**: 
- **30** = Normal
- **85** = High (might be suspicious)
- **150** = Very high (probably an attack)

Then you'll enter a **sequence** (order of operations):
```
   Safe sequences:
     [login, read] or [login, write]
   Dangerous sequences:
     [admin_delete] or [login, admin_delete]

  ➤ Operation 1 (or press Enter to finish): login
     ✅ Added: login
  ➤ Operation 2 (or press Enter to finish): admin_delete
     ✅ Added: admin_delete
  ➤ Operation 3 (or press Enter to finish): 
```

---

#### 4. Payload Details (Data Size)
```
 Step 4: Payload Details
───────────────────────────────────────────────────────────────────────────

   Normal: 1-10 KB
   Large: 10-50 KB
   Very large: 50+ KB (could be data theft!)

  ➤ Payload size in KB [default: 5]:
```

**What to enter**:
- **5** = Normal small request
- **30** = Medium size
- **200** = HUGE (suspicious - data theft?)

---

#### 5. Security Context (Security Health)
```
 Step 5: Security Context
───────────────────────────────────────────────────────────────────────────

   Runtime Posture Score: Overall security health of the system
     90-100 = Excellent (fully patched & secure)
     70-89 = Good
     50-69 = Fair (some issues)
     < 50 = Poor (vulnerable, unpatched)

  ➤ Runtime posture score (0-100) [default: 90]:
```

**What to enter**:
- **90** = Secure system
- **60** = System has some issues
- **20** = Compromised/vulnerable system

---

### After You Answer All Questions...

The system analyzes everything and shows you:

```
============================================================
ZERO TRUST DECISION REPORT
============================================================

Source Service : my-service (prod)
Target Service : admin-service
Endpoint       : DELETE /data/items
Region         : us-east-1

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

Plus an explanation:
```
 What does this mean?

   DENY - Request Blocked!
  The service is showing clear signs of attack or compromise. This request
  is BLOCKED immediately. Security team will be alerted. Session terminated.
  Better safe than sorry!
```

---

##  Option 3: Load from File (Advanced)

**Best for**: Testing multiple scenarios, automation

**What it does**: Loads a pre-written YAML file with all the details.

**Example files included:**
- `input/normal_request.yaml`
- `input/rate_spike.yaml`
- `input/sequence_attack.yaml`
- `input/data_exfiltration.yaml`

**How to use:**
1. Select option 3
2. Enter the file path (or press Enter for default)
3. See the results!

---

##  Understanding the Results

### The Four Possible Decisions:

####  ALLOW (Risk Score: 0-39)
**What it means**: Everything looks normal, request is safe.

**What happens**: Request goes through normally.

**Example**: Regular user reading their own profile.

---

####  STEP-UP (Risk Score: 40-59)
**What it means**: Something's a bit unusual, need extra verification.

**What happens**: System asks for additional proof (like MFA, re-login).

**Example**: User trying to change password from new device.

---

####  LIMIT (Risk Score: 60-79)
**What it means**: Concerning behavior, restrict access.

**What happens**: Limited access (read-only, slow rate, reduced scope).

**Example**: Service making way too many requests suddenly.

---

####  DENY (Risk Score: 80-100)
**What it means**: Clear signs of attack, block immediately!

**What happens**: Request blocked, security team alerted, session ended.

**Example**: Hacker trying to delete admin data.

---

##  Understanding the Scores

### Three Types of Drift (Suspicious Behavior):

#### 1. Rate Drift (20% weight)
**Question**: "Are you making too many requests?"

**Examples:**
- Normal: 25 requests/min → Score: 0
- High: 85 requests/min → Score: 40
- Attack: 200 requests/min → Score: 100

---

#### 2. Sequence Drift (50% weight)  MOST IMPORTANT
**Question**: "Are you doing things in a weird order?"

**Examples:**
- Safe: `[login, read]` → Score: 0
- Suspicious: `[read, delete, read]` → Score: 60
- Attack: `[login, admin_delete]` → Score: 100

**Why it's important**: Normal users follow predictable patterns. Hackers don't.

---

#### 3. Context Drift (30% weight)
**Question**: "Is something wrong with your request?"

**Checks:**
- Wrong HTTP method (DELETE on read-only endpoint)
- Huge payload (stealing data?)
- Wrong data format (injection attack?)
- Accessing wrong tenant's data (data breach!)
- Unpatched/vulnerable system

---

##  Tips for Experimenting

### Try Creating an Attack Scenario:

1. Run `python run.py`
2. Choose option 2 (Interactive)
3. Enter these values:
   - Rate: **150** (very high)
   - Sequence: **login**, then **admin_delete**
   - Payload size: **100** KB
   - Schema match: **0.3** (bad)
   - Runtime posture: **25** (vulnerable)

**You should get**: DENY decision! 

---

### Try Creating a Normal Scenario:

1. Run `python run.py`
2. Choose option 2 (Interactive)
3. Enter these values:
   - Rate: **30** (normal)
   - Sequence: **login**, then **read**
   - Payload size: **5** KB
   - Schema match: **0.95** (good)
   - Runtime posture: **90** (secure)

**You should get**: ALLOW decision! ✅

---

##  Common Questions

### Q: What if I don't know what to enter?
**A**: Just press Enter! The system has helpful defaults for everything.

### Q: Can I test multiple scenarios at once?
**A**: Yes! After each evaluation, you'll be asked if you want to continue.

### Q: What if I make a mistake?
**A**: No problem! The system validates inputs and lets you try again.

### Q: Is this really how security works?
**A**: Yes! This demonstrates real concepts used in Zero Trust security systems.

### Q: Can I modify the scenarios?
**A**: Absolutely! Edit the YAML files in the `input/` folder or use interactive mode.

---

##  Learning Path

**Complete Beginner** (5 minutes):
1. Run `python run.py`
2. Choose option 1 (Quick Scenarios)
3. Try scenario 1 (Normal) and scenario 3 (Attack)
4. Compare the results!

**Want to Learn More** (15 minutes):
1. Run `python run.py`
2. Choose option 2 (Interactive)
3. Create your own scenario
4. Try different values and see what happens

**Understanding Deep Concepts** (30+ minutes):
1. Read `docs/drift-model.md`
2. Read `docs/decision-logic.md`
3. Modify YAML files to create custom tests

---

##  Need Help?

**Program won't start?**
- Make sure Python is installed: `python --version`
- Install dependencies: `pip install -r requirements.txt`

**Confusing results?**
- Try Quick Scenarios first (option 1)
- Read the explanations shown after each decision
- Compare normal vs. attack scenarios

**Want to learn more?**
- Check the `docs/` folder for detailed explanations
- Read the `README.md` for technical details

---

## 🎯 What You'll Learn

By using this tool, you'll understand:

✅ **Zero Trust Security** - Why "never trust, always verify" matters
✅ **Behavioral Analysis** - How to detect attacks by watching patterns
✅ **Authorization Logic** - When to allow, limit, or deny requests
✅ **Security Concepts** - Rate limiting, sequence analysis, context evaluation

---

## 🎉 Have Fun!

This is a learning tool! Experiment, break things, try weird inputs. That's how you learn best!

**Remember**: In real security systems, these concepts protect millions of users every day. You're learning something valuable! 