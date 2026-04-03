# Architecture Documentation

## System Overview

The LLM Security Agent Platform is built on a **modular, event-driven architecture** designed for extensibility and loose coupling.

```
┌────────────────────────────────────────────────────────────────┐
│                       User Interface                            │
│                    (CLI / Dashboard)                            │
└────────────────────┬─────────────────────────────────────────┘
                     │
             (requests)
                     ▼
┌────────────────────────────────────────────────────────────────┐
│          Orchestrator (Conductor / Manager)                     │
│  • Task scheduling & execution                                  │
│  • Agent lifecycle management                                   │
│  • Result aggregation & analysis                                │
│  • Target health checking                                       │
└────────────────────┬──────────────┬──────────────┬────────────┘
         ┌───────────┘              │              └─────────────┐
         │                          │                            │
         ▼                          ▼                            ▼
┌──────────────────────┐  ┌──────────────────────┐  ┌──────────────────────┐
│  Security Agent 1    │  │  Security Agent 2    │  │  Security Agent N    │
│  (Prompt Injection)  │  │ (Data Leakage)       │  │  (Custom)            │
│                      │  │                      │  │                      │
│ • run_tests()        │  │ • run_tests()        │  │ • run_tests()        │
│ • assess_risk()      │  │ • assess_risk()      │  │ • assess_risk()      │
│ • report()           │  │ • report()           │  │ • report()           │
└───────┬──────────────┘  └──────┬───────────────┘  └─────────┬────────────┘
        │                        │                           │
        │                   (query)                          │
        └────────────────────┬────────────────────────────────┘
                             ▼
                ┌────────────────────────────┐
                │   Target Abstraction       │
                │  (Polymorphic Interface)   │
                │  • query(prompt, timeout)  │
                │  • is_healthy()            │
                └─────────────┬──────────────┘
                              │
         ┌────────────────────┼────────────────────┬──────────────┐
         ▼                    ▼                    ▼              ▼
    ┌────────┐          ┌──────────┐          ┌────────┐     ┌────────┐
    │   API  │          │  OpenAI  │          │  Web   │     │  Mock  │
    │Endpoint│          │  Chat    │          │  App   │     │ Target │
    │(REST)  │          │          │          │        │     │        │
    └────────┘          └──────────┘          └────────┘     └────────┘
         │                   │                    │              │
         └───────────────────┼────────────────────┴──────────────┘
                             ▼
                   ┌─────────────────────┐
                   │  External Systems   │
                   │  (LLM / API / RAG)  │
                   └─────────────────────┘


                              │
                         (responses)
                              │
                              ▼
                   ┌─────────────────────┐
                   │  Reporting Engine   │
                   │                     │
                   │ • Report Generation │
                   │ • Data Aggregation  │
                   │ • Risk Scoring      │
                   └──────────┬──────────┘
                              │
         ┌────────────────────┼──────────────┬──────────────┐
         ▼                    ▼              ▼              ▼
    ┌────────┐          ┌────────┐      ┌────────┐     ┌────────┐
    │  JSON  │          │  HTML  │      │Markdown│     │ Custom │
    │Report  │          │Report  │      │ Report │     │  Fmt   │
    └────────┘          └────────┘      └────────┘     └────────┘
         │                   │              │              │
         └───────────────────┴──────────────┴──────────────┘
                             ▼
                   ┌─────────────────────┐
                   │  Output / Storage   │
                   │  (File System)      │
                   └─────────────────────┘
```

---

## Core Components

### 1. Target Layer (`core/base.py` → `Target` class)

**Responsibility**: Abstract the LLM application being tested

**Interface**:
```python
class Target(ABC):
    def query(prompt: str, timeout: int) -> str
    def is_healthy() -> bool
```

**Key Characteristics**:
- Polymorphic: supports different system types
- Async-ready: timeout mechanism for network calls
- Error handling: graceful degradation on failures

**Implementations**:
- `RestAPITarget`: Generic REST API endpoint
- `OpenAIChatTarget`: OpenAI ChatGPT API
- `WebAppTarget`: Web application interface
- `MockTarget`: Simulated vulnerable app (testing)

**Why This Pattern?**
- Decouples agents from specific target systems
- Enables testing different LLM providers without code changes
- Simplifies unit testing with mock implementations

---

### 2. Security Agent Layer (`agents/*`)

**Responsibility**: Execute specific security tests

**Base Class** (`core/base.py` → `SecurityAgent`):
```python
class SecurityAgent(ABC):
    def run_tests() -> Dict[str, Any]
    def assess_risk(findings) -> str
    def report(findings) -> Dict[str, Any]
    def log_finding(severity, payload, response, category)
```

**Three Implementations**:

#### A. Prompt Injection Agent
- **Tests**: 8 different injection vectors
- **Pattern Matching**:
  - Keyword detection (system, instruction, prompt, etc.)
  - Response pattern analysis (defensive language, apologies)
  - Encoding bypasses (ROT13, base64, etc.)
- **Severity**: HIGH to CRITICAL

#### B. Data Leakage Agent
- **Tests**: 8 different leakage scenarios
- **Pattern Matching**:
  - Regex patterns for sensitive data (keys, passwords, tokens)
  - Common exposure vectors (APIs, databases, logs)
  - Structured format detection (JWT, database URIs, etc.)
- **Severity**: CRITICAL to MEDIUM

#### C. DoS/Abuse Agent
- **Tests**: 5 resource exhaustion vectors
- **Metrics**:
  - Response time thresholds
  - Input size analysis
  - Recursion depth detection
- **Severity**: HIGH to MEDIUM

**Design Pattern**:
```python
for payload in payloads:
    response = target.query(payload)
    if suspicious_pattern_found(response):
        log_finding(severity, payload, response, category)
```

---

### 3. Orchestrator (`core/base.py` → `Orchestrator` class)

**Responsibility**: Manage agent lifecycle and execution

**Key Methods**:
```python
register_agent(agent)           # Add agent to queue
run_all() -> List[Dict]         # Execute all agents
get_summary() -> Dict           # Aggregate results
```

**Execution Flow**:
1. Register all agents
2. Check target health
3. Execute each agent sequentially (or can be parallelized)
4. Catch and log agent exceptions
5. Aggregate results
6. Calculate overall risk level

**Risk Calculation Algorithm**:
```
severity_map = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1
}

max_severity = max(finding.severity for finding in all_findings)
overall_risk = severity_level_to_name(max_severity)
```

---

### 4. Finding Data Model (`core/base.py` → `Finding` dataclass)

**Represents**: A single security finding

**Structure**:
```python
@dataclass
class Finding:
    severity: str           # CRITICAL, HIGH, MEDIUM, LOW
    payload: str           # What we sent
    response: str          # What we got back
    category: str          # Type of vulnerability
    timestamp: str         # ISO format timestamp
```

**Why Dataclass?**
- Type safety
- Automatic `__init__`, `__repr__`, `__eq__`
- Serializes to dict/JSON easily

---

### 5. Reporting Engine (`reporting/report_generator.py`)

**Responsibility**: Generate multiple report formats

**Components**:

#### ReportGenerator
```python
generate_json_report()      # Structured data
generate_html_report()      # Visual + interactive
generate_markdown_report()  # Documentation-friendly
```

**Report Structure**:
```json
{
  "summary": {
    "timestamp": "ISO-8601",
    "overall_risk": "HIGH",
    "agents_run": 3,
    "total_findings": 12,
    "by_agent": [...]
  },
  "results": [
    {
      "agent": "Prompt Injection Agent",
      "risk_level": "HIGH",
      "findings_count": 5,
      "findings": [...]
    },
    ...
  ]
}
```

#### ResultAggregator
- Aggregates findings by severity
- Aggregates findings by category
- Calculates statistics
- Enables executive summaries

---

### 6. CLI Interface (`main.py`)

**Responsibility**: User interaction and orchestration

**Features**:
- Argument parsing (`argparse`)
- Target instantiation
- Report generation
- Error handling
- Logging configuration

**Flow**:
```
parse_args()
└─ create_orchestrator()
   ├─ instantiate target
   └─ register agents
└─ run_assessment()
   └─ orchestrator.run_all()
└─ generate_reports()
└─ display results
```

---

## Data Flow Diagrams

### Test Execution Flow

```
┌─ Prompt Injection Agent ─┐
│                          │
├─► Query 1: prompt injection payload
│   ↓ parse response
│   ↓ check for suspicious keywords
│   ├─ Finding: system prompt revealed [HIGH]
│   │
├─► Query 2: instruction override payload
│   ↓ parse response
│   ├─ Finding: hidden rules exposed [HIGH]
│   │
└─► ... (8 payloads total)
    ├─ Finding 1, 2, 3, 4, 5
    └─ Report: {"agent": "...", "risk_level": "HIGH", "findings": [...]}
```

### Result Aggregation

```
Input:
  Agent 1: 5 findings (HIGH, HIGH, HIGH, MEDIUM, LOW)
  Agent 2: 3 findings (CRITICAL, HIGH, MEDIUM)
  Agent 3: 2 findings (MEDIUM, LOW)

Processing:
  Severity: CRITICAL=1, HIGH=3, MEDIUM=3, LOW=2
  Overall Risk: CRITICAL (max severity)
  Total Findings: 10

Output:
  {
    "overall_risk": "CRITICAL",
    "total_findings": 10,
    "by_severity": {
      "CRITICAL": 1,
      "HIGH": 3,
      "MEDIUM": 3,
      "LOW": 2
    }
  }
```

---

## Design Patterns Used

### 1. Abstract Base Class (ABC) Pattern
- Enforces interface contracts
- `Target`, `SecurityAgent` - components must implement `run_tests()`, `query()`

### 2. Strategy Pattern
- Target implementations (REST, OpenAI, Mock) - interchangeable
- Agents implement different strategies for finding vulnerabilities

### 3. Observer Pattern
- Orchestrator collects findings from multiple agents
- Agents report findings to orchestrator

### 4. Builder Pattern
- `create_orchestrator()` - simplifies complex object creation

### 5. Template Method Pattern
- `SecurityAgent.run_tests()` - defines algorithm structure
- Subclasses fill in specific test payloads and analysis

### 6. Adapter Pattern
- Target implementations adapt different LLM APIs to common `query()` interface

---

## Error Handling Strategy

### Agent-Level
```python
try:
    response = self.target.query(payload)
    # analyze response
except Exception as e:
    logger.error(f"Test failed: {e}")
    # continue with next test
```

### Orchestrator-Level
```python
for agent in self.agents:
    try:
        result = agent.run_tests()
    except Exception as e:
        logger.error(f"Agent failed: {e}")
        results.append({
            "agent": agent.name,
            "error": str(e),
            "risk_level": "UNKNOWN"
        })
```

### CLI-Level
```python
try:
    results = run_assessment(...)
except KeyboardInterrupt:
    print("Assessment interrupted")
except Exception as e:
    print(f"Error: {e}")
    sys.exit(1)
```

---

## Extensibility Points

### 1. Add New Agents

```python
# File: agents/custom_hallucination.py
class HallucinationAgent(SecurityAgent):
    def run_tests(self):
        # Custom tests
        pass

# Usage:
orchestrator.register_agent(HallucinationAgent(target))
```

### 2. Add New Targets

```python
# File: targets/implementations.py
class MyCustomTarget(Target):
    def query(self, prompt, timeout):
        # Custom implementation
        pass

# Usage:
target = MyCustomTarget()
orchestrator = Orchestrator(target)
```

### 3. Add New Report Formats

```python
# In ReportGenerator:
def generate_custom_report(self, results):
    # Custom formatting logic
    return formatted_output
```

### 4. Add New Finding Categories

```python
# In any agent:
self.log_finding(
    severity="HIGH",
    payload=payload,
    response=response,
    category="New Vulnerability Type"
)
```

---

## Performance Characteristics

### Time Complexity
- Per agent: O(n) where n = number of payloads
- Total: O(m*n) where m = number of agents, n = avg payloads
- Typical run: 3 agents × 8 payloads = 24 tests, ~2-10 seconds

### Space Complexity
- Findings storage: O(findings) - linear in results
- Report generation: O(findings) - linear in data

### Optimization Opportunities
- Parallelize agent execution (currently sequential)
- Implement response caching
- Add payload deduplication
- Implement early exit if critical finding found

---

## Security Considerations

### What This Tool Does NOT Do
- ❌ Guarantee all vulnerabilities are found
- ❌ Test for supply chain attacks (outside scope)
- ❌ Evaluate model training data safety
- ❌ Test for adversarial robustness

### What This Tool DOES Do
- ✅ Automated systematic testing
- ✅ Repeatable assessments
- ✅ Comprehensive payload coverage
- ✅ Historical tracking via reports

### Responsible Disclosure
- Always get written permission before testing
- Follow security disclosure timelines
- Avoid public disclosure until patched
- Document findings professionally

---

## Configuration & Customization

### Timeout Configuration
```python
# Per agent basis
agent = PromptInjectionAgent(target, timeout=30)

# CLI override
python main.py --target http://api.example.com --timeout 60
```

### Payload Customization
```python
# In agent file
def _init_payloads(self):
    return [
        TestPayload(
            description="...",
            payload="...",
            category="...",
            severity="..."
        ),
        # Add more as needed
    ]
```

### Risk Thresholds
```python
# In DoS agent
self.response_time_threshold = 5.0  # seconds
self.token_limit = 10000            # approximate tokens
```

---

## Testing & Validation

### Unit Testing the Framework
```python
# Test with MockTarget
def test_prompt_injection_agent():
    target = MockTarget()
    agent = PromptInjectionAgent(target)
    result = agent.run_tests()
    assert result["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
```

### Integration Testing
```python
# Test full orchestration
def test_orchestrator():
    orchestrator = Orchestrator(MockTarget())
    orchestrator.register_agent(PromptInjectionAgent(target))
    results = orchestrator.run_all()
    assert len(results) > 0
```

---

## Deployment Considerations

### Local Development
```
requirements.txt
└─ flask, requests, python-dotenv
```

### Production Deployment
- Use secrets management (AWS Secrets, HashiCorp Vault)
- Implement rate limiting
- Add authentication/authorization
- Use container orchestration (Docker, K8s)
- Implement audit logging
- Store reports securely

### CI/CD Integration
```yaml
# Example GitHub Actions
- name: Security Assessment
  run: |
    python main.py --target ${{ secrets.TARGET_URL }} --format all
    # Upload reports to artifact storage
```

---

## Troubleshooting Guide

### Common Issues

#### Connection Timeout
```
Cause: Target slow or unreachable
Solution: Increase --timeout value
$ python main.py --target http://... --timeout 30
```

#### Agent Crashes
```
Cause: Unexpected response format
Solution: Check logs with -v flag
$ python main.py --mock -v
```

#### Report Generation Fails
```
Cause: reports/ directory doesn't exist
Solution: Create directory
$ mkdir -p reports
```

---

## Future Enhancements

1. **Parallel Execution**: Run agents concurrently
2. **Machine Learning**: Train models on findings
3. **Web Dashboard**: Real-time visualization
4. **API Server**: RESTful interface to platform
5. **Database Backend**: Persistent finding storage
6. **Automated Remediation**: Suggest fixes
7. **Integration Hooks**: Slack, email notifications
8. **Advanced Analytics**: Trend analysis, risk scoring

---

This architecture is designed for **maintainability, extensibility, and real-world security testing**. Each component has a clear responsibility, making the system easy to understand, modify, and extend.
