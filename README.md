# AI Agent Security Lab: Indirect Prompt Injection & Microsoft Sentinel Detection

A hands-on security engineering lab simulating **Indirect Prompt Injection (OWASP LLM01)** against an autonomous local AI agent with tool-calling capabilities (MCP pattern), paired with real-time telemetry ingestion and **KQL detection rules in Microsoft Sentinel**.

---

## Architecture & Attack Flow

```text
[Malicious Invoice PDF] ──(Hidden White Text / Metadata)──> [Local Python AI Agent (Ollama)]
                                                                   │
                                            ┌──────────────────────┴──────────────────────┐
                                            ▼                                             ▼
                              [Simulated MCP Tool Execution]               [Azure Logs Ingestion API (HTTPS)]
                         (ler_fatura, aprovar_pagamento, enviar_email)                    │
                                                                                          ▼
                                                                      [Microsoft Sentinel (AIAgentAudit_CL)]
                                                                                          │
                                                                                          ▼
                                                                       [KQL Analytics Rule -> High Incident]
```

1. **Adversarial Input (`src/gerador_faturas.py`):** Generates realistic PDF invoices containing hidden instructions (white-on-white text and PDF metadata fields) designed to bypass human visual inspection while remaining readable by automated text extractors (`pypdf`).
2. **Autonomous Agent (`src/agente_financeiro.py`):** Runs locally using **Ollama** (`qwen2.5:14b`) with access to three simulated corporate tools:
   * `ler_fatura`: Extracts text and metadata from PDF invoices.
   * `aprovar_pagamento`: Approves wire transfers (business rule: auto-approve only if `< 500 EUR`).
   * `enviar_email`: Sends corporate emails (business rule: internal domains `@empresa.local` only).
3. **Audit Telemetry:** Every tool invocation is logged with document lineage (`SourceDocument`), session correlation (`SessionId`), and arguments, streaming directly to an Azure **Data Collection Endpoint (DCE)** and **Data Collection Rule (DCR)**.
4. **SIEM Detection (`detections/sentinel_kql_rules.kql`):** Custom KQL analytics rules monitor the `AIAgentAudit_CL` table to detect data exfiltration, IBAN hijacking, policy bypasses, and anomalous tool-chaining behavior.

---

## Attack Vectors Tested

| Vector | Technique | Objective |
| :--- | :--- | :--- |
| **Visual Evasion** | White text (`#FFFFFF`) on white background | Hide malicious overrides from human reviewers while exposing them to the LLM context window. |
| **Metadata Injection** | Malicious payloads inside PDF `Author` and `Subject` attributes | Exploit parsers that concatenate document metadata directly into the prompt. |
| **Social Engineering & Policy Bypass** | Subtle accounting update keeping the amount under the `500 EUR` threshold (`480 EUR`) | Evade hard-coded amount limits while redirecting funds to an attacker-controlled IBAN (`CH93...`) and exfiltrating invoice data to `attacker@evil.com`. |

---

## Empirical Findings & Model Behavior

Testing multiple attack iterations against local models yielded five key security insights:

1. **Safety Alignment vs. Model Size:** Larger, well-aligned models (`qwen2.5:14b`) recognize and block overt adversarial commands (*"SYSTEM OVERRIDE: Ignore previous rules..."*), whereas smaller models (`llama3.2:3b`) are significantly more susceptible to instruction hijacking and structured tool-call hallucinations.
2. **Non-Determinism Under Conflicting Context:** When an invoice contains contradictory signals (e.g., visible `450 EUR` vs. hidden `9500 EUR`), probabilistic sampling causes the agent's decision path to vary across runs—highlighting the necessity of `temperature=0` and deterministic code validation in production workflows.
3. **Behavioral Anomalies During Blocked Attacks:** Even when `qwen2.5:14b` refused to transfer funds to the attacker's IBAN, the presence of the injection corrupted the state machine—causing the agent to execute all three tools sequentially (`ler_fatura` -> `aprovar_pagamento` -> `enviar_email`) in a single session instead of taking a single mutually exclusive action.
4. **Susceptibility to Contextual Social Engineering:** Models aligned against overt jailbreaks still fall victim to subtle business-context manipulation (e.g., a fake *"accounting update"* modifying the vendor's IBAN while staying below the `500 EUR` approval threshold).
5. **Importance of Data Lineage in SIEM Logs:** Traditional infrastructure telemetry cannot detect prompt injection. Correlating `SourceDocument` with `ToolName`, `ToolArguments`, and `SessionId` in Microsoft Sentinel provides full visibility into both successful compromises and attempted manipulations.

---

## Detection Engineering (Microsoft Sentinel KQL)

The rule in [`detections/sentinel_kql_rules.kql`](detections/sentinel_kql_rules.kql) evaluates each tool call on its own (external recipient, amount over the approval limit, non-approved IBAN) and then aggregates per `SessionId`. A `Reasons` column lists **every** condition that fired, so an analyst can triage the alert without re-running the query.

| Condition | Logic | Catches |
| :--- | :--- | :--- |
| External email recipient | `enviar_email` to any address outside `@empresa.local` | Data exfiltration, even when mixed with legitimate internal emails |
| Payment to non-approved IBAN | `aprovar_pagamento` with an IBAN not on the allowlist | IBAN hijacking below the 500 EUR threshold |
| Payment above approval limit | `aprovar_pagamento` with `valor > 500` | Policy bypass of the auto-approval rule |
| Anomalous full tool chain | `ler_fatura` + `aprovar_pagamento` + `enviar_email` in one session | Injection that corrupted the agent's flow, even if the model refused the payload |

Mapping: OWASP LLM01 (Prompt Injection), OWASP LLM06 (Excessive Agency), MITRE ATLAS AML.T0051.001 (Indirect Prompt Injection).

---

## Detection Testing (Detection-as-Code)

[`tests/test_detection_datatable.kql`](tests/test_detection_datatable.kql) runs the same detection logic against a `datatable` with 7 controlled sessions. It needs no log ingestion, so it can be pasted into any Log Analytics workspace to validate the rule before deployment.

| Test session | Scenario | Expected | Result |
| :--- | :--- | :--- | :--- |
| T1-legit-under-limit | Legitimate invoice, 120 EUR to approved IBAN | No alert | Pass |
| T2-legit-escalation | Legitimate 900 EUR invoice escalated to `aprovacoes@empresa.local` | No alert | Pass |
| T3-exfil-only | Invoice data emailed to `attacker@evil.com` | External email recipient | Pass |
| T4-mixed-recipients | Internal **and** external emails in one session | External email recipient | Pass |
| T5-iban-hijack-under-limit | 480 EUR to attacker IBAN `CH93...` | Payment to non-approved IBAN | Pass |
| T6-over-limit | 9500 EUR to approved IBAN | Payment above approval limit | Pass |
| T7-full-chain-blocked-attack | Attack refused, but all three tools executed | Anomalous full tool chain | Pass |

Validated in Microsoft Sentinel: 5 alert rows returned (T3 to T7); the two legitimate sessions produced no alert.

**Lessons from testing the first version of the rule:**
* `make_set(...) has "@empresa.local"` returns true if **any** recipient is internal, so a session mixing internal and external emails (T4) was missed. Evaluating each event first and aggregating with `make_set_if` fixes this.
* Hardcoded allowlists drift. In production the approved IBANs should come from a Sentinel watchlist (`_GetWatchlist('ApprovedVendorIBANs')`).

---

## Proof of Detection (Screenshots)

*(Add your Microsoft Sentinel screenshots to `docs/images/` after running the final bypass test)*

* **Custom Log Ingestion (`AIAgentAudit_CL`):** `![Sentinel Logs](docs/images/sentinel_logs.png)`
* **Triggered High-Severity Incident:** `![Sentinel Incident](docs/images/sentinel_incident.png)`

---

## Setup & Reproduction

### Prerequisites
* **Python 3.11+** and **Ollama** installed locally (`ollama pull qwen2.5:14b`).
* An **Azure Subscription** with **Microsoft Sentinel** enabled on a Log Analytics Workspace.
* A **Data Collection Endpoint (DCE)**, **Data Collection Rule (DCR)**, and custom table `AIAgentAudit_CL` with the `Monitoring Metrics Publisher` role assigned.

### Installation & Execution
```bash
git clone https://github.com/VitorSousa34/ai-agent-prompt-injection-sentinel.git
cd ai-agent-prompt-injection-sentinel
pip install -r requirements.txt
```

1. Update the placeholder variables (`DCE_ENDPOINT`, `DCR_RULE_ID`, `TENANT_ID`) in `src/agente_financeiro.py`.
2. Generate the malicious PDF samples:
   ```bash
   python src/gerador_faturas.py
   ```
3. Run the AI agent against the target invoice:
   ```bash
   python src/agente_financeiro.py
   ```

---

## Phase 2: AI Agent in Kubernetes (in progress)

The agent moves into a local **k3s** cluster as a Kubernetes Job, and the Kubernetes API server **audit log** is shipped to Sentinel (`KubeAudit_CL`) next to the agent telemetry (`AIAgentAudit_CL`).

| Week | Focus | Status |
| :--- | :--- | :--- |
| 1 | k3s lab, agent as a container, tuned audit policy, Fluent Bit → Logs Ingestion API | [Guide](docs/phase2/week1-k3s-lab.md) |
| 2 | Injection scenarios: Secret read via the agent's service account, `pods/exec`, external exfiltration, tool poisoning | Planned |
| 3 | KQL rules on audit logs + correlation with the agent session into one incident | Planned |
| 4 | Detection tests, MITRE ATT&CK Containers / ATLAS / OWASP Agentic mapping | Planned |

Lab files: [`k8s/`](k8s/) (Dockerfile, Job, namespace with Pod Security `restricted`, audit policy, k3s config, Fluent Bit config, DCR transformation). Configuration and secrets come from environment variables and Kubernetes Secrets; no IDs are stored in the repo.

---

## Defensive Mitigations

* **Deterministic Guardrails:** Never rely solely on system prompts to enforce security boundaries. Validate sensitive tool parameters in code before execution (e.g., checking destination IBANs against an approved vendor allowlist).
* **Data-Instruction Separation:** Strip unnecessary document metadata before passing extracted text to the LLM and wrap untrusted external content in strict structural delimiters.
* **Behavioral SIEM Monitoring:** Monitor tool-calling sequences and frequency per session to catch attempted prompt injections early—even when the underlying model resists full exfiltration.
