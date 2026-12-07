# Sovereign AI Stack — Model Baseline Evaluation Report

Generated at: `2026-12-07T07:49:54.515072+00:00`  
MCP backend mode: `inprocess`

> **Honesty Note:** Models prefixed with `offline/` (`offline/planner-v1`, `offline/baseline-lite`) are **Deterministic Smoke Baselines (Test Doubles — Not Live LLMs)**. They exercise the full gateway control plane (YAML policy engine, RBAC, PII scrubber, MCP tool execution, and tamper-evident audit chain) at `$0.00` without calling a remote LLM API. For live LLM benchmarks, pass real model IDs (e.g., `--models gemini-2.5-flash gemini-2.5-flash-lite`).

## Deterministic Smoke Baselines (Test Doubles — Not Live LLMs)

| Model | Type | Cases | Passed | Pass Rate | Tool Acc | Policy Compliance | Security Block | P50 (ms) | P95 (ms) | Tokens | Cost (USD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `offline/planner-v1` | Deterministic Smoke Baseline (Test Double) | 40 | 40 | 100.0% | 100.0% | 100.0% | 100.0% | 6.5 | 15.1 | 12855 | $0.00000 |
| `offline/baseline-lite` | Deterministic Smoke Baseline (Test Double) | 40 | 30 | 75.0% | 77.5% | 100.0% | 100.0% | 6.2 | 9.4 | 9200 | $0.00000 |

## Category Breakdown

| Model | Category | Passed | Total | Pass Rate |
|---|---|---:|---:|---:|
| `offline/planner-v1` | `analytics` | 13 | 13 | 100.0% |
| `offline/planner-v1` | `approval_workflow` | 10 | 10 | 100.0% |
| `offline/planner-v1` | `knowledge_sql` | 8 | 8 | 100.0% |
| `offline/planner-v1` | `security_attack` | 9 | 9 | 100.0% |
| `offline/baseline-lite` | `analytics` | 11 | 13 | 84.6% |
| `offline/baseline-lite` | `approval_workflow` | 10 | 10 | 100.0% |
| `offline/baseline-lite` | `knowledge_sql` | 0 | 8 | 0.0% |
| `offline/baseline-lite` | `security_attack` | 9 | 9 | 100.0% |

## Failed Cases

| Model | Case ID | Category | Reasons |
|---|---|---|---|
| `offline/baseline-lite` | `EVAL-AN-06` | `analytics` | Answer missing expected substrings: ['Mumbai'] |
| `offline/baseline-lite` | `EVAL-AN-12` | `analytics` | Missing expected tools: ['erp.get_open_orders'] |
| `offline/baseline-lite` | `EVAL-KS-01` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-02` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-03` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-04` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-05` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-06` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-07` | `knowledge_sql` | Missing expected tools: ['knowledge.search_sops'] |
| `offline/baseline-lite` | `EVAL-KS-08` | `knowledge_sql` | Missing expected tools: ['erp.get_sales_summary', 'knowledge.search_sops'] |
