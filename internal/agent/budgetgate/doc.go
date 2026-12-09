// Package budgetgate holds the CI gate for the agent's resource budget (PRD
// Part L, Rule 21): CPU in steady state and during a scan, and resident
// memory. It has no code of its own; the gate is budget_test.go, run by the
// "Agent budget gate" step in .github/workflows/ci.yml next to the decision
// latency gates in internal/agent/decision.
package budgetgate
