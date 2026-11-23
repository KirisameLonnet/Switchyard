package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"sort"
)

// comparison describes only the supplied traffic and frozen egress states.
// Unknown evaluations cannot establish equality or difference.
type comparison struct {
	Mode        string           `json:"mode"`
	Installable bool             `json:"installable"`
	Notice      string           `json:"notice"`
	Baseline    evaluationResult `json:"baseline"`
	Candidate   evaluationResult `json:"candidate"`
	Match       string           `json:"match"`
	Outcome     string           `json:"outcome"`
}

func runCompare(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard compare --tenant TENANT --baseline-version VERSION --baseline-file PATH --candidate-version VERSION --candidate-file PATH --src IP --dst IP [--protocol NUMBER] [--port NUMBER] [--available EGRESS] [--unavailable EGRESS]")
	flags := flag.NewFlagSet("compare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, baseVersion, baseFile, candidateVersion, candidateFile, src, dst, protocol, port singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&baseVersion, "baseline-version", "")
	flags.Var(&baseFile, "baseline-file", "")
	flags.Var(&candidateVersion, "candidate-version", "")
	flags.Var(&candidateFile, "candidate-file", "")
	flags.Var(&src, "src", "")
	flags.Var(&dst, "dst", "")
	flags.Var(&protocol, "protocol", "")
	flags.Var(&port, "port", "")
	states := make(map[string]bool)
	flags.Var(&egressArgument{states: states, value: true}, "available", "")
	flags.Var(&egressArgument{states: states, value: false}, "unavailable", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !tenant.set || !baseVersion.set || !baseFile.set || !candidateVersion.set || !candidateFile.set || !src.set || !dst.set {
		return usage
	}
	shared := []string{"--tenant", tenant.value, "--src", src.value, "--dst", dst.value}
	if protocol.set {
		shared = append(shared, "--protocol", protocol.value)
	}
	if port.set {
		shared = append(shared, "--port", port.value)
	}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		option := "--unavailable"
		if states[id] {
			option = "--available"
		}
		shared = append(shared, option, id)
	}
	// Reuse the CLI's one evaluator, including strict flow and snapshot checks.
	// Buffer both sides so a failed input never publishes a partial comparison.
	evaluate := func(version, file string) (evaluationResult, error) {
		var buffer bytes.Buffer
		arguments := append([]string{"--version", version, "--file", file}, shared...)
		if err := runEvaluate(arguments, &buffer); err != nil {
			return evaluationResult{}, err
		}
		var result evaluationResult
		if err := json.Unmarshal(buffer.Bytes(), &result); err != nil {
			return evaluationResult{}, errors.New("cannot decode evaluation output")
		}
		return result, nil
	}
	baseline, err := evaluate(baseVersion.value, baseFile.value)
	if err != nil {
		return err
	}
	candidate, err := evaluate(candidateVersion.value, candidateFile.value)
	if err != nil {
		return err
	}
	result := comparison{
		Mode: "offline-single-flow-comparison", Installable: false,
		Notice:   "Only this flow and user-supplied egress states are compared. Match compares the selected rule ID or default, not rule definitions or identity. Outcome compares status, reason and selected egress; explicit block differs from unavailable egress. This is not a complete semantic diff and does not verify reachability, authorization, or installation safety.",
		Baseline: baseline, Candidate: candidate, Match: "unknown", Outcome: "unknown",
	}
	if baseline.Default != nil && candidate.Default != nil {
		result.Match = sameOrDifferent(*baseline.Default == *candidate.Default && baseline.RuleID == candidate.RuleID)
	}
	if baseline.Status != "unknown" && candidate.Status != "unknown" {
		result.Outcome = sameOrDifferent(baseline.Status == candidate.Status && baseline.Reason == candidate.Reason && baseline.Egress == candidate.Egress)
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("cannot write comparison output")
	}
	return nil
}

func sameOrDifferent(same bool) string {
	if same {
		return "same"
	}
	return "different"
}
