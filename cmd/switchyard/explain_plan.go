package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"switchyard/internal/compiler"
)

func runExplainPlan(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard explain-plan --tenant TENANT --plan FILE --plan-hash SHA256 --node NODE --namespace NAMESPACE --interface IFACE --subject ROLE --src IP --dst IP --protocol NUMBER [--port NUMBER]")
	flags := flag.NewFlagSet("explain-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, file, hash, node, namespace, ingress, subject, src, dst, protocol, port singleArgument
	required := []struct {
		name string
		arg  *singleArgument
	}{
		{"tenant", &tenant}, {"plan", &file}, {"plan-hash", &hash},
		{"node", &node}, {"namespace", &namespace}, {"interface", &ingress}, {"subject", &subject},
		{"src", &src}, {"dst", &dst}, {"protocol", &protocol},
	}
	for _, item := range required {
		flags.Var(item.arg, item.name, "")
	}
	flags.Var(&port, "port", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return usage
	}
	for _, item := range required {
		if !item.arg.set {
			return usage
		}
	}
	flow, err := parsePacketFlow(src, dst, protocol, port)
	if err != nil {
		return err
	}
	content, err := readCompiledPlan(file.value)
	if err != nil {
		return err
	}
	result, err := compiler.ExplainCompiledTraffic(content, tenant.value, hash.value, compiler.CompiledPacket{
		NodeID: node.value, NamespaceID: namespace.value, Interface: ingress.value, SubjectID: subject.value, Flow: flow,
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func readCompiledPlan(path string) ([]byte, error) {
	fd, err := openIntentFile(path)
	if err != nil {
		return nil, errors.New("cannot open the plan")
	}
	defer fd.Close()
	const maxPlanBytes = 4 << 20
	info, err := fd.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPlanBytes {
		return nil, errors.New("plan must be a regular file within its size limit")
	}
	content, err := io.ReadAll(io.LimitReader(fd, maxPlanBytes+1))
	if err != nil || len(content) > maxPlanBytes {
		return nil, errors.New("cannot read the plan within its size limit")
	}
	return content, nil
}
