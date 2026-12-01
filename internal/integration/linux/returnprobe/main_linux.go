//go:build linux

// returnprobe checks a compiled PrepareReturn projection against an isolated
// native namespace. It never changes routes or grants an execution permit.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 8 {
		return errors.New("usage: returnprobe projection tenant node namespace plan-hash parent-network-namespace consumer|provider ready|return|scope")
	}
	actual, err := os.Readlink("/proc/self/ns/net")
	if err != nil || args[5] == "" || actual == args[5] || os.Geteuid() != 0 {
		return errors.New("a private native network namespace is required")
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		return err
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	scope := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: args[2], NamespaceID: args[3]}, Platform: compiler.RoutePlatformLinux}
	artifact, _, err := compiler.VerifyStagedRouteNodeArtifact(raw, args[1], scope, domain.PrepareReturn, args[4])
	if err != nil || artifact.Linux == nil || artifact.Linux.Return == nil {
		return fmt.Errorf("compiled scoped return proof is unavailable: %w", err)
	}
	switch args[6] {
	case "provider":
		if len(artifact.Linux.Return.Transit) != 2 {
			return errors.New("fixture must contain two compiled transit return entries")
		}
		families := map[bool]bool{}
		for _, path := range artifact.Linux.Return.Transit {
			families[path.Packet.Source.Is4()] = true
		}
		if len(families) != 2 {
			return errors.New("fixture must prove both native transit address families")
		}
	case "consumer":
		if len(artifact.Linux.Return.Gateways) != 2 || len(artifact.Linux.Program.Routes) != 2 {
			return errors.New("fixture must contain two compiled routed return entries")
		}
	default:
		return errors.New("unknown native return role")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	digest, err := linuxroute.InspectReturnProgram(ctx, artifact.Linux.Program, *artifact.Linux.Return, uint64(ns.Dev), ns.Ino)
	switch args[7] {
	case "ready":
		if err != nil || len(digest) != 64 {
			return fmt.Errorf("native return proof failed: %w", err)
		}
		again, err := linuxroute.InspectReturnProgram(ctx, artifact.Linux.Program, *artifact.Linux.Return, uint64(ns.Dev), ns.Ino)
		if err != nil || again != digest {
			return fmt.Errorf("unchanged native return proof was unstable: %w", err)
		}
		fmt.Printf("%s/%s compiled PrepareReturn verified: %s\n", args[2], args[3], digest)
	case "return", "scope":
		want := linuxroute.ErrReturnPath
		if args[7] == "scope" {
			want = linuxroute.ErrScope
		}
		if !errors.Is(err, want) || digest != "" {
			return fmt.Errorf("native fault produced unexpected proof %q or error: %w", digest, err)
		}
		fmt.Printf("%s/%s compiled PrepareReturn rejected native %s fault\n", args[2], args[3], args[7])
	default:
		return errors.New("unknown native return expectation")
	}
	return nil
}
