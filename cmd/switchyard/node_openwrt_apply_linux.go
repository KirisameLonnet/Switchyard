//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func runNodeOpenWrtApply(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, managementFile, keyFile, routedLeaseFile singleArgument
	var policy bool
	flags.Var(&configFile, "config", "")
	flags.Var(&managementFile, "management", "")
	flags.Var(&keyFile, "sign-key", "")
	flags.Var(&routedLeaseFile, "routed-lease", "")
	flags.BoolVar(&policy, "policy", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !managementFile.set || policy && routedLeaseFile.set {
		return errors.New("usage: switchyard node-openwrt-apply --config FILE --management FILE [--routed-lease FILE] [--sign-key FILE]")
	}
	if os.Geteuid() != 0 {
		return agent.ErrOpenWrtOperation
	}
	var management openwrt.ManagementPath
	if readAuthorizeInput(managementFile.value, &management, 128<<10) != nil {
		return openwrt.ErrManagementPath
	}
	process, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(process, 2*time.Minute)
	defer cancel()
	reader, closeAuthority, err := openNodeOpenWrtAssignment(ctx, configFile.value)
	if err != nil {
		return err
	}
	defer closeAuthority()
	var key ed25519.PrivateKey
	if keyFile.set {
		key, err = readRoutedSigningKey(ctx, reader.authority, reader.config.Scope, keyFile.value)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	var permit domain.InitialBlockPermit
	if policy {
		if key == nil {
			return errors.New("policy installation requires --sign-key")
		}
		result, err := agent.ApplyOpenWrtPolicy(ctx, management, func(ctx context.Context) (agent.OpenWrtPolicyAssignment, error) {
			authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
			if err != nil {
				return agent.OpenWrtPolicyAssignment{}, err
			}
			p, c, err := reader.readPolicy(ctx)
			permit = p
			return agent.OpenWrtPolicyAssignment{AuthorityID: authority, AuthorityGeneration: generation, Permit: p, Plan: c}, err
		})
		if err != nil {
			return err
		}
		authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
		if err != nil {
			return err
		}
		signed, err := signOpenWrtPolicyInstallation(authority, generation, permit, result, key)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(signed)
	}
	if routedLeaseFile.set {
		var lease openwrt.RoutedLease
		if readAuthorizeInput(routedLeaseFile.value, &lease, 32<<10) != nil {
			return openwrt.ErrRoutedLease
		}
		result, err := agent.ApplyOpenWrtRouted(ctx, management, lease, func(ctx context.Context) (agent.OpenWrtRoutedAssignment, error) {
			authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
			if err != nil {
				return agent.OpenWrtRoutedAssignment{}, err
			}
			row, err := reader.readRouted(ctx)
			permit = row.Permit
			return agent.OpenWrtRoutedAssignment{AuthorityID: authority, AuthorityGeneration: generation, Permit: row.Permit, Plan: row.Artifact.Plan, Predecessor: row.Predecessor}, err
		})
		if err != nil {
			return err
		}
		if key != nil {
			authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
			if err != nil {
				return err
			}
			signed, err := domain.SignOpenWrtRoutedInstallation(domain.OpenWrtRoutedInstallation{
				SchemaVersion: domain.OpenWrtRoutedReceiptVersion, AuthorityID: authority, AuthorityGeneration: generation, Permit: permit,
				ForwardDigest: result.Rules.ForwardDigest, ClassifierDigest: result.Rules.ClassifierDigest, DefinitionsDigest: result.Rules.DefinitionsDigest,
				ForwardJumpDigest: result.Rules.ForwardJumpDigest, ClassifierJumpDigest: result.Rules.ClassifierJumpDigest,
				RoutingDigest: result.RoutingDigest, ReplyDigest: result.ReplyDigest, ManagementDigest: result.ManagementDigest,
			}, key)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(signed)
		}
		return json.NewEncoder(out).Encode(result)
	}
	result, err := agent.ApplyOpenWrtBlock(ctx, management, func(ctx context.Context) (agent.OpenWrtBlockAssignment, error) {
		authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
		if err != nil {
			return agent.OpenWrtBlockAssignment{}, err
		}
		row, err := reader.read(ctx)
		permit = row.Permit
		return agent.OpenWrtBlockAssignment{AuthorityID: authority, AuthorityGeneration: generation, Permit: row.Permit, Plan: row.Artifact.Plan.Program, Predecessor: row.Predecessor}, err
	})
	if err != nil {
		return err
	}
	if key != nil {
		authority, generation, err := reader.authority.ActiveReceiptAuthority(ctx)
		if err != nil {
			return err
		}
		signed, err := domain.SignOpenWrtBlockInstallation(domain.OpenWrtBlockInstallation{
			SchemaVersion: domain.OpenWrtBlockReceiptVersion, AuthorityID: authority, AuthorityGeneration: generation, Permit: permit,
			ActiveChainDigest: result.ActiveChainDigest, DefinitionsDigest: result.DefinitionsDigest, ManagementDigest: result.ManagementDigest,
		}, key)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(signed)
	}
	return json.NewEncoder(out).Encode(result)
}

func signOpenWrtPolicyInstallation(authority string, generation uint64, permit domain.InitialBlockPermit, result agent.OpenWrtRoutedResult, key ed25519.PrivateKey) (domain.SignedOpenWrtRoutedInstallation, error) {
	return domain.SignOpenWrtRoutedInstallation(domain.OpenWrtRoutedInstallation{
		SchemaVersion: domain.OpenWrtPolicyReceiptVersion, AuthorityID: authority, AuthorityGeneration: generation, Permit: permit,
		ForwardDigest: result.Rules.ForwardDigest, ClassifierDigest: result.Rules.ClassifierDigest, DefinitionsDigest: result.Rules.DefinitionsDigest,
		ForwardJumpDigest: result.Rules.ForwardJumpDigest, ClassifierJumpDigest: result.Rules.ClassifierJumpDigest,
		RoutingDigest: result.RoutingDigest, ReplyDigest: result.ReplyDigest, ManagementDigest: result.ManagementDigest,
	}, key)
}

func runNodeOpenWrtWatch(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: switchyard node-openwrt-watch")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return agent.WatchOpenWrtFW4(ctx, func(event string) { fmt.Fprintln(out, event) })
}
