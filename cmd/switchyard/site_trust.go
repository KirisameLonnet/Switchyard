package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"time"

	"switchyard/internal/domain"
)

type siteTrustConfig struct {
	SiteID   string        `json:"siteId"`
	Intent   serveETCD     `json:"etcd"`
	Recovery serveRecovery `json:"recoveryAuthority"`
}

type repeatedArgument []string

func (r *repeatedArgument) String() string     { return strings.Join(*r, ",") }
func (r *repeatedArgument) Set(v string) error { *r = append(*r, v); return nil }

// runSiteTrust manages the replicated trust records between the two sites.
// The two sites are one trust domain: a record written here replicates to the
// peer, and a compromised site could already replicate arbitrary intent.
//
//	switchyard site-trust --config FILE put --site ID --authority ID [--key KEY]... [--revoke]
//	switchyard site-trust --config FILE list
func runSiteTrust(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard site-trust --config FILE {put --site ID --authority ID [--key KEY]... [--revoke] | list}")
	flags := flag.NewFlagSet("site-trust", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || !configFile.set || flags.NArg() == 0 {
		return usage
	}
	action, rest := flags.Arg(0), flags.Args()[1:]
	var site, authority singleArgument
	var keys repeatedArgument
	revoke := false
	sub := flag.NewFlagSet("site-trust "+action, flag.ContinueOnError)
	sub.SetOutput(io.Discard)
	if action == "put" {
		sub.Var(&site, "site", "")
		sub.Var(&authority, "authority", "")
		sub.Var(&keys, "key", "")
		sub.BoolVar(&revoke, "revoke", false, "")
	}
	if (action != "put" && action != "list") || sub.Parse(rest) != nil || sub.NArg() != 0 || action == "put" && (!site.set || !authority.set) {
		return usage
	}
	var config siteTrustConfig
	if err := readAuthorizeInput(configFile.value, &config, 128<<10); err != nil || config.SiteID == "" || config.Intent.Root == "" {
		return errors.New("invalid site trust configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if action == "list" {
		records, err := store.ListSiteTrust(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(records)
	}
	slices.Sort(keys)
	trust := domain.SiteTrust{Version: domain.SiteTrustVersion, SiteID: site.value, AuthorityID: authority.value,
		AuthorityPublicKeys: slices.Compact(keys), Revoked: revoke}
	return store.PutSiteTrust(ctx, config.SiteID, trust)
}
