package main

import (
	"path/filepath"
	"testing"
)

func TestNativeServeConfigTemplatesParse(t *testing.T) {
	for name, component := range map[string]serveComponent{
		"serve.json":             componentAll,
		"serve-api.json":         componentAPI,
		"serve-compiler.json":    componentCompiler,
		"serve-coordinator.json": componentCoordinator,
	} {
		path := filepath.Join("..", "..", "deploy", "native", "etc", "switchyard", name)
		if _, err := readServeComponentConfig(path, component); err != nil {
			t.Fatalf("%s for %s: %v", name, component, err)
		}
	}
}

// The two-site samples must keep parsing, and each site must name the other as
// its peer, so a rename of a field cannot silently break a deployment.
func TestTwoSiteServeSamplesParse(t *testing.T) {
	sites := map[string]string{}
	for _, name := range []string{"serve-site-a.json", "serve-site-b.json"} {
		path := filepath.Join("..", "..", "deploy", "two-site", name)
		c, err := readServeComponentConfig(path, componentAll)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.SiteReplication == nil || c.AccountReplication == nil || len(c.ETCD.Endpoints) != 1 {
			t.Fatalf("%s lacks site replication, account replication or a single local etcd endpoint", name)
		}
		if len(c.AccountReplication.Peers) != len(c.AccountReplication.Subscriptions) {
			t.Fatalf("%s: every subscription needs a row comparison peer", name)
		}
		sites[c.SiteReplication.SiteID] = c.SiteReplication.Peer.SiteID
	}
	if len(sites) != 2 {
		t.Fatalf("the two samples must be different sites: %v", sites)
	}
	for site, peer := range sites {
		if sites[peer] != site {
			t.Fatalf("%s names %s as peer, which does not name it back", site, peer)
		}
	}
}

func TestOpenWrtSingleSiteServeTemplateParses(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "openwrt", "examples", "serve-single-site.json")
	c, err := readServeComponentConfig(path, componentAll)
	if err != nil {
		t.Fatalf("serve-single-site.json: %v", err)
	}
	if c.SiteReplication != nil || c.AccountReplication != nil || c.Compiler != nil {
		t.Fatal("single-site template must omit replication and remote compiler endpoints")
	}
	if len(c.ETCD.Endpoints) != 1 || c.NodeEnrollment == nil || c.NodeEnrollment.InventoryEndpoint != "REPLACE_NODE_REACHABLE_ADDRESS:8448" {
		t.Fatalf("unexpected single-site OpenWrt endpoints: %+v %+v", c.ETCD.Endpoints, c.NodeEnrollment)
	}
}
