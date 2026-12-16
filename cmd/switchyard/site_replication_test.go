package main

import "testing"

func TestValidateSiteReplication(t *testing.T) {
	good := func() *serveSiteReplication {
		return &serveSiteReplication{SiteID: "site-a", Listen: "127.0.0.1:0", PeerCAPEM: "pem",
			Peer: serveSitePeer{SiteID: "site-b", Address: "10.20.0.2:9443", ServerName: "site-b.example"}}
	}
	if err := validateSiteReplication(nil); err != nil {
		t.Fatalf("single-site deployment: %v", err)
	}
	if err := validateSiteReplication(good()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*serveSiteReplication){
		"same site":        func(c *serveSiteReplication) { c.Peer.SiteID = c.SiteID },
		"empty site":       func(c *serveSiteReplication) { c.SiteID = "" },
		"slash in site":    func(c *serveSiteReplication) { c.SiteID = "a/b" },
		"no listen":        func(c *serveSiteReplication) { c.Listen = "" },
		"no peer address":  func(c *serveSiteReplication) { c.Peer.Address = "" },
		"no server name":   func(c *serveSiteReplication) { c.Peer.ServerName = "" },
		"no peer CA":       func(c *serveSiteReplication) { c.PeerCAPEM = "" },
		"cert without key": func(c *serveSiteReplication) { c.CertFile = "x" },
		"huge period":      func(c *serveSiteReplication) { c.ReconcileSeconds = 100000 },
	} {
		c := good()
		mutate(c)
		if validateSiteReplication(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (serveConfig{}).siteID() != "" {
		t.Fatal("site id without configuration")
	}
}
