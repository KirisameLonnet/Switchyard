package main

import (
	"strings"
	"testing"
	"time"
)

func TestValidateRuleSourceRefreshRejectsUnapprovedOriginAndDuplicates(t *testing.T) {
	base := serveRuleSourceRefreshTarget{TenantID: "tenant-a", LibraryID: "library-a", SourceID: "chnroutes",
		URL: "https://assets.example.net/chnroutes.txt", IntervalSeconds: 3600, Mode: "auto"}
	hosts := []string{"assets.example.net"}
	targets, err := validateRuleSourceRefresh([]serveRuleSourceRefreshTarget{base}, hosts)
	if err != nil || len(targets) != 1 || targets[0].DropPercent != 50 || targets[0].Interval != time.Hour {
		t.Fatalf("valid target: %+v %v", targets, err)
	}
	for name, mutate := range map[string]func(*serveRuleSourceRefreshTarget){
		"unapproved origin": func(target *serveRuleSourceRefreshTarget) { target.URL = "https://other.example.net/chnroutes.txt" },
		"insecure origin":   func(target *serveRuleSourceRefreshTarget) { target.URL = "http://assets.example.net/chnroutes.txt" },
		"missing schedule":  func(target *serveRuleSourceRefreshTarget) { target.IntervalSeconds = 0 },
		"unknown mode":      func(target *serveRuleSourceRefreshTarget) { target.Mode = "always" },
		"drop out of range": func(target *serveRuleSourceRefreshTarget) { target.DropPercent = 101 },
		"credential URL":    func(target *serveRuleSourceRefreshTarget) { target.URL = "https://user:secret@assets.example.net/list" },
	} {
		target := base
		mutate(&target)
		if _, err := validateRuleSourceRefresh([]serveRuleSourceRefreshTarget{target}, hosts); err == nil {
			t.Fatalf("%s target accepted", name)
		}
	}
	if _, err := validateRuleSourceRefresh([]serveRuleSourceRefreshTarget{base, base}, hosts); err == nil {
		t.Fatal("duplicate target accepted")
	}
	if _, err := validateRuleSourceRefresh([]serveRuleSourceRefreshTarget{base}, nil); err == nil {
		t.Fatal("target without approved origins accepted")
	}
}

func TestServiceActorAcceptsOperatorIdentityAndRejectsControlCharacters(t *testing.T) {
	for _, valid := range []string{"rule-source-refresh", "mtls:v1:abc"} {
		if !validServiceActor(valid) {
			t.Fatalf("rejected %q", valid)
		}
	}
	for _, invalid := range []string{"", " leading", "trailing ", "line\nbreak", strings.Repeat("a", 257)} {
		if validServiceActor(invalid) {
			t.Fatalf("accepted %q", invalid)
		}
	}
}
