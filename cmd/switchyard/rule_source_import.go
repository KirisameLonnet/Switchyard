package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type ruleSourceImportConfig struct {
	TenantID string                  `json:"tenantId"`
	Version  string                  `json:"version"`
	Root     string                  `json:"root"`
	Sources  []localRuleSourceImport `json:"sources"`
}

type localRuleSourceImport struct {
	SourceID        string `json:"sourceId"`
	GroupID         string `json:"groupId"`
	Format          string `json:"format"`
	UpstreamVersion string `json:"upstreamVersion"`
	UpstreamDigest  string `json:"upstreamSha256"`
	File            string `json:"file"`
	MaximumBytes    int64  `json:"maximumBytes"`
	Signer          string `json:"signer,omitempty"`
	Signature       string `json:"signature,omitempty"`
}

type importedRuleGroup struct {
	TenantID string                  `json:"tenantId"`
	ID       string                  `json:"id"`
	Members  []importedRuleGroupItem `json:"members"`
}

type importedRuleGroupItem struct {
	ID     string `json:"id"`
	Prefix string `json:"prefix"`
}

func runImportRuleSources(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard import-rule-sources --config PRIVATE_FILE")
	flags := flag.NewFlagSet("import-rule-sources", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configPath singleArgument
	flags.Var(&configPath, "config", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configPath.set {
		return usage
	}
	var config ruleSourceImportConfig
	if readAuthorizeInput(configPath.value, &config, 64<<10) != nil || !filepath.IsAbs(config.Root) ||
		!validArgument(config.TenantID) || !validArgument(config.Version) || len(config.Sources) == 0 || len(config.Sources) > compiler.MaxIPRuleSources {
		return errors.New("invalid private rule-source import configuration")
	}
	root, err := os.OpenRoot(config.Root)
	if err != nil {
		return errors.New("cannot open the authorized rule-source directory")
	}
	defer root.Close()
	importedAt := time.Now().UTC().Format(time.RFC3339)
	set := domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: config.TenantID}
	for _, input := range config.Sources {
		raw, err := readRuleSourceFile(root, input)
		if err != nil {
			return err
		}
		source, err := compiler.NormalizeIPRuleSource(config.TenantID, domain.IPRuleSourceVersion{
			SourceID: input.SourceID, GroupID: input.GroupID, Format: input.Format, UpstreamVersion: input.UpstreamVersion,
			UpstreamDigest: input.UpstreamDigest, ImportedAt: importedAt, Signer: input.Signer, Signature: input.Signature,
		}, raw)
		clear(raw)
		if err != nil {
			return err
		}
		set.Sources = append(set.Sources, source)
	}
	slices.SortFunc(set.Sources, func(a, b domain.IPRuleSourceVersion) int { return strings.Compare(a.SourceID, b.SourceID) })
	if !compiler.VerifyIPRuleSourceSnapshot(config.TenantID, set) {
		return errors.New("rule-source snapshot contains conflicting groups or exceeds its budget")
	}
	content, err := json.Marshal(set)
	if err != nil {
		return errors.New("cannot encode normalized rule sources")
	}
	groups := make([]importedRuleGroup, 0, len(set.Sources))
	for _, source := range set.Sources {
		group := importedRuleGroup{TenantID: config.TenantID, ID: source.GroupID}
		for _, prefix := range source.Prefixes {
			value := prefix.String()
			group.Members = append(group.Members, importedRuleGroupItem{ID: value, Prefix: value})
		}
		groups = append(groups, group)
	}
	digest := sha256.Sum256(content)
	return json.NewEncoder(out).Encode(struct {
		Snapshot      domain.Snapshot     `json:"snapshot"`
		AddressGroups []importedRuleGroup `json:"addressGroups"`
	}{domain.Snapshot{Kind: domain.SnapshotSources, Version: config.Version, Digest: hex.EncodeToString(digest[:]), Content: content}, groups})
}

func readRuleSourceFile(root *os.Root, source localRuleSourceImport) ([]byte, error) {
	if !filepath.IsLocal(source.File) || filepath.Clean(source.File) != source.File || source.MaximumBytes <= 0 ||
		source.MaximumBytes > compiler.MaxIPRuleSourceBytes {
		return nil, errors.New("invalid rule-source path or size limit")
	}
	file, err := openLocalRuleSource(root, source.File)
	if err != nil {
		return nil, errors.New("cannot open a file within the authorized rule-source directory")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > source.MaximumBytes {
		return nil, errors.New("rule source must be a regular file within its size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(file, source.MaximumBytes+1))
	if err != nil || int64(len(raw)) > source.MaximumBytes {
		clear(raw)
		return nil, errors.New("cannot read rule source within its size limit")
	}
	return raw, nil
}
