//go:build linux

package openwrt

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"time"

	"switchyard/internal/platform/shadowmode"
)

//go:embed native/fw4_registration_draft.uc
var fw4RegistrationDraftScript string

var ErrFW4RegistrationDraft = errors.New("OpenWrt private native UCI draft could not be verified")

func checkFW4RegistrationDraft(ctx context.Context, prepared FW4Registration) error {
	if os.Geteuid() != 0 || !prepared.valid() {
		return ErrFW4RegistrationDraft
	}
	type declaration struct {
		Name   string            `json:"name"`
		Values map[string]string `json:"values"`
	}
	var sections [2]declaration
	for i, include := range prepared.Includes {
		values := map[string]string{"type": "nftables", "position": include.Position, "path": include.Path}
		if include.Chain != "" {
			values["chain"] = include.Chain
		}
		sections[i] = declaration{Name: include.Section, Values: values}
	}
	input, err := json.Marshal(sections)
	if err != nil {
		return ErrFW4RegistrationDraft
	}
	// Keep the short-lived native session ID in the subprocess memory. Its
	// limited lifetime also discards the isolated delta after interruption.
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := shadowmode.Write(); err != nil {
		return errors.Join(ErrFW4RegistrationDraft, err)
	}
	cmd := exec.CommandContext(check, "/usr/bin/ucode", "-S", "-e", fw4RegistrationDraftScript)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	output := new(boundedObservation)
	cmd.Stdout = output
	if err := cmd.Run(); err != nil {
		return errors.Join(ErrFW4RegistrationDraft, check.Err())
	}
	digest, err := fw4RegistrationFirewallDigest(output.Bytes(), prepared.Includes, true)
	if err != nil || digest != prepared.Before.FirewallModelDigest {
		return errors.Join(ErrFW4RegistrationDraft, err)
	}
	return nil
}
