// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	"ctlplne.dev/cratectl/internal/management"
)

// runConfiguration reads a tenant's configuration as a manifest, compares the
// tenant with one, or makes the approved changes (ADR 0265).
func runConfiguration(args []string, command string, out io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	configuration := f.String("config", "", "private client JSON of a tenant administrator")
	timeout := f.Duration("timeout", 10*time.Minute, "time for the whole command, at most 24h")
	var tenant, file, approval, reason string
	var strict bool
	if command == "configuration-read" {
		f.StringVar(&tenant, "tenant", "", "the tenant that you expect")
	} else {
		f.StringVar(&file, "manifest", "", "manifest JSON")
	}
	switch command {
	case "configuration-plan":
		f.BoolVar(&strict, "fail-on-changes", false, "fail when the tenant differs from the manifest")
	case "configuration-apply":
		f.StringVar(&approval, "approve", "", "approval_sha256 of the plan that you reviewed")
		f.StringVar(&reason, "reason", "Applied from a manifest", "reason that the history of settings keeps")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *configuration == "" || *timeout < time.Second || *timeout > 24*time.Hour {
		return errors.New("supply config and a timeout up to 24h")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	c, err := management.OpenConfiguration(*configuration)
	if err != nil {
		return err
	}
	defer c.Close()
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if command == "configuration-read" {
		if !management.ValidRepositoryName(tenant) {
			return errors.New("name the tenant that you expect")
		}
		manifest, inactive, err := c.Read(ctx, tenant)
		if err != nil {
			return err
		}
		for _, repository := range inactive {
			fmt.Fprintln(os.Stderr, "left out:", repository)
		}
		return encoder.Encode(manifest)
	}
	raw, err := configfile.ReadBytes(file, management.MaxManifestBytes+1, false)
	if err != nil {
		return err
	}
	manifest, err := management.ParseManifest(raw)
	if err != nil {
		return err
	}
	if command == "configuration-plan" {
		plan, err := c.Plan(ctx, manifest)
		if err != nil {
			return err
		}
		if err := encoder.Encode(plan); err != nil {
			return err
		}
		if strict && len(plan.Changes)+len(plan.Conflicts) > 0 {
			return errors.New("the tenant differs from the manifest")
		}
		return nil
	}
	if !repositoryPlanDigest.MatchString(approval) {
		return errors.New("supply approve, the approval_sha256 of a plan that you reviewed")
	}
	plan, err := c.Apply(ctx, manifest, approval, reason)
	if plan == nil {
		return err
	}
	if err != nil {
		return errors.Join(encoder.Encode(plan), err)
	}
	// What was applied must now be what the manifest says.
	left, err := c.Plan(ctx, manifest)
	if err != nil {
		return err
	}
	if err := encoder.Encode(map[string]any{"applied": len(plan.Changes), "remaining": left.Changes, "conflicts": left.Conflicts, "unlisted": left.Unlisted}); err != nil {
		return err
	}
	if len(left.Changes) > 0 {
		return errors.New("the tenant still differs from the manifest")
	}
	return nil
}
