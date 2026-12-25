// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/management"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*tenantConfiguration)(nil)
	_ resource.ResourceWithConfigure   = (*tenantConfiguration)(nil)
	_ resource.ResourceWithImportState = (*tenantConfiguration)(nil)
	_ resource.ResourceWithModifyPlan  = (*tenantConfiguration)(nil)
)

// tenantConfiguration keeps a tenant as its manifest says. The plan shows each
// change, and applying it makes exactly those, or none if the tenant has changed:
// Terraform plans again before it applies, and refuses a plan with other values than
// those that it saved. The provider compares once more before it writes.
type tenantConfiguration struct {
	providerSettings
}

type tenantState struct {
	ID        types.String `tfsdk:"id"`
	Authority types.String `tfsdk:"authority"`
	Tenant    types.String `tfsdk:"tenant"`
	Manifest  types.String `tfsdk:"manifest"`
	InSync    types.Bool   `tfsdk:"in_sync"`
	Changes   types.List   `tfsdk:"changes"`
	Unlisted  types.List   `tfsdk:"unlisted"`
	Approval  types.String `tfsdk:"approval_sha256"`
}

func (*tenantConfiguration) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant_configuration"
}

func (*tenantConfiguration) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Keep a tenant's repositories, access, policies, templates, release stages, webhooks, queues and identity settings as a manifest says. What the manifest does not name is left alone.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, Description: "The tenant.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"authority": schema.StringAttribute{Required: true, Description: "Exact configured registry authority, including the HTTPS scheme and any explicit port.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"tenant": schema.StringAttribute{Required: true, Description: "Tenant of the expected current administrator.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"manifest": schema.StringAttribute{Required: true, Description: "The manifest as JSON, version 2, for example from file() or jsonencode()."},
			"in_sync":  schema.BoolAttribute{Computed: true, Description: "Whether the tenant matched the manifest when it was last read."},
			"changes": schema.ListAttribute{Computed: true, ElementType: types.StringType,
				Description: "In a plan, each change from what the tenant is to what the manifest says. Empty when they match."},
			"unlisted": schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "What the tenant has and the manifest does not name."},
			"approval_sha256": schema.StringAttribute{Computed: true,
				Description: "Digest of exactly the planned changes. Applying the plan makes these or none."},
		},
	}
}

func (r *tenantConfiguration) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	config, ok := req.ProviderData.(providerSettings)
	if !ok {
		resp.Diagnostics.AddError("Invalid provider configuration", "The cratectl provider did not supply a private client configuration path.")
		return
	}
	r.providerSettings = config
}

func (r *tenantConfiguration) open(state tenantState) (*management.Configuration, *management.Manifest, error) {
	manifest, err := management.ParseManifest([]byte(state.Manifest.ValueString()))
	if err != nil {
		return nil, nil, err
	}
	if manifest.Tenant != state.Tenant.ValueString() {
		return nil, nil, errors.New("the manifest is that of another tenant")
	}
	c, err := management.OpenConfiguration(r.configPath)
	if err != nil {
		return nil, nil, err
	}
	if c.Authority() != state.Authority.ValueString() {
		c.Close()
		return nil, nil, errors.New("the client configuration authority differs from the bound registry authority")
	}
	return c, manifest, nil
}

// observe compares the tenant with the manifest and describes the difference.
func (r *tenantConfiguration) observe(ctx context.Context, state *tenantState) error {
	c, manifest, err := r.open(*state)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	plan, err := c.Plan(ctx, manifest)
	if err != nil {
		return err
	}
	if len(plan.Conflicts) > 0 {
		return errors.New("the manifest cannot be applied: " + strings.Join(plan.Conflicts, "; "))
	}
	return state.describe(ctx, plan)
}

func (s *tenantState) describe(ctx context.Context, plan *management.Plan) error {
	changes := []string{}
	s.InSync = types.BoolValue(len(plan.Changes) == 0)
	for _, change := range plan.Changes {
		before, e1 := json.Marshal(change.Before)
		after, e2 := json.Marshal(change.After)
		if err := errors.Join(e1, e2); err != nil {
			return err
		}
		changes = append(changes, fmt.Sprintf("%s: %s -> %s", change.Path, before, after))
	}
	var d1, d2 diag.Diagnostics
	s.Changes, d1 = types.ListValueFrom(ctx, types.StringType, changes)
	s.Unlisted, d2 = types.ListValueFrom(ctx, types.StringType, plan.Unlisted)
	s.Approval = types.StringValue(plan.ApprovalSHA256)
	s.ID = types.StringValue(plan.Tenant)
	if d1.HasError() || d2.HasError() {
		return errors.New("the changes cannot be shown")
	}
	return nil
}

func (r *tenantConfiguration) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		resp.Diagnostics.AddWarning("The tenant keeps its configuration", "Destroying this resource only ends its management. Nothing in cratectl is removed.")
		return
	}
	var planned tenantState
	resp.Diagnostics.Append(req.Plan.Get(ctx, &planned)...)
	if resp.Diagnostics.HasError() || planned.Authority.IsUnknown() || planned.Tenant.IsUnknown() || planned.Manifest.IsUnknown() {
		return
	}
	if err := r.observe(ctx, &planned); err != nil {
		resp.Diagnostics.AddError("Unable to plan the tenant's configuration", err.Error())
		return
	}
	// Once these changes are made.
	planned.InSync = types.BoolValue(true)
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &planned)...)
}

// apply makes the planned changes. The state keeps them until the next refresh.
func (r *tenantConfiguration) apply(ctx context.Context, planned tenantState, diagnostics *diag.Diagnostics) bool {
	if planned.Approval.IsUnknown() {
		diagnostics.AddError("The configuration was not known when it was planned", "Plan again, so that you can review the changes before they are made.")
		return false
	}
	c, manifest, err := r.open(planned)
	if err != nil {
		diagnostics.AddError("Unable to apply the tenant's configuration", err.Error())
		return false
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	plan, err := c.Apply(ctx, manifest, planned.Approval.ValueString(), "Applied by Terraform or OpenTofu")
	if err == nil && plan.ApprovalSHA256 != planned.Approval.ValueString() {
		err = management.ErrUnapproved
	}
	if err != nil {
		diagnostics.AddError("The tenant's configuration was not applied as planned", err.Error())
		return false
	}
	return true
}

func (r *tenantConfiguration) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var planned tenantState
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &planned)...); !resp.Diagnostics.HasError() && r.apply(ctx, planned, &resp.Diagnostics) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &planned)...)
	}
}

func (r *tenantConfiguration) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var planned tenantState
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &planned)...); !resp.Diagnostics.HasError() && r.apply(ctx, planned, &resp.Diagnostics) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &planned)...)
	}
}

func (r *tenantConfiguration) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var saved tenantState
	resp.Diagnostics.Append(req.State.Get(ctx, &saved)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, &saved); err != nil {
		resp.Diagnostics.AddError("Unable to read the tenant's configuration", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &saved)...)
}

// refresh notes whether the tenant still matches. What has to change belongs to a
// plan: if the state had it already, the plan would show nothing.
func (r *tenantConfiguration) refresh(ctx context.Context, saved *tenantState) error {
	if err := r.observe(ctx, saved); err != nil {
		return err
	}
	saved.Changes, saved.Approval = types.ListValueMust(types.StringType, []attr.Value{}), types.StringValue("")
	return nil
}

func (*tenantConfiguration) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

// ImportState takes a tenant as it is. Its manifest is then in the state, for the
// operator to copy.
func (r *tenantConfiguration) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	c, err := management.OpenConfiguration(r.configPath)
	if err != nil {
		resp.Diagnostics.AddError("Unable to open the client configuration", err.Error())
		return
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	manifest, inactive, err := c.Read(ctx, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Unable to import the tenant's configuration", err.Error())
		return
	}
	for _, repository := range inactive {
		resp.Diagnostics.AddWarning("A repository was left out", repository)
	}
	raw, err := json.Marshal(manifest)
	saved := tenantState{Tenant: types.StringValue(req.ID), Authority: types.StringValue(c.Authority()), Manifest: types.StringValue(string(raw))}
	if err == nil {
		err = r.refresh(ctx, &saved)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to import the tenant's configuration", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &saved)...)
}
