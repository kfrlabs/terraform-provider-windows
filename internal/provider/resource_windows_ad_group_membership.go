// Package provider contains the Terraform resource implementation for
// windows_ad_group_membership.
//
// Spec alignment: windows_ad_group_membership spec v1 (issue #535,
// foundation #531 windows_ad_group, ADR-0015 AD execution model,
// ADR-0012 partial-failure contract, ADR-0009 twin data source).
//
// SKELETON (schema-architect step): the full schema is declared and
// Configure is wired; Create/Read/Update/Delete/ImportState are stubs
// that report "not implemented". The provider-coder step fills in the
// CRUD handlers against winclient.ADGroupMembershipClient.
//
// Design notes carried from the spec for the implementation step:
//   - This resource owns the COMPLETE list of direct members of one
//     AD group authoritatively (Add-ADGroupMember /
//     Remove-ADGroupMember); the group object itself is never touched.
//   - The Terraform ID is the group's objectGUID (unbraced lowercase),
//     stable across group rename/move. `group` is ForceNew
//     (RequiresReplace) so pointing the resource at another group
//     replaces the resource (never deletes the old group's members);
//     changing only the form/spelling denoting the same objectGUID
//     must NOT force replacement — ModifyPlan (stubbed below) folds
//     such planned values back to the prior-state value, mirroring the
//     windows_ad_group managed_by/path F19 folding, with identity
//     resolution delegated to the winclient.
//   - Identity equivalence is by objectGUID: the configured string
//     (DN, GUID, SID or sAMAccountName) is preserved in state when it
//     resolves to the same object AD reports, so a second plan is
//     empty for every identity form.
//   - Primary-group membership never appears in the member attribute
//     and is neither shown nor removed here.
package provider

import (
	"context"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                = (*windowsADGroupMembershipResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsADGroupMembershipResource)(nil)
	_ resource.ResourceWithImportState = (*windowsADGroupMembershipResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsADGroupMembershipResource)(nil)
)

// NewWindowsADGroupMembershipResource is the constructor registered in
// provider.go.
func NewWindowsADGroupMembershipResource() resource.Resource {
	return &windowsADGroupMembershipResource{}
}

// windowsADGroupMembershipResource is the TPF resource type for
// windows_ad_group_membership.
type windowsADGroupMembershipResource struct {
	client winclient.ADGroupMembershipClient
}

// adGroupMembershipDefaultTimeout is the fallback per-operation
// timeout when the user does not provide a `timeouts {}` block. Every
// AD call pays a cold PowerShell 5.1 start plus module import
// (ADR-0015), and membership reconciliation may resolve and add or
// remove many members, so operations are bounded by this default
// (windows_ad_group precedent) instead of blocking forever.
const adGroupMembershipDefaultTimeout = 10 * time.Minute

// adGroupMembershipTimeoutsOpts declares which per-operation timeouts
// the resource exposes (windows_ad_group precedent).
var adGroupMembershipTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// ---------------------------------------------------------------------------
// windowsADGroupMembershipModel — Terraform state / plan model
// ---------------------------------------------------------------------------

// windowsADGroupMembershipModel is the Terraform state/plan model for
// windows_ad_group_membership. Field tags match the snake_case
// attribute names in the schema.
type windowsADGroupMembershipModel struct {
	ID       types.String   `tfsdk:"id"`
	Group    types.String   `tfsdk:"group"`
	Members  types.Set      `tfsdk:"members"`
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsADGroupMembershipResource) Metadata(
	_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_ad_group_membership"
}

// Schema returns the complete TPF schema for the
// windows_ad_group_membership resource.
func (r *windowsADGroupMembershipResource) Schema(
	ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the complete list of direct members of one Active Directory group " +
			"authoritatively (`Add-ADGroupMember` / `Remove-ADGroupMember`) via SSH and Windows " +
			"PowerShell 5.1 through the RSAT ActiveDirectory module (ADR-0015), leaving the group " +
			"object itself untouched.\n\n" +
			"The Terraform resource ID is the managed group's **objectGUID** (unbraced lowercase), " +
			"stable across group rename/move. `group` forces replacement: pointing the resource at " +
			"another group replaces the resource (it never deletes the old group's members), while " +
			"changing only the form/spelling denoting the same group object does not force " +
			"replacement. `members` is the authoritative member list: out-of-band members are " +
			"removed on the next apply, and this resource must not be declared twice for the same " +
			"group.\n\n" +
			"Creating the resource for a group that already has members fails with a typed error " +
			"carrying a `terraform import` hint and persists no state, so pre-existing members are " +
			"never silently adopted or destroyed without a reviewed plan. Destroying the resource " +
			"removes all currently observed direct members, leaving the group empty; the group " +
			"object, its SID and its other attributes are untouched.\n\n" +
			"**Partial failures:** if an add/remove batch partially applies or a readback fails, " +
			"the observed member list is persisted with the error (resource tainted), and the next " +
			"apply re-diffs to convergence (ADR-0012).\n\n" +
			"~> **Privileged-group lockout hazard:** managing groups such as Domain Admins can cut " +
			"off access — including the provider service account itself — if the apply removes its " +
			"own membership or the last admin. Adds run before removes, but keep the service account " +
			"in the configured set for privileged groups. A user's primary-group membership never " +
			"appears in the member attribute, so it is neither shown nor removed here.",

		Attributes: map[string]schema.Attribute{
			// ---- Identity ----
			"group": schema.StringAttribute{
				Required:    true,
				Description: "Identity of the managed AD group (-Identity on every cmdlet): distinguished name, objectGUID (braced or unbraced), SID or sAMAccountName, e.g. windows_ad_group.app_admins.id. Get-ADGroup -Identity resolves all four forms in a single lookup (windows_ad_group Import precedent). ForceNew: pointing the resource at another group replaces the resource (never deletes the old group's members). Changing only the form/spelling denoting the same objectGUID must not force replacement: planned values denoting the prior GUID fold back to the prior-state value, and the configured form is preserved in state across refresh.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"members": schema.SetAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Authoritative set (unordered) of direct member identities (-Members): users, groups, computers and service accounts, each as DN, objectGUID (braced or unbraced), SID or sAMAccountName, e.g. windows_ad_user.jdoe.id or windows_ad_group.ops.id. May be empty: an empty set means the group must have no direct members. Identity equivalence is by objectGUID: the configured string is kept in state when it resolves to the same object AD reports, so a second plan is empty for every identity form. WARNING: out-of-band members are removed on the next apply, and this resource must not be declared twice for the same group. Managing privileged groups (e.g. Domain Admins) can lock out access, including the provider service account itself, if the apply removes its own membership or the last admin — adds run before removes, but keep the service account in the configured set for privileged groups. Primary-group membership never appears in the member attribute and is neither shown nor removed here.",
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
			},

			// ---- Computed ----
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform ID: the managed group's objectGUID as an unbraced lowercase GUID string. Stable across group rename/move.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// adGroupMembershipDefaultTimeout so a stalled AD operation
			// surfaces a timeout diagnostic instead of blocking
			// Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, adGroupMembershipTimeoutsOpts),
		},
	}
}

// Configure extracts the *winclient.Client from provider data and
// constructs a winclient.ADGroupMembershipClient.
func (r *windowsADGroupMembershipResource) Configure(
	_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse,
) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewWindowsADGroupMembershipClient(c)
}

// ---------------------------------------------------------------------------
// ModifyPlan — group identity-form folding (STUB)
// ---------------------------------------------------------------------------

// ModifyPlan folds a planned `group` value that denotes the same
// group object as prior state (different form or spelling of the same
// objectGUID/DN) back to the prior-state value, so the RequiresReplace
// plan modifier does not force replacement for an identity-form-only
// change (spec: equivalent_identity_forms_no_perpetual_diff, for the
// group attribute).
//
// STUB: the provider-coder step implements the folding (GUID/DN
// string-local equality plus winclient identity resolution for
// SID/sAMAccountName forms), mirroring the windows_ad_group ModifyPlan
// folding precedent.
func (r *windowsADGroupMembershipResource) ModifyPlan(
	_ context.Context, _ resource.ModifyPlanRequest, _ *resource.ModifyPlanResponse,
) {
	// Not implemented yet (skeleton).
}

// ---------------------------------------------------------------------------
// Create / Read / Update / Delete / ImportState (STUBS)
// ---------------------------------------------------------------------------

// Create adds the configured members to the managed group after the
// spec preflight (group resolution, empty-group check, member
// resolution). Not implemented yet (skeleton).
func (r *windowsADGroupMembershipResource) Create(
	_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse,
) {
	resp.Diagnostics.AddError("Not implemented",
		"windows_ad_group_membership Create is not yet implemented.")
}

// Read refreshes state from the group member attribute; a gone group
// removes the resource from state. Not implemented yet (skeleton).
func (r *windowsADGroupMembershipResource) Read(
	_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse,
) {
	resp.Diagnostics.AddError("Not implemented",
		"windows_ad_group_membership Read is not yet implemented.")
}

// Update reconciles the member list authoritatively (add missing,
// then remove extras) and re-reads. Not implemented yet (skeleton).
func (r *windowsADGroupMembershipResource) Update(
	_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	resp.Diagnostics.AddError("Not implemented",
		"windows_ad_group_membership Update is not yet implemented.")
}

// Delete removes all currently observed direct members, leaving the
// group empty. Not implemented yet (skeleton).
func (r *windowsADGroupMembershipResource) Delete(
	_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	resp.Diagnostics.AddError("Not implemented",
		"windows_ad_group_membership Delete is not yet implemented.")
}

// ImportState imports an existing group's membership by objectGUID
// (braced or unbraced), distinguished name, SID or sAMAccountName.
// Not implemented yet (skeleton).
func (r *windowsADGroupMembershipResource) ImportState(
	_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse,
) {
	resp.Diagnostics.AddError("Not implemented",
		"windows_ad_group_membership ImportState is not yet implemented.")
}
