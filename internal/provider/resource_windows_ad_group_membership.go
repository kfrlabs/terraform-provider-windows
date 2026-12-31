// Package provider contains the Terraform resource implementation for
// windows_ad_group_membership.
//
// Spec alignment: windows_ad_group_membership spec v1 (issue #535,
// foundation #531 windows_ad_group, ADR-0015 AD execution model,
// ADR-0009 twin data source, ADR-0012 partial-failure contract).
//
// Design notes (mirroring windows_ad_group):
//   - This resource owns the COMPLETE list of direct members of one
//     AD group authoritatively (Add-ADGroupMember /
//     Remove-ADGroupMember); the group object itself is never touched.
//   - The Terraform ID is the group's objectGUID (unbraced lowercase),
//     stable across group rename/move. `group` is ForceNew
//     (RequiresReplace) so pointing the resource at another group
//     replaces the resource (the destroy half empties the previous
//     group's members, exactly like a destroy; the group object
//     itself is untouched); changing only the form/spelling denoting
//     the same objectGUID
//     must NOT force replacement — ModifyPlan folds such planned
//     values back to the prior-state value (GUID/DN string-local
//     equality plus winclient identity resolution for SID/
//     sAMAccountName forms).
//   - Identity equivalence is by objectGUID: the winclient resolves
//     each configured member (DN/GUID via Get-ADObject -Identity,
//     SID/sAMAccountName via an escaped -LDAPFilter) and preserves
//     the configured string in state when it denotes an observed
//     member, so a second plan is empty for every identity form.
//     Across refresh the provider preserves prior configured forms
//     (group and members) via winclient ResolveIdentity,
//     best-effort. A successful apply's state therefore carries the
//     planned forms verbatim.
//   - Primary-group membership never appears in the member attribute
//     and is neither shown nor removed here.
package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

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
			"another group replaces the resource, and the destroy half of the replacement empties " +
			"the previous group's members exactly like a destroy (the group object itself is " +
			"untouched), while changing only the form/spelling denoting the same group object " +
			"does not force replacement. `members` is the authoritative member list: out-of-band " +
			"members are removed on the next apply, and this resource must not be declared twice " +
			"for the same group.\n\n" +
			"Creating the resource for a group that already has members fails with a typed " +
			"`group_not_empty` error carrying a `terraform import` hint and persists no state, " +
			"so pre-existing members are never silently adopted or destroyed without a reviewed " +
			"plan. Destroying the resource removes all currently observed direct members, leaving " +
			"the group empty; the group object, its SID and its other attributes are untouched. " +
			"Members that cannot be resolved on the pinned domain controller (foreign security " +
			"principals, deleted-object DNs) are kept verbatim as DN strings and compared by " +
			"canonical DN; GUID/SID/sAMAccountName equivalence is not guaranteed for such " +
			"principals. Time-limited memberships (`-MemberTimeToLive`) are not modelled: they " +
			"appear as ordinary members (an unconfigured TTL membership is removed like any " +
			"other out-of-band member) and expire on their own.\n\n" +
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
				Description: "Identity of the managed AD group (-Identity on every cmdlet): distinguished name, objectGUID (braced or unbraced), SID or sAMAccountName, e.g. windows_ad_group.app_admins.id. Get-ADGroup -Identity resolves all four forms in a single lookup (windows_ad_group Import precedent). ForceNew: pointing the resource at another group replaces the resource, and the replacement's destroy empties the previous group's members exactly like a destroy (the group object itself is untouched). Changing only the form/spelling denoting the same objectGUID must not force replacement: planned values denoting the prior GUID fold back to the prior-state value, and the configured form is preserved in state across refresh.",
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
				Description: "Authoritative set (unordered) of direct member identities (-Members): users, groups, computers and service accounts, each as DN, objectGUID (braced or unbraced), SID or sAMAccountName, e.g. windows_ad_user.jdoe.id or windows_ad_group.ops.id. May be empty: an empty set means the group must have no direct members. Identity equivalence is by objectGUID: the configured string is kept in state when it resolves to the same object AD reports, so a second plan is empty for every identity form. Listing the same object in several forms is de-duplicated by objectGUID before Add, and every configured string is preserved in state. Members that cannot be resolved on the pinned domain controller (foreign security principals, deleted-object DNs) are kept verbatim as DN strings and compared by canonical DN; GUID/SID/sAMAccountName equivalence is not guaranteed for such principals. WARNING: out-of-band members are removed on the next apply, and this resource must not be declared twice for the same group. Managing privileged groups (e.g. Domain Admins) can lock out access, including the provider service account itself, if the apply removes its own membership or the last admin — adds run before removes, but keep the service account in the configured set for privileged groups. Primary-group membership never appears in the member attribute and is neither shown nor removed here.",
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
// ModifyPlan — group identity-form folding
// ---------------------------------------------------------------------------

// ModifyPlan folds a planned `group` value that denotes the same
// group object as prior state (different form or spelling of the same
// objectGUID/DN) back to the prior-state value, so the RequiresReplace
// plan modifier does not force replacement for an identity-form-only
// change (spec: equivalent_identity_forms_no_perpetual_diff, for the
// group attribute). Equality is decided string-locally first (GUID
// normalisation, DN-canonical equality, sAMAccountName
// case-insensitivity) and then by winclient resolution: the planned
// identity resolves to an objectGUID equal to the prior state's ID
// (or to the prior group value when that value is itself a DN/GUID),
// which proves both forms denote the managed group. A resolution
// failure never folds and never errors the plan — the replacement
// apply surfaces the real failure typed.
func (r *windowsADGroupMembershipResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}
	if req.State.Raw.IsNull() {
		return // create: nothing to fold
	}

	var plan, prior windowsADGroupMembershipModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.Group.IsNull() || plan.Group.IsUnknown() || prior.Group.IsNull() || prior.Group.IsUnknown() {
		return
	}
	planned := plan.Group.ValueString()
	priorGroup := prior.Group.ValueString()
	if planned == "" || priorGroup == "" || planned == priorGroup {
		return
	}
	if adGroupMembershipGroupFormsEqual(ctx, r.client, planned, priorGroup, prior.ID.ValueString()) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("group"), prior.Group)...)
	}
}

// adGroupMembershipGroupFormsEqual reports whether planned denotes
// the same AD group object as the prior-state group value (whose
// canonical identity is priorID, the objectGUID terraform id).
func adGroupMembershipGroupFormsEqual(ctx context.Context, client winclient.ADGroupMembershipClient, planned, priorGroup, priorID string) bool {
	// GUID forms: normalised equality, or equality with the prior id.
	if pg, ok := adGroupMembershipGUIDValue(planned); ok {
		if pr, ok := adGroupMembershipGUIDValue(priorGroup); ok && pg == pr {
			return true
		}
		if pi, ok := adGroupMembershipGUIDValue(priorID); ok && pg == pi {
			return true
		}
	}
	// DN spellings denoting the same DN.
	if winclient.ADUserDNSEqual(planned, priorGroup) {
		return true
	}
	// sAMAccountName forms differing only by case (both sides plain
	// non-DN, non-GUID, non-SID strings).
	if adGroupMembershipIsPlainSAM(planned) && adGroupMembershipIsPlainSAM(priorGroup) &&
		strings.EqualFold(planned, priorGroup) {
		return true
	}
	// Resolution: SID/sAM/DN/GUID against the prior GUID id, or a
	// resolved DN canonically equal to a prior DN-form value.
	if client == nil {
		return false
	}
	resolved, err := client.ResolveIdentity(ctx, planned)
	if err != nil {
		return false
	}
	if resolved.ObjectGUID != "" {
		if pi, ok := adGroupMembershipGUIDValue(adGroupMembershipNormalizeGUID(resolved.ObjectGUID)); ok {
			if pid, ok := adGroupMembershipGUIDValue(priorID); ok && pi == pid {
				return true
			}
			if pr, ok := adGroupMembershipGUIDValue(priorGroup); ok && pi == pr {
				return true
			}
		}
	}
	if resolved.DistinguishedName != "" && adGroupMembershipIsDN(priorGroup) &&
		winclient.ADUserDNSEqual(resolved.DistinguishedName, priorGroup) {
		return true
	}
	return false
}

// adGroupMembershipGUIDValue returns the unbraced lowercase form of
// s when s is a GUID (braced or bare), and whether it was one.
func adGroupMembershipGUIDValue(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		t = t[1 : len(t)-1]
	}
	if len(t) != 36 {
		return "", false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return "", false
			}
		}
	}
	return strings.ToLower(t), true
}

// adGroupMembershipNormalizeGUID returns the unbraced lowercase form
// of a GUID identity, or the trimmed input unchanged for non-GUIDs.
func adGroupMembershipNormalizeGUID(s string) string {
	if v, ok := adGroupMembershipGUIDValue(s); ok {
		return v
	}
	return strings.TrimSpace(s)
}

// adGroupMembershipIsDN reports whether s parses as a DN.
func adGroupMembershipIsDN(s string) bool {
	_, ok := winclient.CanonicalADUserDN(strings.TrimSpace(s))
	return ok
}

// adGroupMembershipIsPlainSAM reports whether s is a bare
// sAMAccountName-shaped string (not a DN, GUID or SID) — the only
// form compared case-insensitively without resolution.
func adGroupMembershipIsPlainSAM(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || adGroupMembershipIsDN(t) {
		return false
	}
	if _, ok := adGroupMembershipGUIDValue(t); ok {
		return false
	}
	return !strings.HasPrefix(strings.ToUpper(t), "S-1-")
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create adds the configured members to the managed group after the
// winclient preflight (group resolution, empty-group check, member
// resolution). A group_not_empty failure persists no state and
// carries a terraform import hint. Partial failures persist the
// observed state (ADR-0012).
func (r *windowsADGroupMembershipResource) Create(
	ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse,
) {
	var plan windowsADGroupMembershipModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, adGroupMembershipDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	members, mdiags := adGroupMembershipMembersFromModel(ctx, plan)
	resp.Diagnostics.Append(mdiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "windows_ad_group_membership Create", map[string]interface{}{
		"group":        plan.Group.ValueString(),
		"member_count": len(members),
	})

	input := winclient.ADGroupMembershipInput{
		Group:   plan.Group.ValueString(),
		Members: members,
	}

	st, err := r.client.Create(ctx, input)
	if err != nil {
		if st != nil {
			// Partial failure (ADR-0012): persist the observed
			// membership so the next apply reconciles in place.
			next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADGroupMembershipDiag(&resp.Diagnostics, "Create windows_ad_group_membership failed", err)
		return
	}

	next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes state from the group member attribute; a gone group
// removes the resource from state. Prior configured identity forms
// (group and each member) are preserved when they still denote the
// observed objects, so the refresh never creates a perpetual diff
// for DN/GUID/SID/sAMAccountName configurations; timeouts are
// preserved from prior state (AD cannot return them).
func (r *windowsADGroupMembershipResource) Read(
	ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse,
) {
	var state windowsADGroupMembershipModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, adGroupMembershipDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group_membership Read", map[string]interface{}{"id": id})

	st, err := r.client.Read(ctx, id)
	if err != nil {
		addADGroupMembershipDiag(&resp.Diagnostics, "Read windows_ad_group_membership failed", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	priorMembers, mdiags := adGroupMembershipMembersFromModel(ctx, state)
	resp.Diagnostics.Append(mdiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
	adGroupMembershipPreserveGroupForm(ctx, r.client, state.Group, &next)
	adGroupMembershipPreserveMemberForms(ctx, r.client, priorMembers, st.Members, &next, &resp.Diagnostics)
	next.Timeouts = state.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update reconciles the member list authoritatively (add missing,
// then remove extras) and re-reads. On partial failure the observed
// state is persisted (ADR-0012) so the retry reconciles; on a
// pre-mutation failure no state is set and prior state is kept.
func (r *windowsADGroupMembershipResource) Update(
	ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	var plan, prior windowsADGroupMembershipModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, adGroupMembershipDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	planMembers, mdiags := adGroupMembershipMembersFromModel(ctx, plan)
	resp.Diagnostics.Append(mdiags...)
	priorMembers, mdiags2 := adGroupMembershipMembersFromModel(ctx, prior)
	resp.Diagnostics.Append(mdiags2...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := prior.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group_membership Update", map[string]interface{}{
		"id":            id,
		"prior_group":   prior.Group.ValueString(),
		"plan_group":    plan.Group.ValueString(),
		"plan_members":  len(planMembers),
		"prior_members": len(priorMembers),
	})

	input := winclient.ADGroupMembershipInput{
		Group:   plan.Group.ValueString(),
		Members: planMembers,
	}
	priorState := &winclient.ADGroupMembershipState{
		ID:      prior.ID.ValueString(),
		Group:   prior.Group.ValueString(),
		Members: priorMembers,
	}

	st, err := r.client.Update(ctx, id, priorState, input)
	if err != nil {
		if st != nil {
			next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADGroupMembershipDiag(&resp.Diagnostics, "Update windows_ad_group_membership failed", err)
		return
	}

	next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes all currently observed direct members of the group,
// leaving the group empty; the group object itself is untouched.
// not_found is treated as success (already gone).
//
// Note on replacement: `group` is ForceNew, and a TPF DeleteRequest
// carries no plan/config, so the delete half of a group-change
// replacement is indistinguishable from a destroy here and empties
// the old group exactly like a destroy (spec operations.delete).
// The schema descriptions state this replacement behaviour.
func (r *windowsADGroupMembershipResource) Delete(
	ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	var state windowsADGroupMembershipModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, adGroupMembershipDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group_membership Delete", map[string]interface{}{
		"id":    id,
		"group": state.Group.ValueString(),
	})

	if err := r.client.Delete(ctx, id); err != nil {
		if winclient.IsADGroupMembershipError(err, winclient.ADGroupMembershipErrorNotFound) {
			return // already gone
		}
		addADGroupMembershipDiag(&resp.Diagnostics, "Delete windows_ad_group_membership failed", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState imports an existing group's membership by objectGUID
// (braced or unbraced), distinguished name, SID or sAMAccountName —
// a single Get-ADGroup -Identity lookup resolves all these forms.
// The state id is the group objectGUID and members are the observed
// member DNs; a missing group is a typed not_found import error.
func (r *windowsADGroupMembershipResource) ImportState(
	ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse,
) {
	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	identity := strings.TrimSpace(req.ID)
	if identity == "" {
		resp.Diagnostics.AddError("Import failed: empty identity",
			"Provide the objectGUID, distinguished name (DN), sAMAccountName or SID of the windows_ad_group_membership group to import.")
		return
	}

	st, err := r.client.Import(ctx, identity)
	if err != nil {
		addADGroupMembershipDiag(&resp.Diagnostics,
			fmt.Sprintf("Cannot import windows_ad_group_membership %q", identity), err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: group not found",
			fmt.Sprintf("No Active Directory group found with identity %q.", identity),
		)
		return
	}

	next := adGroupMembershipModelFromState(ctx, st, &resp.Diagnostics)
	if next.Group.ValueString() == "" {
		next.Group = types.StringValue(adGroupMembershipNormalizeGUID(identity))
	}
	next.Timeouts = adGroupMembershipNullTimeouts()
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// adGroupMembershipNullTimeouts returns a null timeouts value
// carrying the schema's attribute types (import starts from no prior
// state; the zero timeouts.Value wraps an object with no attribute
// types, which the framework rejects on State.Set —
// windows_ad_group precedent).
func adGroupMembershipNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if adGroupMembershipTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if adGroupMembershipTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if adGroupMembershipTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if adGroupMembershipTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// adGroupMembershipMembersFromModel extracts the members set as
// strings. A null set reads as empty; an unknown set surfaces the
// ElementsAs diagnostic.
func adGroupMembershipMembersFromModel(ctx context.Context, m windowsADGroupMembershipModel) ([]string, diag.Diagnostics) {
	if m.Members.IsNull() {
		return []string{}, nil
	}
	var out []string
	diags := m.Members.ElementsAs(ctx, &out, false)
	if out == nil {
		out = []string{}
	}
	return out, diags
}

// adGroupMembershipModelFromState converts observed winclient state
// into the Terraform model. Timeouts is intentionally left unset —
// callers preserve or set it per operation (AD cannot return it).
// Members always becomes a known (possibly empty) set, never null,
// so an empty authoritative list round-trips as `members = []`.
func adGroupMembershipModelFromState(ctx context.Context, st *winclient.ADGroupMembershipState, diags *diag.Diagnostics) windowsADGroupMembershipModel {
	members := st.Members
	if members == nil {
		members = []string{}
	}
	setVal, sdiags := types.SetValueFrom(ctx, types.StringType, members)
	diags.Append(sdiags...)
	if sdiags.HasError() {
		setVal, _ = types.SetValue(types.StringType, []attr.Value{})
	}
	group := st.Group
	if strings.TrimSpace(group) == "" {
		group = st.ID
	}
	return windowsADGroupMembershipModel{
		ID:      types.StringValue(st.ID),
		Group:   types.StringValue(group),
		Members: setVal,
	}
}

// adGroupMembershipPreserveGroupForm preserves the prior configured
// group form in the model built from a bare read when that form
// still denotes the managed group (its objectGUID equals the state
// id, or it is DN/GUID-equal to the observed group value). Without
// this step a refresh would clobber a DN/SID/sAMAccountName state
// value back to the bare GUID and every later plan would show a
// perpetual diff (windows_ad_group managed_by precedent). Best
// effort: a failed resolution keeps the observed value so genuine
// drift still surfaces.
func adGroupMembershipPreserveGroupForm(ctx context.Context, client winclient.ADGroupMembershipClient, priorGroup types.String, m *windowsADGroupMembershipModel) {
	if client == nil || priorGroup.IsNull() || priorGroup.IsUnknown() {
		return
	}
	want := priorGroup.ValueString()
	if want == "" || want == m.Group.ValueString() {
		return
	}
	if adGroupMembershipGroupFormsEqual(ctx, client, want, m.Group.ValueString(), m.ID.ValueString()) {
		m.Group = priorGroup
	}
}

// adGroupMembershipPreserveMemberForms rewrites the observed member
// DNs in the model built from a bare read to the prior configured
// forms that still denote them: prior members canonically DN-equal
// to an observed DN are kept verbatim (no remote call); the rest
// (GUID/SID/sAMAccountName forms) are resolved via the winclient
// and kept when the resolved DN denotes an observed member.
// Duplicate forms of one object are all kept. Observed members
// matched by no prior form stay verbatim DNs (drift). Best effort:
// a failed resolution keeps the observed DN.
func adGroupMembershipPreserveMemberForms(ctx context.Context, client winclient.ADGroupMembershipClient, priorMembers, observed []string, m *windowsADGroupMembershipModel, diags *diag.Diagnostics) {
	claimed := make([]bool, len(observed))
	result := make([]string, 0, len(observed)+len(priorMembers))
	var deferred []string
	for _, p := range priorMembers {
		found := -1
		for i, obs := range observed {
			if winclient.ADUserDNSEqual(p, obs) {
				found = i
				break
			}
		}
		if found >= 0 {
			result = append(result, p)
			claimed[found] = true
		} else {
			deferred = append(deferred, p)
		}
	}
	if client != nil {
		for _, p := range deferred {
			resolved, err := client.ResolveIdentity(ctx, p)
			if err != nil || resolved.DistinguishedName == "" {
				continue
			}
			for i, obs := range observed {
				if winclient.ADUserDNSEqual(resolved.DistinguishedName, obs) {
					result = append(result, p)
					claimed[i] = true
					break
				}
			}
		}
	}
	for i, obs := range observed {
		if !claimed[i] {
			result = append(result, obs)
		}
	}
	setVal, sdiags := types.SetValueFrom(ctx, types.StringType, result)
	diags.Append(sdiags...)
	if !sdiags.HasError() {
		m.Members = setVal
	}
}

// addADGroupMembershipDiag converts a winclient AD group membership
// error into a TPF diagnostic (kind, message, context map, cause —
// never secrets). A group_not_empty failure additionally carries a
// terraform import hint so the operator adopts the existing members
// through a reviewed plan instead of fighting a create loop.
func addADGroupMembershipDiag(diags *diag.Diagnostics, summary string, err error) {
	var ame *winclient.ADGroupMembershipError
	if errors.As(err, &ame) {
		detail := ame.Message
		if len(ame.Context) > 0 {
			keys := make([]string, 0, len(ame.Context))
			for k := range ame.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			detail += "\n\nContext:"
			for _, k := range keys {
				detail += fmt.Sprintf("\n  %s = %s", k, ame.Context[k])
			}
		}
		if ame.Cause != nil {
			detail += "\n\nCause: " + ame.Cause.Error()
		}
		if ame.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", ame.Kind)
		}
		if ame.Kind == string(winclient.ADGroupMembershipErrorGroupNotEmpty) {
			detail += "\n\nHint: the group already has members in Active Directory, so nothing was added, removed or persisted. " +
				"Bring the existing membership under management with `terraform import windows_ad_group_membership.<name> <objectGUID|DN|SID|sAMAccountName>`, " +
				"review the planned changes, then apply; or empty the group out-of-band and apply again."
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
