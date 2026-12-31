// Package provider contains the Terraform resource implementation for
// windows_ad_group.
//
// Spec alignment: windows_ad_group spec v1 (issue #533, foundation
// #531, ADR-0015, ADR-0012).
//
// Design notes (frozen decisions for #533):
//   - The Terraform resource ID is the objectGUID (unbraced lowercase),
//     stable across rename/move; `sid` never changes on update.
//   - Nothing is ForceNew anywhere: name changes rename in place, path
//     changes move in place, scope/category/sam changes apply in place
//     via Set-ADGroup. A refused scope conversion returns a clear typed
//     error — replacing the group would change its SID.
//   - display_name is NON-clearable (mirrors windows_ad_user): omitted
//     leaves the AD value unchanged. sam_account_name, path and
//     category are likewise non-clearable pointer attributes.
//   - Clearable plain strings are description, home_page and
//     managed_by (Optional+Computed with a static "" default, cleared
//     via Set-ADGroup -Clear <ldapDisplayName>).
//   - managed_by accepts a DN, objectGUID, SID or sAMAccountName. The
//     winclient resolves the configured identity on create (before
//     New-ADGroup) and in its update diff, ignoring the diff when it
//     denotes the observed manager object; resolution is split by
//     form (DN/objectGUID via Get-ADObject -Identity,
//     SID/sAMAccountName via an escaped Get-ADObject -LDAPFilter —
//     Get-ADObject -Identity rejects SID/sAMAccountName strings on
//     the RSAT module, live-proven run 2612301832). The provider
//     preserves the configured form across refresh via
//     ResolveManagedBy, and DN spellings via
//     adGroupEchoPreferredDNSpelling.
//   - Group membership is out of scope (future #535).
//   - path is a plain DN string that may reference the
//     windows_ad_organizational_unit resource (#532, delivered in
//     #727); examples reference its distinguished_name.
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                = (*windowsADGroupResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsADGroupResource)(nil)
	_ resource.ResourceWithImportState = (*windowsADGroupResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsADGroupResource)(nil)
)

// NewWindowsADGroupResource is the constructor registered in provider.go.
func NewWindowsADGroupResource() resource.Resource {
	return &windowsADGroupResource{}
}

// windowsADGroupResource is the TPF resource type for windows_ad_group.
type windowsADGroupResource struct {
	client winclient.ADGroupClient
}

// adGroupDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Every AD call pays a
// cold PowerShell 5.1 start plus module import (ADR-0015), so group
// operations are bounded by this default instead of blocking forever.
const adGroupDefaultTimeout = 10 * time.Minute

// adGroupTimeoutsOpts declares which per-operation timeouts the
// resource exposes (windows_ad_user precedent).
var adGroupTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// ---------------------------------------------------------------------------
// windowsADGroupModel — Terraform state / plan model
// ---------------------------------------------------------------------------

// windowsADGroupModel is the Terraform state/plan model for
// windows_ad_group. Field tags match the snake_case attribute names in
// the schema.
type windowsADGroupModel struct {
	ID                types.String   `tfsdk:"id"`
	Name              types.String   `tfsdk:"name"`
	Scope             types.String   `tfsdk:"scope"`
	Category          types.String   `tfsdk:"category"`
	SamAccountName    types.String   `tfsdk:"sam_account_name"`
	Path              types.String   `tfsdk:"path"`
	Description       types.String   `tfsdk:"description"`
	DisplayName       types.String   `tfsdk:"display_name"`
	HomePage          types.String   `tfsdk:"home_page"`
	ManagedBy         types.String   `tfsdk:"managed_by"`
	DistinguishedName types.String   `tfsdk:"distinguished_name"`
	SID               types.String   `tfsdk:"sid"`
	Timeouts          timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsADGroupResource) Metadata(
	_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_ad_group"
}

// Schema returns the complete TPF schema for the windows_ad_group resource.
func (r *windowsADGroupResource) Schema(
	ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an Active Directory group object (`New-ADGroup` / `Get-ADGroup` / " +
			"`Set-ADGroup` / `Remove-ADGroup`) via SSH and Windows PowerShell 5.1 through the RSAT " +
			"ActiveDirectory module (ADR-0015). Group membership is not managed here.\n\n" +
			"The Terraform resource ID is the group **objectGUID** (unbraced lowercase), stable across " +
			"renames and moves. No attribute forces replacement: a `name` change renames in place, a " +
			"`path` change moves the object in place, and `scope`, `category`, `sam_account_name` and " +
			"every other change applies via `Set-ADGroup`. A scope conversion Active Directory refuses " +
			"(for example Global to DomainLocal on a group with nested members) fails with a typed error " +
			"and leaves the group untouched — it never replaces the group, which would change its SID.\n\n" +
			"**Partial failures:** if creation or update fails after Active Directory already applied part " +
			"of the change, the provider persists the observed state before reporting the error, so the " +
			"resource is marked tainted and fixing the cause and re-applying converges (ADR-0012). " +
			"Creating a group whose `sam_account_name` is already taken fails with an `already_exists` " +
			"error carrying a `terraform import` hint and persists no duplicate state.\n\n" +
			"~> **Clearing attributes:** setting `description`, `home_page` or `managed_by` to `\"\"` (or " +
			"omitting it, which defaults to `\"\"`) after a non-empty value clears it in Active Directory. " +
			"`display_name`, `sam_account_name`, `path` and `category` cannot be cleared: omitting them " +
			"leaves the existing Active Directory value unchanged. At create, an omitted `display_name` " +
			"is stored empty — Active Directory does not generate one.\n\n" +
			"**`managed_by`** accepts a distinguished name, objectGUID, SID or sAMAccountName identifying " +
			"the manager object. Active Directory stores the manager DN, so on create and update the configured form " +
			"is resolved to its DN before the diff is decided: a form denoting the already-recorded manager " +
			"is a no-op and the configured spelling is preserved in state, including across refresh.",

		Attributes: map[string]schema.Attribute{
			// ---- Identity ----
			"name": schema.StringAttribute{
				Required:    true,
				Description: "CN of the group (-Name). A change renames in place via Rename-ADObject -NewName. Max 64 chars; no leading/trailing space.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 64),
					stringvalidator.RegexMatches(
						adUserForbiddenCharsRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					adUserNameValidator{},
				},
			},
			"scope": schema.StringAttribute{
				Required:    true,
				Description: "Group scope (-GroupScope): DomainLocal, Global or Universal. Changed in place via Set-ADGroup; a conversion AD refuses returns a typed error and never replaces the group (replacement would change the SID).",
				Validators: []validator.String{
					stringvalidator.OneOf("DomainLocal", "Global", "Universal"),
				},
			},
			"category": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Group category (-GroupCategory): Security or Distribution. When omitted at create AD defaults to Security; Computed with no static default so the read value is recorded in state. Cannot be cleared: omitting it leaves the existing value unchanged.",
				Validators: []validator.String{
					stringvalidator.OneOf("Security", "Distribution"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sam_account_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Pre-Windows-2000 name (-SamAccountName), max 20 chars. When omitted at create AD generates one from the group name; Computed so the read value is recorded in state. Cannot be cleared: omitting it leaves the existing value unchanged. Changed in place via Set-ADGroup.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					stringvalidator.RegexMatches(
						adUserForbiddenCharsRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					adUserNameValidator{},
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"path": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Distinguished name of the container/OU holding the group (-Path; plain DN string, e.g. a windows_ad_organizational_unit distinguished_name or a literal DN). Derived on read as the parent DN of distinguished_name. A change moves in place via Move-ADObject -TargetPath; cannot be cleared. Either the escaped canonical spelling AD returns (e.g. \"OU=A \\#B,DC=example,DC=com\") or the equivalent unescaped spelling is accepted: spellings that denote the same DN are treated as equal (no move, no diff) and the configured spelling is preserved in state. The data source twin always surfaces the AD-canonical escaped spelling for this attribute, so the resource state spelling may differ textually from the data source for the same DN when configured unescaped.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"description": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Free-text description (-Description), static default \"\". Clear via -Clear description.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(1024),
				},
			},
			"display_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Display name (-DisplayName). When omitted it is stored empty in Active Directory at create (AD does not generate one), so set it explicitly if needed; Computed with no default so the read value is recorded in state. Cannot be cleared: omitting it leaves the existing value unchanged (mirrors windows_ad_user).",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.UTF8LengthAtMost(256),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"home_page": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Home page URL (-HomePage), static default \"\". Clear via -Clear wWWHomePage.",
			},
			"managed_by": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Manager of the group (-ManagedBy), static default \"\": a distinguished name, objectGUID, SID or sAMAccountName identifying the manager object. AD stores the manager DN; on create and update the configured form is resolved to its DN (split by form: DN/objectGUID via Get-ADObject -Identity, SID/sAMAccountName via an escaped Get-ADObject -LDAPFilter, because Get-ADObject -Identity rejects SID/sAMAccountName strings) and compared to the observed DN canonically, so a form denoting the same manager is a no-op and the configured spelling is preserved in state, including across refresh. Either the escaped canonical DN spelling AD returns or an equivalent unescaped spelling is accepted for DN forms. Clear via -Clear managedBy. The data source twin always surfaces the AD-canonical escaped DN for this attribute, so the resource state spelling/form may differ textually from the data source for the same manager when configured in a non-DN form or an unescaped DN spelling.",
			},

			// ---- Computed ----
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform ID: the objectGUID as an unbraced lowercase GUID string ([string]$group.ObjectGuid). Stable across rename/move (ADR-0015).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"distinguished_name": schema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the group object as returned by AD.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sid": schema.StringAttribute{
				Computed:    true,
				Description: "Security identifier (S-1-5-21-...) of the group object as returned by AD.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to adGroupDefaultTimeout
			// so a stalled AD operation surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, adGroupTimeoutsOpts),
		},
	}
}

// Configure extracts the *winclient.Client from provider data and
// constructs a winclient.ADGroupClient.
func (r *windowsADGroupResource) Configure(
	_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse,
) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewWindowsADGroupClient(c)
}

// ---------------------------------------------------------------------------
// ModifyPlan — distinguished_name unknown on rename/move + F19 fallback
// ---------------------------------------------------------------------------

// ModifyPlan handles the distinguished name on UPDATE: the attribute
// is Computed with UseStateForUnknown, so an unchanged update
// correctly plans the prior DN. A planned `path` change moves the
// object and a planned `name` change renames it (both in place,
// winclient Update), so the DN necessarily changes while the plan
// would otherwise carry the prior DN as a known value — Terraform
// core then rejects the successful post-move/rename read as an
// inconsistent result. When the planned path or name differs from
// prior state (unknown counts as differing — see
// adGroupStringChanged), ModifyPlan therefore marks
// distinguished_name unknown in the plan so the applied read is
// accepted. The sibling computed attributes need no such treatment:
// `id` (objectGUID) and `sid` are stable across move/rename, and
// `path` either carries the known new value that triggered the move
// or (rename only) keeps the same parent DN the read returns.
//
// F19: the path comparison is DN-canonical (adGroupDNPathChanged) —
// AD returns escaped DNs while configuration may spell the same DN
// unescaped, and a plan modifier rewriting a known configured value
// to the canonical form would be rejected by Terraform core as an
// invalid plan on create (windows_partition / windows_dns_client
// precedent). Instead, a spelling-only path/managed_by difference is
// folded back to the prior-state spelling here (core accepts a
// planned value matching prior state), the winclient move/Set diffs
// compare canonically (managed_by additionally resolves its identity
// form), and Create/Update/Read echo the planned or prior spelling
// into state when the observed DN is canonically equal
// (adGroupEchoPreferredDNSpelling).
func (r *windowsADGroupResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}
	if req.State.Raw.IsNull() {
		return // create: nothing to fold; DN is unknown by construction
	}

	var plan, prior windowsADGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if adGroupDNPathChanged(plan.Path, prior.Path) || adGroupStringChanged(plan.Name, prior.Name) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("distinguished_name"), types.StringUnknown())...)
	}
	// F19: a spelling-only DN difference (configured unescaped "#B"
	// vs prior escaped "\#B", or vice versa) denotes the same AD
	// object location/manager, so fold the planned value back to
	// the prior-state spelling. Terraform core accepts a planned
	// value that disagrees with configuration when it exactly
	// matches prior state (the windows_partition canonicalisation
	// precedent), which makes the plan empty for these attributes;
	// the winclient diffs and the apply-time spelling echo are the
	// second and third legs.
	if !plan.Path.IsNull() && !plan.Path.IsUnknown() &&
		!prior.Path.IsNull() && !prior.Path.IsUnknown() &&
		plan.Path.ValueString() != prior.Path.ValueString() &&
		winclient.ADUserDNSEqual(plan.Path.ValueString(), prior.Path.ValueString()) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("path"), prior.Path)...)
	}
	if !plan.ManagedBy.IsNull() && !plan.ManagedBy.IsUnknown() &&
		!prior.ManagedBy.IsNull() && !prior.ManagedBy.IsUnknown() &&
		plan.ManagedBy.ValueString() != prior.ManagedBy.ValueString() &&
		winclient.ADUserDNSEqual(plan.ManagedBy.ValueString(), prior.ManagedBy.ValueString()) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("managed_by"), prior.ManagedBy)...)
	}
}

// adGroupStringChanged reports whether a planned string differs from
// its prior-state value. An unknown planned value counts as changed:
// basetypes Equal is false for unknown != known, and an unknown
// path/name is reachable on update when it depends on a same-apply
// computed value from another resource — the value resolves at
// apply, the move/rename then happens, and the read DN would differ
// from the known planned DN (UseStateForUnknown), reproducing the
// inconsistent-result failure. Marking DN unknown is safe because
// DN is computed-only and not an Update input (unlike path, which is
// an input and is therefore never marked unknown here).
func adGroupStringChanged(planned, prior types.String) bool {
	return !planned.Equal(prior)
}

// adGroupDNPathChanged reports whether a planned path differs from
// its prior-state value as a distinguished name (F19). Null/unknown
// values defer to exact equality (unknown counts as changed, per
// adGroupStringChanged); known values compare canonically via
// winclient.ADUserDNSEqual, so a spelling-only difference (bare "#"
// vs escaped "\#", spaces after separators, attribute-name case)
// does not count as a move and therefore does not spuriously mark
// distinguished_name unknown.
func adGroupDNPathChanged(planned, prior types.String) bool {
	if planned.IsNull() || planned.IsUnknown() || prior.IsNull() || prior.IsUnknown() {
		return !planned.Equal(prior)
	}
	return !winclient.ADUserDNSEqual(planned.ValueString(), prior.ValueString())
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create creates the Active Directory group via the winclient
// (sAMAccountName preflight when configured, New-ADGroup -PassThru,
// re-read by GUID). An already_exists failure persists no state and
// carries a terraform import hint (ADR-0012 boundary: nothing new was
// created by this apply). Partial failures persist the observed
// state.
func (r *windowsADGroupResource) Create(
	ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse,
) {
	var plan windowsADGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, adGroupDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_ad_group Create", map[string]interface{}{
		"name":             plan.Name.ValueString(),
		"scope":            plan.Scope.ValueString(),
		"sam_account_name": plan.SamAccountName.ValueString(),
	})

	input := planToADGroupInput(plan)

	st, err := r.client.Create(ctx, input)
	if err != nil {
		if st != nil {
			// Partial failure (ADR-0012): persist the observed
			// group so the next apply reconciles in place.
			next := adGroupModelFromState(st)
			adGroupEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
			adGroupPreserveManagedByForm(ctx, r.client, plan.ManagedBy, &next)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADGroupDiag(&resp.Diagnostics, "Create windows_ad_group failed", err)
		return
	}

	next := adGroupModelFromState(st)
	adGroupEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
	adGroupPreserveManagedByForm(ctx, r.client, plan.ManagedBy, &next)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes state from Active Directory. A missing group
// removes the resource from state; timeouts are preserved from prior
// state (AD cannot return them).
func (r *windowsADGroupResource) Read(
	ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse,
) {
	var state windowsADGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, adGroupDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group Read", map[string]interface{}{
		"id":                 id,
		"sam_account_name":   state.SamAccountName.ValueString(),
		"distinguished_name": state.DistinguishedName.ValueString(),
	})

	st, err := r.client.Read(ctx, id)
	if err != nil {
		addADGroupDiag(&resp.Diagnostics, "Read windows_ad_group failed", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	next := adGroupModelFromState(st)
	// F19: keep the recorded spelling when the refreshed DN is
	// canonically the same DN, so a refresh never flips unescaped
	// state to the escaped form AD returns (perpetual diff).
	adGroupEchoPreferredDNSpelling(&next, state.Path, state.ManagedBy)
	// Keep a recorded non-DN managed_by form (SID/GUID/sAM) across
	// refresh when it still resolves to the observed manager DN.
	adGroupPreserveManagedByForm(ctx, r.client, state.ManagedBy, &next)
	next.Timeouts = state.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place changes (nothing is ForceNew). On partial
// failure the observed state is persisted (ADR-0012) so the retry
// reconciles.
func (r *windowsADGroupResource) Update(
	ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	var plan, prior windowsADGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, adGroupDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	id := prior.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group Update", map[string]interface{}{
		"id":                     id,
		"prior_sam_account_name": prior.SamAccountName.ValueString(),
		"plan_sam_account_name":  plan.SamAccountName.ValueString(),
		"prior_scope":            prior.Scope.ValueString(),
		"plan_scope":             plan.Scope.ValueString(),
	})

	input := planToADGroupInput(plan)
	priorState := adGroupStateFromModel(prior)

	st, err := r.client.Update(ctx, id, priorState, input)
	if err != nil {
		if st != nil {
			next := adGroupModelFromState(st)
			adGroupEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
			adGroupPreserveManagedByForm(ctx, r.client, plan.ManagedBy, &next)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADGroupDiag(&resp.Diagnostics, "Update windows_ad_group failed", err)
		return
	}

	next := adGroupModelFromState(st)
	adGroupEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
	adGroupPreserveManagedByForm(ctx, r.client, plan.ManagedBy, &next)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the Active Directory group by objectGUID.
// not_found is treated as success (already gone).
func (r *windowsADGroupResource) Delete(
	ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	var state windowsADGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, adGroupDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_group Delete", map[string]interface{}{"id": id})

	if err := r.client.Delete(ctx, id); err != nil {
		if winclient.IsADGroupError(err, winclient.ADGroupErrorNotFound) {
			return // already gone
		}
		addADGroupDiag(&resp.Diagnostics, "Delete windows_ad_group failed", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState imports an existing group by objectGUID (braced or
// unbraced), distinguished name, sAMAccountName or SID — a single
// Get-ADGroup -Identity lookup resolves all these forms. The state
// id is always the unbraced lowercase objectGUID.
func (r *windowsADGroupResource) ImportState(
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
			"Provide the objectGUID, distinguished name (DN), sAMAccountName or SID of the windows_ad_group to import.")
		return
	}

	st, err := r.client.Import(ctx, identity)
	if err != nil {
		addADGroupDiag(&resp.Diagnostics,
			fmt.Sprintf("Cannot import windows_ad_group %q", identity), err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: group not found",
			fmt.Sprintf("No Active Directory group found with identity %q.", identity),
		)
		return
	}

	next := adGroupModelFromState(st)
	next.Timeouts = adGroupNullTimeouts()
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// adGroupNullTimeouts returns a null timeouts value carrying the
// schema's attribute types (import starts from no prior state; the
// zero timeouts.Value wraps an object with no attribute types, which
// the framework rejects on State.Set — windows_ad_user precedent).
func adGroupNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if adGroupTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if adGroupTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if adGroupTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if adGroupTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// adGroupEchoPreferredDNSpelling preserves the preferred spelling
// of the DN-valued attributes (path, managed_by) in the model built
// from observed state when the observed DN is canonically equal to
// it (F19 mechanism B): AD returns DNs in escaped canonical form
// ("\#Hash") while the configuration may spell the same DN
// unescaped ("#Hash") — writing the observed spelling verbatim
// would make Terraform core reject the apply as an inconsistent
// result. Callers pass the planned value on Create/Update and the
// prior state value on Read, so neither a refresh nor an
// escaped<->unescaped configuration switch ever flips the recorded
// spelling without a genuine DN change. A null/unknown/empty
// preference, or a genuinely different observed DN, keeps the
// observed value so drift still surfaces. The winclient create and
// update paths extend this to non-DN managed_by forms
// (GUID/SID/sAMAccountName) by resolving the configured identity
// before deciding, and adGroupPreserveManagedByForm applies the
// same resolution on refresh.
func adGroupEchoPreferredDNSpelling(m *windowsADGroupModel, preferredPath, preferredManagedBy types.String) {
	if !preferredPath.IsNull() && !preferredPath.IsUnknown() && preferredPath.ValueString() != "" &&
		m.Path.ValueString() != "" &&
		winclient.ADUserDNSEqual(preferredPath.ValueString(), m.Path.ValueString()) {
		m.Path = preferredPath
	}
	if !preferredManagedBy.IsNull() && !preferredManagedBy.IsUnknown() && preferredManagedBy.ValueString() != "" &&
		m.ManagedBy.ValueString() != "" &&
		winclient.ADUserDNSEqual(preferredManagedBy.ValueString(), m.ManagedBy.ValueString()) {
		m.ManagedBy = preferredManagedBy
	}
}

// adGroupPreserveManagedByForm preserves a non-DN configured
// managed_by form (objectGUID, SID or sAMAccountName) in the model
// built from observed state when that form still resolves to the
// observed manager DN. AD always returns the manager DN, so without
// this step a refresh (prior state passed as preferred) would
// clobber a SID/GUID/sAM state value back to the DN and every later
// plan would show a perpetual diff; the same step on Create/Update
// covers winclient returns that carry the observed DN (for example
// an update that did not change managed_by). DN spellings are
// handled by adGroupEchoPreferredDNSpelling and skip resolution
// here (canonically equal, including exact). When resolution
// errors or resolves to a different DN, the observed DN is kept:
// a failed best-effort preservation must not mask the refresh or
// hide genuine drift behind an error — the next apply's own
// resolution surfaces any real failure.
func adGroupPreserveManagedByForm(ctx context.Context, client winclient.ADGroupClient, preferred types.String, m *windowsADGroupModel) {
	if preferred.IsNull() || preferred.IsUnknown() {
		return
	}
	want := preferred.ValueString()
	observed := m.ManagedBy.ValueString()
	if want == "" || observed == "" {
		return
	}
	if winclient.ADUserDNSEqual(want, observed) {
		return
	}
	resolved, err := client.ResolveManagedBy(ctx, want)
	if err != nil {
		return
	}
	if winclient.ADUserDNSEqual(resolved, observed) {
		m.ManagedBy = preferred
	}
}

// adGroupModelFromState converts observed winclient state into the
// Terraform model. Timeouts is intentionally left unset — callers
// preserve or set it per operation (AD cannot return it). Plain
// strings keep "" (the static-default clear value for the clearable
// attributes).
func adGroupModelFromState(st *winclient.ADGroupState) windowsADGroupModel {
	return windowsADGroupModel{
		ID:                types.StringValue(st.ID),
		Name:              types.StringValue(st.Name),
		Scope:             types.StringValue(st.Scope),
		Category:          types.StringValue(st.Category),
		SamAccountName:    types.StringValue(st.SamAccountName),
		Path:              types.StringValue(st.Path),
		Description:       types.StringValue(st.Description),
		DisplayName:       types.StringValue(st.DisplayName),
		HomePage:          types.StringValue(st.HomePage),
		ManagedBy:         types.StringValue(st.ManagedBy),
		DistinguishedName: types.StringValue(st.DistinguishedName),
		SID:               types.StringValue(st.SID),
	}
}

// planToADGroupInput converts a plan model into winclient desired
// state. Pointer fields (category, sam_account_name, path,
// display_name) are set only for known, non-empty planned values:
// null/unknown means "not configured" (AD default / no diff), never
// an explicit clear — clearing is expressed by the static-default ""
// plain strings (description, home_page, managed_by).
func planToADGroupInput(m windowsADGroupModel) winclient.ADGroupInput {
	in := winclient.ADGroupInput{
		Name:        m.Name.ValueString(),
		Scope:       m.Scope.ValueString(),
		Description: m.Description.ValueString(),
		HomePage:    m.HomePage.ValueString(),
		ManagedBy:   m.ManagedBy.ValueString(),
	}

	if !m.Category.IsNull() && !m.Category.IsUnknown() {
		if v := m.Category.ValueString(); v != "" {
			in.Category = &v
		}
	}
	if !m.SamAccountName.IsNull() && !m.SamAccountName.IsUnknown() {
		if v := m.SamAccountName.ValueString(); v != "" {
			in.SamAccountName = &v
		}
	}
	if !m.Path.IsNull() && !m.Path.IsUnknown() {
		if v := m.Path.ValueString(); v != "" {
			in.Path = &v
		}
	}
	if !m.DisplayName.IsNull() && !m.DisplayName.IsUnknown() {
		if v := m.DisplayName.ValueString(); v != "" {
			in.DisplayName = &v
		}
	}

	return in
}

// adGroupStateFromModel reconstructs the prior observed winclient
// state from Terraform state, for the winclient Update diff. Only
// fields the diff reads are populated beyond identity.
func adGroupStateFromModel(m windowsADGroupModel) *winclient.ADGroupState {
	return &winclient.ADGroupState{
		ID:                m.ID.ValueString(),
		Name:              m.Name.ValueString(),
		Scope:             m.Scope.ValueString(),
		Category:          m.Category.ValueString(),
		SamAccountName:    m.SamAccountName.ValueString(),
		Path:              m.Path.ValueString(),
		Description:       m.Description.ValueString(),
		DisplayName:       m.DisplayName.ValueString(),
		HomePage:          m.HomePage.ValueString(),
		ManagedBy:         m.ManagedBy.ValueString(),
		DistinguishedName: m.DistinguishedName.ValueString(),
		SID:               m.SID.ValueString(),
	}
}

// addADGroupDiag converts a winclient AD group error into a TPF
// diagnostic (kind, message, context map, cause — never secrets). An
// already_exists failure additionally carries a terraform import hint
// so the operator adopts the existing group instead of fighting a
// duplicate-create loop.
func addADGroupDiag(diags *diag.Diagnostics, summary string, err error) {
	var age *winclient.ADGroupError
	if errors.As(err, &age) {
		detail := age.Message
		if len(age.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range age.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if age.Cause != nil {
			detail += "\n\nCause: " + age.Cause.Error()
		}
		if age.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", age.Kind)
		}
		if age.Kind == string(winclient.ADGroupErrorAlreadyExists) {
			detail += "\n\nHint: a group with this sAMAccountName already exists in Active Directory. " +
				"Remove the conflicting group, change sam_account_name, or bring the existing group " +
				"under management with `terraform import windows_ad_group.<name> <objectGUID|DN|sAMAccountName>` " +
				"instead of creating a duplicate. No state was persisted for the failed create."
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
