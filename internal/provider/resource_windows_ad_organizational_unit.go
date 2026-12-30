// Package provider contains the Terraform resource implementation for
// windows_ad_organizational_unit.
//
// Spec alignment: windows_ad_organizational_unit spec v1 (issue #532,
// foundation #531, ADR-0015, ADR-0012).
//
// Design notes:
//   - The Terraform resource ID is the objectGUID (unbraced lowercase),
//     stable across rename/move.
//   - Nothing is ForceNew: name changes rename in place, path changes
//     move in place, everything else applies via
//     Set-ADOrganizationalUnit.
//   - path is the parent DN derived from distinguished_name on read;
//     when omitted at create the OU lands at the domain root.
//   - protected_from_accidental_deletion defaults to true. A move of
//     a protected OU lifts the protection first and restores it
//     afterwards when the target is true (the winclient update
//     phases); a rename needs no lift. Destroying a protected or
//     non-empty OU fails with a typed, actionable error — the OU is
//     never deleted recursively.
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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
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
	_ resource.Resource                = (*windowsADOrganizationalUnitResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsADOrganizationalUnitResource)(nil)
	_ resource.ResourceWithImportState = (*windowsADOrganizationalUnitResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsADOrganizationalUnitResource)(nil)
)

// NewWindowsADOrganizationalUnitResource is the constructor registered in provider.go.
func NewWindowsADOrganizationalUnitResource() resource.Resource {
	return &windowsADOrganizationalUnitResource{}
}

// windowsADOrganizationalUnitResource is the TPF resource type for
// windows_ad_organizational_unit.
type windowsADOrganizationalUnitResource struct {
	client winclient.ADOrganizationalUnitClient
}

// adOUDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Every AD call pays a
// cold PowerShell 5.1 start plus module import (ADR-0015), so OU
// operations are bounded by this default instead of blocking forever.
const adOUDefaultTimeout = 10 * time.Minute

// adOUTimeoutsOpts declares which per-operation timeouts the
// resource exposes (windows_ad_user precedent).
var adOUTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// ---------------------------------------------------------------------------
// windowsADOrganizationalUnitModel — Terraform state / plan model
// ---------------------------------------------------------------------------

// windowsADOrganizationalUnitModel is the Terraform state/plan model
// for windows_ad_organizational_unit. Field tags match the
// snake_case attribute names in the schema.
type windowsADOrganizationalUnitModel struct {
	ID                              types.String   `tfsdk:"id"`
	Name                            types.String   `tfsdk:"name"`
	Path                            types.String   `tfsdk:"path"`
	Description                     types.String   `tfsdk:"description"`
	DisplayName                     types.String   `tfsdk:"display_name"`
	ManagedBy                       types.String   `tfsdk:"managed_by"`
	StreetAddress                   types.String   `tfsdk:"street_address"`
	City                            types.String   `tfsdk:"city"`
	State                           types.String   `tfsdk:"state"`
	PostalCode                      types.String   `tfsdk:"postal_code"`
	Country                         types.String   `tfsdk:"country"`
	ProtectedFromAccidentalDeletion types.Bool     `tfsdk:"protected_from_accidental_deletion"`
	DistinguishedName               types.String   `tfsdk:"distinguished_name"`
	Timeouts                        timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Schema validators
// ---------------------------------------------------------------------------

// adOUNameValidator enforces the whitespace rules for the OU name:
// not whitespace-only, no leading/trailing space. The forbidden-
// character class and the 64-char bound are enforced by the schema
// validators sharing adUserForbiddenCharsRegex with name attributes.
type adOUNameValidator struct{}

// Description returns a plain-text description.
func (adOUNameValidator) Description(_ context.Context) string {
	return "must not consist solely of whitespace and must not start or end with a space"
}

// MarkdownDescription returns a Markdown description.
func (v adOUNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString enforces the whitespace constraints.
func (adOUNameValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()

	if strings.TrimSpace(val) == "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Active Directory OU name",
			fmt.Sprintf("%q consists solely of whitespace characters, "+
				"which Active Directory rejects as an OU name", val),
		)
		return
	}
	if len(val) > 0 && (val[0] == ' ' || val[len(val)-1] == ' ') {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Active Directory OU name",
			fmt.Sprintf("%q must not start or end with a space", val),
		)
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsADOrganizationalUnitResource) Metadata(
	_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_ad_organizational_unit"
}

// Schema returns the complete TPF schema for the
// windows_ad_organizational_unit resource.
func (r *windowsADOrganizationalUnitResource) Schema(
	ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an Active Directory organizational unit object " +
			"(`New-ADOrganizationalUnit` / `Get-ADOrganizationalUnit` / " +
			"`Set-ADOrganizationalUnit` / `Remove-ADOrganizationalUnit`) via SSH and Windows " +
			"PowerShell 5.1 through the RSAT ActiveDirectory module (ADR-0015).\n\n" +
			"The Terraform resource ID is the OU **objectGUID** (unbraced lowercase), stable " +
			"across renames and moves. No attribute forces replacement: a `name` change renames " +
			"in place, a `path` change moves the object in place, and every other change applies " +
			"via `Set-ADOrganizationalUnit`.\n\n" +
			"~> **Protection from accidental deletion:** `protected_from_accidental_deletion` " +
			"defaults to `true`. Moving a protected OU briefly lifts the protection and " +
			"restores it afterwards when the target value is `true`. Renaming a protected OU " +
			"needs no lift (Active Directory allows it). Destroying a protected OU fails: set " +
			"`protected_from_accidental_deletion = false` and apply first. Destroying a " +
			"non-empty OU also fails — the provider never deletes recursively; empty the OU " +
			"first.\n\n" +
			"**Partial failures:** if creation or update fails after Active Directory already " +
			"applied part of the change, the provider persists the observed state before " +
			"reporting the error, so the resource is marked tainted and the next apply " +
			"reconciles. A failure before the object exists returns no state — such an orphan, " +
			"if one was created, must be removed out-of-band or adopted via `terraform import`.\n\n" +
			"~> **Clearing attributes:** setting a plain-string attribute to `\"\"` (or omitting " +
			"it, which defaults to `\"\"`) after a non-empty value clears it in Active Directory. " +
			"`path` cannot be cleared: omitting it leaves the existing parent unchanged. At " +
			"create, an omitted `path` lands the OU at the domain root.\n\n" +
			"**Import:** import by objectGUID (braced or unbraced) or distinguished name.",

		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:    true,
				Description: "OU name (-Name, the RDN value). A change renames in place via Rename-ADObject -NewName. Max 64 chars; no leading/trailing space.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 64),
					stringvalidator.RegexMatches(
						adUserForbiddenCharsRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					adOUNameValidator{},
				},
			},
			"path": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Distinguished name of the container/OU holding this OU (-Path; plain DN string). Derived on read as the parent DN of distinguished_name. A change moves in place via Move-ADObject -TargetPath; cannot be cleared. When omitted at create the OU is created at the domain root. Either the escaped canonical spelling AD returns (e.g. \"OU=A \\#B,DC=example,DC=com\") or the equivalent unescaped spelling is accepted: spellings that denote the same DN are treated as equal, and the configured spelling is preserved in state. The data source twin always surfaces the AD-canonical escaped spelling for this attribute, so the resource state spelling may differ textually from the data source for the same DN when configured unescaped.",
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
				Default:     stringdefault.StaticString(""),
				Description: "Display name (-DisplayName), static default \"\". Clear via -Clear displayName.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(256),
				},
			},
			"managed_by": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Distinguished name of the managing user or group (-ManagedBy), static default \"\". The DN form is required — the cmdlet rejects a GUID for this attribute. Either the escaped canonical spelling AD returns (e.g. \"CN=Doe\\, John,DC=example,DC=com\") or the equivalent unescaped spelling is accepted: spellings that denote the same DN are treated as equal, and the configured spelling is preserved in state. Clear via -Clear managedBy. The data source twin always surfaces the AD-canonical escaped spelling for this attribute, so the resource state spelling may differ textually from the data source for the same DN when configured unescaped.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						adUserManagerDNRegex,
						"when non-empty, must be a distinguished name (e.g. \"CN=Jane Doe,OU=People,DC=example,DC=com\")",
					),
				},
			},
			"street_address": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Street address (-StreetAddress, stored in the LDAP \"street\" attribute), static default \"\". Clear via -Clear street.",
			},
			"city": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "City (-City), static default \"\". Clear via -Clear l.",
			},
			"state": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "State/province (-State), static default \"\". Clear via -Clear st.",
			},
			"postal_code": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Postal code (-PostalCode), static default \"\". Clear via -Clear postalCode.",
			},
			"country": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Country code (-Country), static default \"\". Clear via -Clear c.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						adUserCountryRegex,
						"when non-empty, must be a two-letter country code (e.g. \"FR\")",
					),
				},
			},
			"protected_from_accidental_deletion": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Whether the OU is protected from accidental deletion (-ProtectedFromAccidentalDeletion), static default true. Always sent explicitly at create. A move of a protected OU lifts the protection first and restores it afterwards when the target is true; a rename needs no lift. Destroying a protected OU fails: set this to false and apply first.",
			},
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform ID: the objectGUID as an unbraced lowercase GUID string. Stable across rename/move (ADR-0015).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"distinguished_name": schema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the organizational unit object as returned by AD.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to adOUDefaultTimeout
			// so a stalled AD operation surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, adOUTimeoutsOpts),
		},
	}
}

// Configure extracts the *winclient.Client from provider data and
// constructs a winclient.ADOrganizationalUnitClient.
func (r *windowsADOrganizationalUnitResource) Configure(
	_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse,
) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewWindowsADOrganizationalUnitClient(c)
}

// ---------------------------------------------------------------------------
// ModifyPlan — distinguished-name invalidation and DN-spelling folding
// ---------------------------------------------------------------------------

// ModifyPlan runs on UPDATE only (prior state present). The
// distinguished_name attribute is Computed with UseStateForUnknown,
// so an unchanged update correctly plans the prior DN. A planned
// `path` change moves the object and a planned `name` change renames
// it (both in place, winclient Update), so the DN necessarily
// changes while the plan would otherwise carry the prior DN as a
// known value — Terraform core then rejects the successful
// post-move/rename read as an inconsistent result. When the planned
// path or name differs from prior state (unknown counts as
// differing — see adUserStringChanged), ModifyPlan therefore marks
// distinguished_name unknown in the plan so the applied read is
// accepted. The sibling computed attribute `id` (objectGUID) is
// stable across move/rename and needs no such treatment; `path`
// either carries the known new value that triggered the move or
// (rename only) keeps the same parent DN the read returns.
//
// F19: the path comparison is DN-canonical (adUserDNPathChanged) —
// AD returns escaped DNs while configuration may spell the same DN
// unescaped, and a plan modifier rewriting a known configured value
// to the canonical form would be rejected by Terraform core as an
// invalid plan on create. Instead, a spelling-only path/managed_by
// difference is folded back to the prior-state spelling here (core
// accepts a planned value matching prior state), the winclient
// move/Set diffs compare canonically, and Create/Update/Read echo
// the planned or prior spelling into state when the observed DN is
// canonically equal (adOrganizationalUnitEchoPreferredDNSpelling).
func (r *windowsADOrganizationalUnitResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}
	if req.State.Raw.IsNull() {
		return // create: nothing to fold or invalidate yet
	}

	var plan, prior windowsADOrganizationalUnitModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if adUserDNPathChanged(plan.Path, prior.Path) || adUserStringChanged(plan.Name, prior.Name) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("distinguished_name"), types.StringUnknown())...)
	}
	// F19: a spelling-only DN difference (configured unescaped
	// "#B" vs prior escaped "\#B", or vice versa) denotes the
	// same AD object location/manager, so fold the planned
	// value back to the prior-state spelling.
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

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create creates the Active Directory OU via the winclient
// preflight+New flow. Partial failures persist the observed state
// (tainted) so fixing the cause and re-applying converges
// (ADR-0012).
func (r *windowsADOrganizationalUnitResource) Create(
	ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse,
) {
	var plan windowsADOrganizationalUnitModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, adOUDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_ad_organizational_unit Create", map[string]interface{}{
		"name":                               plan.Name.ValueString(),
		"path":                               plan.Path.ValueString(),
		"protected_from_accidental_deletion": plan.ProtectedFromAccidentalDeletion.ValueBool(),
	})

	input := planToADOrganizationalUnitInput(plan)

	st, err := r.client.Create(ctx, input)
	if err != nil {
		if st != nil {
			// Partial failure (ADR-0012): persist the observed
			// OU as tainted so the retry reconciles in place.
			next := adOUModelFromState(st)
			adOrganizationalUnitEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADOrganizationalUnitDiag(&resp.Diagnostics, "Create windows_ad_organizational_unit failed", err)
		return
	}

	next := adOUModelFromState(st)
	adOrganizationalUnitEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes state from Active Directory. A missing OU removes
// the resource from state; timeouts are preserved from prior state
// (AD cannot return them).
func (r *windowsADOrganizationalUnitResource) Read(
	ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse,
) {
	var state windowsADOrganizationalUnitModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, adOUDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_organizational_unit Read", map[string]interface{}{
		"id":                 id,
		"name":               state.Name.ValueString(),
		"distinguished_name": state.DistinguishedName.ValueString(),
	})

	st, err := r.client.Read(ctx, id)
	if err != nil {
		addADOrganizationalUnitDiag(&resp.Diagnostics, "Read windows_ad_organizational_unit failed", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	next := adOUModelFromState(st)
	// F19: keep the recorded spelling when the refreshed DN is
	// canonically the same DN, so a refresh never flips unescaped
	// state to the escaped form AD returns (perpetual diff).
	adOrganizationalUnitEchoPreferredDNSpelling(&next, state.Path, state.ManagedBy)
	next.Timeouts = state.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place changes (nothing is ForceNew). On partial
// failure the observed state is persisted (ADR-0012).
func (r *windowsADOrganizationalUnitResource) Update(
	ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	var plan, prior windowsADOrganizationalUnitModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, adOUDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	id := prior.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_organizational_unit Update", map[string]interface{}{
		"id":         id,
		"prior_name": prior.Name.ValueString(),
		"plan_name":  plan.Name.ValueString(),
		"plan_protected_from_accidental_deletion": plan.ProtectedFromAccidentalDeletion.ValueBool(),
	})

	input := planToADOrganizationalUnitInput(plan)
	priorState := adOUStateFromModel(prior)

	st, err := r.client.Update(ctx, id, priorState, input)
	if err != nil {
		if st != nil {
			next := adOUModelFromState(st)
			adOrganizationalUnitEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADOrganizationalUnitDiag(&resp.Diagnostics, "Update windows_ad_organizational_unit failed", err)
		return
	}

	next := adOUModelFromState(st)
	adOrganizationalUnitEchoPreferredDNSpelling(&next, plan.Path, plan.ManagedBy)
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the Active Directory OU by objectGUID. not_found
// is treated as success (already gone). A protected or non-empty OU
// surfaces the winclient's typed, actionable error diagnostic.
func (r *windowsADOrganizationalUnitResource) Delete(
	ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	var state windowsADOrganizationalUnitModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, adOUDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_organizational_unit Delete", map[string]interface{}{"id": id})

	if err := r.client.Delete(ctx, id); err != nil {
		if winclient.IsADOrganizationalUnitError(err, winclient.ADOrganizationalUnitErrorNotFound) {
			return // already gone
		}
		addADOrganizationalUnitDiag(&resp.Diagnostics, "Delete windows_ad_organizational_unit failed", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState imports an existing OU by objectGUID (braced or
// unbraced) or distinguished name — a single
// Get-ADOrganizationalUnit -Identity lookup resolves both. The
// state id is always the unbraced lowercase objectGUID.
func (r *windowsADOrganizationalUnitResource) ImportState(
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
			"Provide the objectGUID or distinguished name (DN) of the windows_ad_organizational_unit to import.")
		return
	}

	st, err := r.client.Import(ctx, identity)
	if err != nil {
		addADOrganizationalUnitDiag(&resp.Diagnostics,
			fmt.Sprintf("Cannot import windows_ad_organizational_unit %q", identity), err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: organizational unit not found",
			fmt.Sprintf("No Active Directory organizational unit found with identity %q.", identity),
		)
		return
	}

	next := adOUModelFromState(st)
	next.Timeouts = adOUNullTimeouts()
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// adOUNullTimeouts returns a null timeouts value carrying the
// schema's attribute types (import starts from no prior state; the
// zero timeouts.Value wraps an object with no attribute types,
// which the framework rejects on State.Set — windows_ad_user
// adUserNullTimeouts precedent).
func adOUNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if adOUTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if adOUTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if adOUTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if adOUTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// adOrganizationalUnitEchoPreferredDNSpelling preserves the
// preferred spelling of the DN-valued attributes (path, managed_by)
// in the model built from observed state when the observed DN is
// canonically equal to it (F19 mechanism B): AD returns DNs in
// escaped canonical form ("\#Hash") while the configuration may
// spell the same DN unescaped ("#Hash") — writing the observed
// spelling verbatim would make Terraform core reject the apply as
// an inconsistent result. Callers pass the planned value on
// Create/Update and the prior state value on Read, so neither a
// refresh nor an escaped<->unescaped configuration switch ever
// flips the recorded spelling without a genuine DN change. A
// null/unknown/empty preference, or a genuinely different observed
// DN, keeps the observed value so drift still surfaces. Mirrors
// adUserEchoPreferredDNSpelling.
func adOrganizationalUnitEchoPreferredDNSpelling(m *windowsADOrganizationalUnitModel, preferredPath, preferredManagedBy types.String) {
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

// adOUModelFromState converts observed winclient state into the
// Terraform model. Timeouts is intentionally left unset — callers
// preserve or set it per operation (AD cannot return it). Plain
// strings keep "" (the static-default clear value).
func adOUModelFromState(st *winclient.ADOrganizationalUnitState) windowsADOrganizationalUnitModel {
	return windowsADOrganizationalUnitModel{
		ID:                              types.StringValue(st.ID),
		Name:                            types.StringValue(st.Name),
		Path:                            types.StringValue(st.Path),
		Description:                     types.StringValue(st.Description),
		DisplayName:                     types.StringValue(st.DisplayName),
		ManagedBy:                       types.StringValue(st.ManagedBy),
		StreetAddress:                   types.StringValue(st.StreetAddress),
		City:                            types.StringValue(st.City),
		State:                           types.StringValue(st.State),
		PostalCode:                      types.StringValue(st.PostalCode),
		Country:                         types.StringValue(st.Country),
		ProtectedFromAccidentalDeletion: types.BoolValue(st.Protected),
		DistinguishedName:               types.StringValue(st.DistinguishedName),
	}
}

// planToADOrganizationalUnitInput converts a plan model into
// winclient desired state. The Path pointer is set only for a
// known, non-empty planned value: null/unknown means "not
// configured" (domain root on create, unchanged on update), never
// an explicit clear — clearing is expressed by the static-default
// "" plain strings. The protection flag reads the planned bool
// (the static true default fills it at plan time).
func planToADOrganizationalUnitInput(m windowsADOrganizationalUnitModel) winclient.ADOrganizationalUnitInput {
	in := winclient.ADOrganizationalUnitInput{
		Name:                            m.Name.ValueString(),
		Description:                     m.Description.ValueString(),
		DisplayName:                     m.DisplayName.ValueString(),
		ManagedBy:                       m.ManagedBy.ValueString(),
		StreetAddress:                   m.StreetAddress.ValueString(),
		City:                            m.City.ValueString(),
		State:                           m.State.ValueString(),
		PostalCode:                      m.PostalCode.ValueString(),
		Country:                         m.Country.ValueString(),
		ProtectedFromAccidentalDeletion: m.ProtectedFromAccidentalDeletion.ValueBool(),
	}
	if !m.Path.IsNull() && !m.Path.IsUnknown() {
		if v := m.Path.ValueString(); v != "" {
			in.Path = &v
		}
	}
	return in
}

// adOUStateFromModel reconstructs the prior observed winclient
// state from Terraform state, for the winclient Update diff.
func adOUStateFromModel(m windowsADOrganizationalUnitModel) *winclient.ADOrganizationalUnitState {
	return &winclient.ADOrganizationalUnitState{
		ID:                m.ID.ValueString(),
		DistinguishedName: m.DistinguishedName.ValueString(),
		Name:              m.Name.ValueString(),
		Path:              m.Path.ValueString(),
		Description:       m.Description.ValueString(),
		DisplayName:       m.DisplayName.ValueString(),
		ManagedBy:         m.ManagedBy.ValueString(),
		StreetAddress:     m.StreetAddress.ValueString(),
		City:              m.City.ValueString(),
		State:             m.State.ValueString(),
		PostalCode:        m.PostalCode.ValueString(),
		Country:           m.Country.ValueString(),
		Protected:         m.ProtectedFromAccidentalDeletion.ValueBool(),
	}
}

// addADOrganizationalUnitDiag converts a winclient AD OU error into
// a TPF diagnostic (kind, message, context map, cause — never
// secrets).
func addADOrganizationalUnitDiag(diags *diag.Diagnostics, summary string, err error) {
	var aoue *winclient.ADOrganizationalUnitError
	if errors.As(err, &aoue) {
		detail := aoue.Message
		if len(aoue.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range aoue.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if aoue.Cause != nil {
			detail += "\n\nCause: " + aoue.Cause.Error()
		}
		if aoue.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", aoue.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
