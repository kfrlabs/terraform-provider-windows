// Terraform resource lifecycle for windows_powershell_module.
//
// Declaratively ensures a PowerShell module is present machine-wide
// (AllUsers scope) on a remote Windows host, optionally at a pinned version,
// via PSResourceGet (Install-PSResource / Get-InstalledPSResource /
// Uninstall-PSResource) over SSH + PowerShell. One module per resource;
// batch via for_each.
//
// Requires pwsh >= 7.4 with Microsoft.PowerShell.PSResourceGet on the host.
// The named repository must already be registered host-side; installs always
// pass -TrustRepository -AcceptLicense -Confirm:$false (naming the
// repository in config is the trust decision).
//
// Spec alignment: windows_powershell_module spec v1 (issue #525).
// Framework:      terraform-plugin-framework.
package provider

import (
	"context"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// powershellModuleDefaultTimeout is the fallback per-operation timeout when
// the user does not provide a `timeouts {}` block. Module installs involve
// network downloads, so the default is generous (mirrors windows_feature /
// windows_winget_package).
const powershellModuleDefaultTimeout = 30 * time.Minute

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithImportState = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsPowershellModuleResource)(nil)
)

// NewWindowsPowershellModuleResource is the constructor registered in
// provider.go.
func NewWindowsPowershellModuleResource() resource.Resource {
	return &windowsPowershellModuleResource{}
}

// windowsPowershellModuleResource is the TPF resource type for
// windows_powershell_module.
type windowsPowershellModuleResource struct {
	pm winclient.PowershellModuleClient
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsPowershellModuleModel is the Terraform state/plan model for
// windows_powershell_module. Every tfsdk tag matches an attribute key in the
// schema definition below.
type windowsPowershellModuleModel struct {
	// Canonical module name as reported by the installed PSResourceGet
	// object (host casing wins). Import by this value (bare <name>).
	ID types.String `tfsdk:"id"`

	// User-facing configuration attributes.
	Name            types.String `tfsdk:"name"`
	Version         types.String `tfsdk:"version"`
	Repository      types.String `tfsdk:"repository"`
	AllowPrerelease types.Bool   `tfsdk:"allow_prerelease"`

	// Computed observability attributes populated from Get-InstalledPSResource.
	InstalledVersion types.String `tfsdk:"installed_version"`
	Description      types.String `tfsdk:"description"`

	// Per-operation timeouts (Create / Read / Update / Delete).
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsPowershellModuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_powershell_module"
}

// Schema returns the complete TPF schema for the windows_powershell_module
// resource.
func (r *windowsPowershellModuleResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Declaratively ensures a PowerShell module is present machine-wide " +
			"(AllUsers scope) on a remote Windows host, optionally at a pinned version, " +
			"via PSResourceGet (`Install-PSResource` / `Get-InstalledPSResource` / " +
			"`Uninstall-PSResource`) over SSH + PowerShell. One module per resource; " +
			"batch via `for_each`.\n\n" +
			"Requires PowerShell 7.4+ (`pwsh`) with `Microsoft.PowerShell.PSResourceGet` " +
			"on the target host; a PowerShell 5.1-only host fails with `module_missing`. " +
			"The provider never bootstraps host tooling. The named repository must " +
			"already be registered host-side, and installs always pass " +
			"`-TrustRepository -AcceptLicense -Confirm:$false` (naming the repository " +
			"in config is the trust decision). Scope is always AllUsers (never " +
			"CurrentUser); a module managed here is visible only to the PowerShell " +
			"edition the transport negotiated.\n\n" +
			"**Import format**: `<name>` (bare module name in AllUsers scope).",

		Attributes: map[string]schema.Attribute{

			// ---- Identity ----

			"id": schema.StringAttribute{
				Computed: true,
				Description: "Canonical module name as reported by the installed PSResourceGet " +
					"object (host casing wins). Import by this value (bare `<name>`).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Configuration attributes ----

			"name": schema.StringAttribute{
				Required: true,
				Description: "PowerShell module name (e.g. `PSWindowsUpdate`). " +
					"Immutable after creation (ForceNew). Case-insensitive matching " +
					"host-side; canonical host casing wins on Read (`id`/`name` echo " +
					"the installed object's Name). One module per resource — use " +
					"`for_each` for batches.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
			},

			"version": schema.StringAttribute{
				Optional: true,
				Description: "Exact pinned version (semver-ish, may include a prerelease label " +
					"e.g. `1.0.0-beta1`; gated by `allow_prerelease` at install time). " +
					"Null/absent = latest at Create and drift-blind thereafter. " +
					"Setting/changing/clearing it updates IN PLACE (installs the exact " +
					"version), never ForceNew. No ranges/min/max in v1.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), "+
							"plus signs (+), and hyphens (-)",
					),
				},
			},

			"repository": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("PSGallery"),
				Description: "Registered PSResourceGet repository name on the host " +
					"(e.g. `PSGallery`). Defaults to `PSGallery`. The repository MUST " +
					"already be registered host-side; the provider never registers " +
					"repositories (typed `repository_not_found` otherwise). Immutable " +
					"after creation (ForceNew). Installs always pass `-TrustRepository`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
			},

			"allow_prerelease": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Passed as `-Prerelease` at install/update time only (default " +
					"`false`). Not an observable installed state — on Read it is echoed " +
					"from config/state, never reverse-derived (except that a pinned " +
					"prerelease version governs presence). Changing it alone does not " +
					"ForceNew; it takes effect on the next Create/Update.",
			},

			// ---- Computed observability attributes ----

			"installed_version": schema.StringAttribute{
				Computed: true,
				Description: "Version actually present in AllUsers scope — the exact pinned " +
					"version when pinned, otherwise the highest installed version. " +
					"Populated on Create/Read/Update.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"description": schema.StringAttribute{
				Computed: true,
				Description: "Description reported by the installed module metadata " +
					"(`Get-InstalledPSResource` Description, falling back to the module " +
					"manifest via `Get-Module -ListAvailable`). Empty string when the " +
					"module publishes none — never fabricated.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Per-operation timeouts (terraform-plugin-framework-timeouts) ----

			"timeouts": timeouts.Attributes(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure stores the shared SSH client and creates the PowerShell module
// sub-client. Called by the framework after provider Configure.
func (r *windowsPowershellModuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.pm = winclient.NewWindowsPowershellModuleClient(c)
}

// ModifyPlan surfaces a pinned-version/installed-version divergence as a
// planned update. Without it, a silently unconverged install records the pin
// as satisfied and every later plan says No changes against a lying state.
// Marking installed_version unknown forces Update, whose post-condition
// fails loudly (version_not_converged) if the pin is still unmet. Unpinned
// configs (track-latest) intentionally never trigger this: drift-blindness
// on newer upstream versions is by design.
func (r *windowsPowershellModuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsPowershellModuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.Version.IsNull() || plan.Version.IsUnknown() {
		return // unpinned: track-latest stays drift-blind by design
	}
	if state.InstalledVersion.IsNull() || state.InstalledVersion.IsUnknown() {
		return // nothing observed to compare against
	}
	if plan.Version.ValueString() == state.InstalledVersion.ValueString() {
		return // pin satisfied
	}
	plan.InstalledVersion = types.StringUnknown()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// ---------------------------------------------------------------------------
// CRUD handlers (stubs — implementation follows in the next generation step)
// ---------------------------------------------------------------------------

// Create installs the module via Install-PSResource -Scope AllUsers.
func (r *windowsPowershellModuleResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module Create is not implemented yet.")
}

// Read refreshes the computed attributes from Get-InstalledPSResource.
func (r *windowsPowershellModuleResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module Read is not implemented yet.")
}

// Update converges the module to the pinned version in place.
func (r *windowsPowershellModuleResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module Update is not implemented yet.")
}

// Delete removes the module via Uninstall-PSResource -Scope AllUsers.
func (r *windowsPowershellModuleResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module Delete is not implemented yet.")
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState parses the import ID as a bare module name (`<name>`) in
// AllUsers scope. The first Read populates id/installed_version/description.
func (r *windowsPowershellModuleResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module ImportState is not implemented yet.")
}
