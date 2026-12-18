// Package provider: windows_capability resource implementation (skeleton).
//
// Manages a single Windows Capability (Feature on Demand) on a remote host
// via SSH and PowerShell using the DISM cmdlets
// Get/Add/Remove-WindowsCapability, distinct from windows_feature server
// roles. Create installs the capability only if not present; destroy
// removes it only if present.
//
// Spec alignment: windows_capability spec v1 (issue #500). One capability
// per resource: batch installs use for_each = toset([...]) instead of a
// batch attribute, and absence is managed by destroying the resource (no
// desired-state attribute).
package provider

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// capabilityDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Installing a Feature on
// Demand payload can take many minutes (mirrors windows_feature and
// windows_language_pack), so the default is generous.
const capabilityDefaultTimeout = 30 * time.Minute

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsCapabilityResource)(nil)
)

// NewWindowsCapabilityResource is the constructor registered in provider.go.
func NewWindowsCapabilityResource() resource.Resource {
	return &windowsCapabilityResource{}
}

// windowsCapabilityResource is the TPF resource type for windows_capability.
type windowsCapabilityResource struct {
	client winclient.CapabilityClient
}

// windowsCapabilityModel is the Terraform state/plan model for the
// windows_capability resource. One instance manages a single capability.
type windowsCapabilityModel struct {
	ID             types.String   `tfsdk:"id"`
	Name           types.String   `tfsdk:"name"`
	Source         types.String   `tfsdk:"source"`
	LimitAccess    types.Bool     `tfsdk:"limit_access"`
	DisplayName    types.String   `tfsdk:"display_name"`
	Installed      types.Bool     `tfsdk:"installed"`
	InstallState   types.String   `tfsdk:"install_state"`
	RestartPending types.Bool     `tfsdk:"restart_pending"`
	Timeouts       timeouts.Value `tfsdk:"timeouts"`
}

// capabilityNameRegex is the spec validation for the capability name:
// exact catalog names (usually Name~~~~Version); the version segment is
// not enforced because the host catalog is authoritative.
var capabilityNameRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$`)

// Metadata sets the resource type name ("windows_capability").
func (r *windowsCapabilityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_capability"
}

// Schema returns the full TPF schema for windows_capability.
func (r *windowsCapabilityResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a single Windows Capability (Feature on Demand) on a " +
			"remote host via SSH and PowerShell using the DISM cmdlets " +
			"`Get/Add/Remove-WindowsCapability`, distinct from `windows_feature` server " +
			"roles. Create installs the capability only if not present; destroy removes " +
			"it only if present. Manage one capability per resource (use `for_each` " +
			"over a set of names for batch installs).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier; equals the host-returned canonical capability name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Exact capability name as enumerated by Get-WindowsCapability, usually Name~~~~Version (e.g. OpenSSH.Server~~~~0.0.1.0, Rsat.Dns.Tools~~~~0.0.1.0, Language.Basic~~~fr-FR~0.0.1.0). Wildcards, whitespace and empty names are rejected; the version segment is not enforced because the host catalog is authoritative. On Read, id and name are set from the host-returned Name (canonical casing wins). **ForceNew:** changing `name` destroys the old capability and creates a new one.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(capabilityNameRegex,
						"name must be an exact capability name matching ^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$ (no wildcards or whitespace)."),
				},
			},
			"source": schema.StringAttribute{
				Optional:    true,
				Description: "Optional path on the target host (local folder, mounted ISO root, WIM file or UNC share) holding the FoD payload, passed as -Source to Add-WindowsCapability only. Empty means DISM default locations / Windows Update (unless limit_access). Existence is verified host-side at apply time (Test-Path); no plan-time path regex because relative and UNC sources are valid.",
			},
			"limit_access": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "When true, pass -LimitAccess to Add-WindowsCapability so DISM does not contact Windows Update. Default false. Requires `source` to be set (plan-time cross-field validation error, plus an apply-time guard). Only applies to install; it is never passed to Remove-WindowsCapability or reads.",
			},
			"display_name": schema.StringAttribute{
				Computed:    true,
				Description: "Human-readable DisplayName reported by Get-WindowsCapability for the capability.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True exactly when install_state is Installed.",
			},
			"install_state": schema.StringAttribute{
				// Pure-Computed: no schema Validators (mirror
				// windows_feature). The value comes from the host
				// (Get-WindowsCapability); an unexpected host spelling
				// must surface as a Read-time error diagnostic, never as
				// plan-time schema rejection.
				Computed:    true,
				Description: "Observed State from Get-WindowsCapability: Installed, NotPresent, Staged, InstallPending or UninstallPending.",
			},
			"restart_pending": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the last Add/Remove result reported RestartNeeded or the OS exposes a pending-reboot flag (Component Based Servicing RebootPending, WindowsUpdate RebootRequired, or PendingFileRenameOperations probe). The provider never reboots automatically.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Added per provider convention (mirrors windows_feature /
			// windows_language_pack); not a spec attribute.
			"timeouts": timeouts.Attributes(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the CapabilityClient.
func (r *windowsCapabilityResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewCapabilityClient(c)
}

// capabilityConfigValidator enforces the limit_access/source cross-field
// rule at plan time: -LimitAccess without a -Source path would leave DISM
// with no payload location at all. The winclient re-checks the same rule
// at apply time before any Add call.
type capabilityConfigValidator struct{}

func (v capabilityConfigValidator) Description(_ context.Context) string {
	return "Validates that limit_access requires source on windows_capability."
}

func (v capabilityConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v capabilityConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsCapabilityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Unknown values cannot be validated yet: defer to apply time.
	if cfg.LimitAccess.IsUnknown() || cfg.Source.IsUnknown() {
		return
	}

	if !cfg.LimitAccess.IsNull() && cfg.LimitAccess.ValueBool() {
		if cfg.Source.IsNull() || strings.TrimSpace(cfg.Source.ValueString()) == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("limit_access"),
				"limit_access requires source",
				"limit_access=true prevents DISM from contacting Windows Update, so `source` must name the Features on Demand payload location on the target host.",
			)
		}
	}
}

// ConfigValidators returns the resource-level cross-field validators.
func (r *windowsCapabilityResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{capabilityConfigValidator{}}
}

// ImportState lets `terraform import windows_capability.foo OpenSSH.Server~~~~0.0.1.0`
// work. It sets id and name only (mirror windows_feature) and installs
// nothing; the first Read populates the computed attributes.
func (r *windowsCapabilityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// Create installs the capability. Skeleton stub (phase 2): not yet implemented.
func (r *windowsCapabilityResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_capability Create is not yet implemented.")
}

// Read refreshes state from the host. Skeleton stub (phase 2): not yet implemented.
func (r *windowsCapabilityResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_capability Read is not yet implemented.")
}

// Update applies in-place convergence. Skeleton stub (phase 2): not yet implemented.
func (r *windowsCapabilityResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_capability Update is not yet implemented.")
}

// Delete removes the capability. Skeleton stub (phase 2): not yet implemented.
func (r *windowsCapabilityResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_capability Delete is not yet implemented.")
}
