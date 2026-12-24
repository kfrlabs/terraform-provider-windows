// Terraform resource lifecycle for windows_powershell_profile.
//
// Declaratively manages one PowerShell profile file ($PROFILE) per
// instance on a remote Windows host, resolving the path host-side from
// edition (pwsh 7 / powershell 5.1) and profile_type, with SHA-256 drift
// detection. Identity is (edition x profile_type), NOT a path. Primary
// use: a machine-wide profile that auto-loads modules installed by
// windows_powershell_module via name/installed_version references.
//
// Content comes from exactly one source (content, content_base64,
// content_wo+content_wo_version, or source), modelled on windows_file:
// encoding-aware verbatim writes, the D-2 plan-time digest for drift,
// the write-only version-token pattern, and import decision (b).
//
// This file is the Phase-2 skeleton: full schema/model/validators and
// compiling handler stubs. The CRUD/ModifyPlan/ImportState logic is
// filled in by the provider-coder step.
//
// Spec alignment: windows_powershell_profile spec v1 (issue #526).
// Framework:      terraform-plugin-framework.
package provider

import (
	"context"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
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

// powershellProfileDefaultTimeout is the fallback per-operation timeout
// when the user does not provide a `timeouts {}` block (mirrors
// windows_file fileDefaultTimeout).
const powershellProfileDefaultTimeout = 10 * time.Minute

// Schema allowlists. edition values are the executable names (pwsh =
// PowerShell 7, powershell = Windows PowerShell 5.1), lowercase exact.
var (
	powershellProfileEditions = []string{
		winclient.PowershellProfileEditionPwsh,
		winclient.PowershellProfileEditionPowershell,
	}
	powershellProfileTypes = []string{
		winclient.PowershellProfileTypeAllUsersAllHosts,
		winclient.PowershellProfileTypeAllUsersCurrentHost,
		winclient.PowershellProfileTypeCurrentUserAllHosts,
		winclient.PowershellProfileTypeCurrentUserCurrentHost,
	}
)

// powershellProfileIDRegex validates the composite import/state ID
// "<edition>:<profile_type>" (windows_winget_package precedent). It is
// stable across host-side path changes (e.g. pwsh MSI to MSIX relocation).
var powershellProfileIDRegex = regexp.MustCompile(`^(pwsh|powershell):(all_users_all_hosts|all_users_current_host|current_user_all_hosts|current_user_current_host)$`)

// powershellProfileSHA256Regex validates a lowercase hex SHA-256 digest
// when known.
var powershellProfileSHA256Regex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                     = (*windowsPowershellProfileResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsPowershellProfileResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsPowershellProfileResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsPowershellProfileResource)(nil)
)

// NewWindowsPowershellProfileResource is the constructor registered in
// provider.go.
func NewWindowsPowershellProfileResource() resource.Resource {
	return &windowsPowershellProfileResource{}
}

// windowsPowershellProfileResource is the TPF resource type for
// windows_powershell_profile.
type windowsPowershellProfileResource struct {
	client winclient.PowershellProfileClient
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsPowershellProfileModel is the Terraform state/plan model for
// windows_powershell_profile. Every tfsdk tag matches an attribute key in
// the schema definition below.
type windowsPowershellProfileModel struct {
	// Composite ID "<edition>:<profile_type>".
	ID types.String `tfsdk:"id"`

	// Identity (ForceNew: the resolved profile path changes with both).
	Edition     types.String `tfsdk:"edition"`
	ProfileType types.String `tfsdk:"profile_type"`

	// Content sources: exactly one of content / content_base64 /
	// content_wo / source (CV-1). content_wo requires content_wo_version
	// (CV-2) and is nullified in state after every operation.
	Content          types.String `tfsdk:"content"`
	ContentBase64    types.String `tfsdk:"content_base64"`
	ContentWO        types.String `tfsdk:"content_wo"`
	ContentWOVersion types.String `tfsdk:"content_wo_version"`
	Source           types.String `tfsdk:"source"`

	// Write behaviour (windows_file semantics).
	Encoding      types.String `tfsdk:"encoding"`
	Overwrite     types.Bool   `tfsdk:"overwrite"`
	CreateParents types.Bool   `tfsdk:"create_parents"`

	// Computed observability, observed host-side on every operation.
	Path          types.String `tfsdk:"path"`
	ContentSHA256 types.String `tfsdk:"content_sha256"`
	SizeBytes     types.Int64  `tfsdk:"size_bytes"`
	LastWriteTime types.String `tfsdk:"last_write_time"`

	// Per-operation timeouts (Create / Read / Update / Delete).
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure / ConfigValidators
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsPowershellProfileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_powershell_profile"
}

// Schema returns the complete TPF schema for the windows_powershell_profile
// resource.
func (r *windowsPowershellProfileResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Declaratively manages a PowerShell profile file (`$PROFILE`) on a remote " +
			"Windows host, resolving the path host-side from `edition` (`pwsh` 7 / `powershell` 5.1) " +
			"and `profile_type`, with SHA-256 drift detection. Identity is (`edition` x `profile_type`), " +
			"not a path. Primary use: a machine-wide (`all_users_all_hosts`) profile that auto-loads " +
			"modules installed by `windows_powershell_module`.\n\n" +
			"**CurrentUser semantics**: `current_user_*` profile types manage the profile of the SSH " +
			"session account (the account Terraform connects as), not an interactive operator's.\n\n" +
			"Content is written verbatim (no line-ending translation) and is **not** syntax-validated " +
			"in v1: a malformed profile breaks users' future sessions of that edition/host, although " +
			"provider sessions run `-NoProfile` (ADR-0010) so apply cannot break itself. Use a guarded " +
			"snippet (e.g. `Get-Module -ListAvailable` before `Import-Module`) for auto-loaded modules.\n\n" +
			"**Import format**: `<edition>:<profile_type>` (e.g. `pwsh:all_users_all_hosts`).",

		Attributes: map[string]schema.Attribute{

			// ---- Identity ----

			"id": schema.StringAttribute{
				Computed: true,
				Description: "Composite ID `<edition>:<profile_type>`. Stable across host-side path " +
					"changes (e.g. pwsh MSI to MSIX relocation).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(powershellProfileIDRegex,
						"must be the composite '<edition>:<profile_type>' with edition pwsh|powershell and profile_type all_users_all_hosts|all_users_current_host|current_user_all_hosts|current_user_current_host"),
				},
			},

			"edition": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(winclient.PowershellProfileEditionPwsh),
				Description: "Target PowerShell edition: `pwsh` = PowerShell 7, `powershell` = Windows " +
					"PowerShell 5.1. Optional+Computed with default `pwsh`. ForceNew because the resolved " +
					"profile path changes with the edition.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf(powershellProfileEditions...),
				},
			},

			"profile_type": schema.StringAttribute{
				Required: true,
				Description: "Which `$PROFILE` property to manage, mirroring the `$PROFILE` property " +
					"names: `all_users_all_hosts` (`$PROFILE.AllUsersAllHosts`), `all_users_current_host` " +
					"(`$PROFILE.AllUsersCurrentHost`), `current_user_all_hosts` " +
					"(`$PROFILE.CurrentUserAllHosts`), `current_user_current_host` " +
					"(`$PROFILE.CurrentUserCurrentHost`). ForceNew. CurrentUser means the SSH session " +
					"account's profile, not an interactive operator's.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf(powershellProfileTypes...),
				},
			},

			// ---- Content sources (exactly one, CV-1) ----

			"content": schema.StringAttribute{
				Optional: true,
				Description: "Inline profile script, encoded with `encoding` and written verbatim (no " +
					"line-ending translation). Stored in state. Exactly one content source required.",
			},

			"content_base64": schema.StringAttribute{
				Optional: true,
				Description: "Base64-encoded profile bytes, written verbatim (`encoding` does not apply). " +
					"Stored in state. Exactly one content source required. Standard base64; whitespace " +
					"(wrapping) is tolerated.",
			},

			"content_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					// CV-2: a write-only value cannot be diffed, so the version
					// token is what drives updates and is mandatory.
					stringvalidator.AlsoRequires(path.MatchRoot("content_wo_version")),
				},
				Description: "Write-only inline profile script: never persisted to state or plan; read " +
					"from config at apply time and encoded with `encoding`. For profiles embedding " +
					"secrets. Requires `content_wo_version`. Exactly one content source required.",
			},

			"content_wo_version": schema.StringAttribute{
				Optional: true,
				Description: "Arbitrary version token for write-only content. Terraform cannot diff a " +
					"write-only value, so bumping this token is what triggers a rewrite; an unchanged " +
					"token carries the observed state over in ModifyPlan.",
			},

			"source": schema.StringAttribute{
				Optional: true,
				Description: "Path to a local file on the machine running Terraform; read and hashed at " +
					"plan time so editing it produces a diff. Bytes written verbatim (`encoding` does not " +
					"apply). Exactly one content source required.",
			},

			// ---- Write behaviour ----

			"encoding": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(fileEncodingUTF8BOM),
				Description: "Text encoding used for `content` / `content_wo`. Reuses the `windows_file` " +
					"enum. Optional+Computed with default `utf8bom` for all editions: harmless under pwsh 7, " +
					"required for correct parsing of non-ASCII content under Windows PowerShell 5.1. " +
					"Content is written verbatim, no line-ending translation. Conflicts with " +
					"`content_base64` and `source` (CV-3).",
				Validators: []validator.String{
					stringvalidator.OneOf(fileEncodings...),
				},
			},

			"overwrite": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
				Description: "When false, CREATE fails with `already_exists` if the profile file already " +
					"exists (guardrail for pre-existing hand-written profiles; import is the adoption path). " +
					"Default true. Create-only semantics: Update of an owned resource always overwrites, " +
					"mirroring `windows_file`.",
			},

			"create_parents": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
				Description: "Create missing parent directories of the resolved profile path (e.g. " +
					"`Documents\\PowerShell` for a fresh CurrentUser profile). Default true. Parent " +
					"directories are never removed on destroy.",
			},

			// ---- Computed observability ----

			"path": schema.StringAttribute{
				Computed: true,
				Description: "Absolute resolved profile path on the host, observed host-side on every " +
					"operation (e.g. `C:\\Program Files\\PowerShell\\7\\profile.ps1`). Output only, never " +
					"a lookup key: lookup is always (edition, profile_type) re-resolved host-side.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"content_sha256": schema.StringAttribute{
				Computed: true,
				Description: "SHA-256 (lowercase hex) of the encoded bytes actually written. Computed " +
					"from the desired content in ModifyPlan and observed on the host at refresh; a " +
					"mismatch at plan time is the out-of-band-edit diff.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(powershellProfileSHA256Regex,
						"must be a 64-character lowercase hex SHA-256 digest"),
				},
			},

			"size_bytes": schema.Int64Attribute{
				Computed:    true,
				Description: "Size of the profile file in bytes, as observed on the host.",
			},

			"last_write_time": schema.StringAttribute{
				Computed: true,
				Description: "Last write timestamp of the profile file, ISO 8601 UTC, as observed on " +
					"the host.",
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

// Configure stores the shared SSH client and creates the PowerShell
// profile sub-client. Called by the framework after provider Configure.
func (r *windowsPowershellProfileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewWindowsPowershellProfileClient(c)
}

// ConfigValidators implements CV-1 and CV-3 for windows_powershell_profile
// (CV-2 is enforced at attribute level on content_wo).
func (r *windowsPowershellProfileResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		// CV-1: exactly one content source.
		resourcevalidator.ExactlyOneOf(
			path.MatchRoot("content"),
			path.MatchRoot("content_base64"),
			path.MatchRoot("content_wo"),
			path.MatchRoot("source"),
		),
		// CV-3: encoding only applies to text content.
		resourcevalidator.Conflicting(
			path.MatchRoot("encoding"),
			path.MatchRoot("content_base64"),
		),
		resourcevalidator.Conflicting(
			path.MatchRoot("encoding"),
			path.MatchRoot("source"),
		),
	}
}

// ---------------------------------------------------------------------------
// CRUD handlers (skeleton stubs — provider-coder step)
// ---------------------------------------------------------------------------

// Create is a skeleton stub.
func (r *windowsPowershellProfileResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile Create is not implemented yet (schema skeleton).")
}

// Read is a skeleton stub.
func (r *windowsPowershellProfileResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile Read is not implemented yet (schema skeleton).")
}

// Update is a skeleton stub.
func (r *windowsPowershellProfileResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile Update is not implemented yet (schema skeleton).")
}

// Delete is a skeleton stub.
func (r *windowsPowershellProfileResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile Delete is not implemented yet (schema skeleton).")
}

// ImportState is a skeleton stub. Import format: "<edition>:<profile_type>".
func (r *windowsPowershellProfileResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile ImportState is not implemented yet (schema skeleton); import ID format is \"<edition>:<profile_type>\".")
}
