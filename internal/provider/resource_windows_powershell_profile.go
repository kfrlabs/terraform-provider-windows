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
// CRUD, ModifyPlan (D-2 drift) and ImportState (decision (b)) model on
// windows_file; SSH/PowerShell work is delegated to
// winclient.PowershellProfileClientImpl.
//
// Spec alignment: windows_powershell_profile spec v1 (issue #526).
// Framework:      terraform-plugin-framework.
package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	_ resource.ResourceWithModifyPlan       = (*windowsPowershellProfileResource)(nil)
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
				Optional:  true,
				Sensitive: true,
				Description: "Inline profile script, encoded with `encoding` and written verbatim (no " +
					"line-ending translation). Stored in state. Sensitive: masked in plan/apply output, " +
					"but the plain value still persists in state — for profiles embedding secrets use " +
					"`content_wo` with `content_wo_version`, which is never persisted. " +
					"Exactly one content source required.",
			},

			"content_base64": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Description: "Base64-encoded profile bytes, written verbatim (`encoding` does not apply). " +
					"Stored in state. Sensitive: masked in plan/apply output, but the plain value still " +
					"persists in state — for profiles embedding secrets use `content_wo` with " +
					"`content_wo_version`, which is never persisted. Exactly one content source required. " +
					"Standard base64; whitespace (wrapping) is tolerated.",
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
				Validators: []validator.String{
					// #761: an empty token would silently skip / mishandle
					// the write-only content update it is meant to drive.
					stringvalidator.LengthAtLeast(1),
				},
				Description: "Arbitrary version token for write-only content. Terraform cannot diff a " +
					"write-only value, so bumping this token is what triggers a rewrite; an unchanged " +
					"token carries the observed state over in ModifyPlan. Unlike the validated `Int64` " +
					"counters used by the other `*_wo_version` attributes in this provider (for example " +
					"`password_wo_version = 1`), `content_wo_version` is a free-form string token — an " +
					"intentional exception kept for compatibility: existing tokens such as `\"1\"` or " +
					"`\"v1\"` keep working unchanged. An empty string is rejected. Alignment on an " +
					"`Int64` counter is planned for the next major version (or via a new attribute); " +
					"until then, treat any non-empty string change as a version bump.",
			},

			"source": schema.StringAttribute{
				Optional: true,
				Description: "Path to a local file on the machine running Terraform; read and hashed at " +
					"plan time so editing it produces a diff. The source must be a regular file of at most " +
					"10485760 bytes (10 MiB); an oversized source fails at plan time with an \"is larger than the " +
					"10485760 byte limit\" diagnostic, and a non-regular source (directory, FIFO, device) fails at " +
					"plan time as \"not a regular file\". Bytes written verbatim (`encoding` does not " +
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
					"`content_base64` and `source` (CV-3). On import, a file without a BOM is seeded " +
					"with `encoding = \"utf8\"`; set `encoding = \"utf8\"` in configuration to adopt such " +
					"a file byte-identically — omitting it applies the `utf8bom` default and the first " +
					"apply adds a BOM.",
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

			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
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
// Helpers
// ---------------------------------------------------------------------------

// powershellProfileStringValue returns the string value of v, or "" when
// v is null/unknown.
func powershellProfileStringValue(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	return v.ValueString()
}

// powershellProfileBoolValue returns the bool value of v, or false when
// v is null/unknown.
func powershellProfileBoolValue(v types.Bool) bool {
	if v.IsNull() || v.IsUnknown() {
		return false
	}
	return v.ValueBool()
}

// powershellProfileCompositeID synthesizes the Terraform ID
// "<edition>:<profile_type>".
func powershellProfileCompositeID(edition, profileType string) string {
	return edition + ":" + profileType
}

// powershellProfileIdentity returns the (edition, profile_type) lookup
// key from a model, falling back to parsing the composite ID (the import
// path seeds id before the first Read populates the identity fields).
func powershellProfileIdentity(m *windowsPowershellProfileModel) (string, string) {
	edition := powershellProfileStringValue(m.Edition)
	profileType := powershellProfileStringValue(m.ProfileType)
	if edition == "" || profileType == "" {
		if parts := strings.SplitN(powershellProfileStringValue(m.ID), ":", 2); len(parts) == 2 {
			if edition == "" {
				edition = parts[0]
			}
			if profileType == "" {
				profileType = parts[1]
			}
		}
	}
	return edition, profileType
}

// nullifyPowershellProfileWriteOnly guarantees no write-only value ever
// reaches the state (windows_file pattern).
func nullifyPowershellProfileWriteOnly(m *windowsPowershellProfileModel) {
	m.ContentWO = types.StringNull()
}

// applyPowershellProfileState folds the observed host state into the
// model. Configuration-echoed fields (content sources, encoding,
// overwrite, create_parents, timeouts) are preserved from the prior
// model because the host cannot reverse-derive them (D-1: Read never
// transfers content).
func applyPowershellProfileState(m *windowsPowershellProfileModel, st *winclient.PowershellProfileState, diags *diag.Diagnostics) {
	edition, profileType := powershellProfileIdentity(m)
	if st.Edition != "" {
		edition = st.Edition
	}
	if st.ProfileType != "" {
		profileType = st.ProfileType
	}
	if edition != "" && profileType != "" {
		m.ID = types.StringValue(powershellProfileCompositeID(edition, profileType))
		m.Edition = types.StringValue(edition)
		m.ProfileType = types.StringValue(profileType)
	}
	m.Path = types.StringValue(st.Path)
	m.ContentSHA256 = types.StringValue(st.ContentSHA256)
	m.SizeBytes = types.Int64Value(st.SizeBytes)
	m.LastWriteTime = types.StringValue(st.LastWriteTime)
	_ = diags
}

// addPowershellProfileDiag turns a PowershellProfileError into an
// actionable diagnostic (windows_powershell_module pattern: kind in the
// summary, sorted context appended to the detail).
func addPowershellProfileDiag(diags *diag.Diagnostics, op string, err error) {
	var pe *winclient.PowershellProfileError
	if errors.As(err, &pe) {
		hint := ""
		switch pe.Kind {
		case winclient.PowershellProfileErrorAlreadyExists:
			hint = " — import the existing profile to adopt it, or set overwrite = true to replace it."
		case winclient.PowershellProfileErrorPathNotFound:
			hint = " — set create_parents = true to create the missing parent directory."
		case winclient.PowershellProfileErrorPermissionDenied:
			hint = " (AllUsers profiles live under the target edition $PSHOME and require an elevated/local-admin SSH account.)"
		case winclient.PowershellProfileErrorEditionNotAvailable:
			hint = " — install the target PowerShell edition host-side, or choose the edition the host provides; the provider never guesses a path."
		case winclient.PowershellProfileErrorPathResolutionFailed:
			hint = " — no path was guessed and nothing was written; check the target edition install on the host (pwsh MSI/MSIX or inbox Windows PowerShell) and retry."
		case winclient.PowershellProfileErrorNotFound:
			hint = " — the resolved profile file does not exist on the target host."
		case winclient.PowershellProfileErrorChecksumMismatch:
			hint = " — the bytes observed after the write do not match the desired content; retry the apply."
		}
		detail := pe.Message + hint
		if pe.Cause != nil {
			detail += ": " + pe.Cause.Error()
		}
		if len(pe.Context) > 0 {
			keys := make([]string, 0, len(pe.Context))
			for k := range pe.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, k+"="+pe.Context[k])
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		diags.AddError(fmt.Sprintf("windows_powershell_profile %s error [%s]", op, pe.Kind), detail)
		return
	}
	diags.AddError(fmt.Sprintf("windows_powershell_profile %s error", op), err.Error())
}

// ---------------------------------------------------------------------------
// ModifyPlan — drift detection (D-2)
// ---------------------------------------------------------------------------

// ModifyPlan computes content_sha256 from the desired content so an
// out-of-band edit on the host, or an edit of a local `source` file,
// shows up as a diff at plan time. It performs no network I/O.
//
// Unknown content (e.g. interpolating a computed value such as
// windows_powershell_module installed_version on first apply) defers:
// the observed attributes go unknown in the plan and the digest is
// verified post-write at apply; the second plan is clean once the values
// are known. Write-only content follows the windows_file CV-2 pattern, but
// the observed state only carries over when content_wo is still the active
// source, the content_wo_version token is unchanged and the encoding is
// unchanged; a bumped token (or an encoding-only change) marks the observed
// attributes unknown, and switching away from content_wo falls through to
// the inline-digest path below.
func (r *windowsPowershellProfileResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // destroy plan
	}

	var plan windowsPowershellProfileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var cfg windowsPowershellProfileModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Write-only carry-over applies only while content_wo is still the
	// active source. A retained content_wo_version token alone must not
	// trigger it: switching to content / content_base64 / source (with the
	// token left in place) falls through to the inline-digest path so the
	// new source is actually planned and written.
	if !cfg.ContentWO.IsNull() {
		if req.State.Raw.IsNull() {
			return // create: everything is already unknown
		}
		var state windowsPowershellProfileModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if state.ContentWOVersion.Equal(plan.ContentWOVersion) && plan.Encoding.Equal(state.Encoding) {
			// Unchanged version and encoding: the file is left alone, so
			// the observed values carry over untouched.
			plan.ContentSHA256 = state.ContentSHA256
		} else {
			// A bumped version rewrites the file, and an encoding-only
			// change re-encodes the write-only content: the result cannot
			// be known at plan time, so carrying the state digest over
			// would make Update a silent no-op.
			markPowershellProfileObservedUnknown(&plan)
		}
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		return
	}

	sha, ok := planPowershellProfileSHA256(&plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !ok {
		// Desired content not resolvable yet (unknown value): leave the
		// attributes a write would change as unknown; apply verifies the
		// post-write digest.
		markPowershellProfileObservedUnknown(&plan)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		return
	}

	plan.ContentSHA256 = types.StringValue(sha)

	if !req.State.Raw.IsNull() {
		var state windowsPowershellProfileModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if state.ContentSHA256.ValueString() != sha {
			plan.SizeBytes = types.Int64Unknown()
			plan.LastWriteTime = types.StringUnknown()
		}
	}

	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// planPowershellProfileSHA256 resolves the SHA-256 of the desired
// content locally (no network I/O). ok=false when the content is
// unknown/absent at plan time.
func planPowershellProfileSHA256(m *windowsPowershellProfileModel, diags *diag.Diagnostics) (string, bool) {
	bytes, ok := resolvePowershellProfileInlineBytes(m, diags)
	if !ok || bytes == nil {
		return "", false
	}
	return sha256Hex(bytes), true
}

// resolvePowershellProfileInlineBytes materialises content /
// content_base64 / source. Returns ok=false when a value is unknown or
// absent at this stage.
func resolvePowershellProfileInlineBytes(m *windowsPowershellProfileModel, diags *diag.Diagnostics) ([]byte, bool) {
	switch {
	case !m.Content.IsNull():
		if m.Content.IsUnknown() || m.Encoding.IsUnknown() {
			return nil, false
		}
		b, err := encodeFileContent(m.Content.ValueString(), m.Encoding.ValueString())
		if err != nil {
			diags.AddAttributeError(path.Root("content"), "Cannot encode content", err.Error())
			return nil, false
		}
		return b, true

	case !m.ContentBase64.IsNull():
		if m.ContentBase64.IsUnknown() {
			return nil, false
		}
		b, err := decodeBase64(m.ContentBase64.ValueString())
		if err != nil {
			diags.AddAttributeError(path.Root("content_base64"), "Invalid content_base64", err.Error())
			return nil, false
		}
		return b, true

	case !m.Source.IsNull():
		if m.Source.IsUnknown() {
			return nil, false
		}
		b, err := readLocalSource(m.Source.ValueString())
		if err != nil {
			diags.AddAttributeError(path.Root("source"), "Cannot read source file", err.Error())
			return nil, false
		}
		return b, true
	}
	return nil, false
}

// resolvePowershellProfileApplyBytes materialises the content at apply
// time. Write-only values are read from the configuration, which is the
// only place they exist.
func resolvePowershellProfileApplyBytes(plan, config *windowsPowershellProfileModel, diags *diag.Diagnostics) ([]byte, bool) {
	if !config.ContentWO.IsNull() {
		b, err := encodeFileContent(config.ContentWO.ValueString(), plan.Encoding.ValueString())
		if err != nil {
			diags.AddAttributeError(path.Root("content_wo"), "Cannot encode content_wo", err.Error())
			return nil, false
		}
		return b, true
	}
	return resolvePowershellProfileInlineBytes(plan, diags)
}

// markPowershellProfileObservedUnknown flags every attribute a write
// necessarily changes, for the cases where the resulting bytes cannot be
// known at plan time.
func markPowershellProfileObservedUnknown(plan *windowsPowershellProfileModel) {
	plan.ContentSHA256 = types.StringUnknown()
	plan.SizeBytes = types.Int64Unknown()
	plan.LastWriteTime = types.StringUnknown()
}

// powershellProfileUpdateIsNoop reports whether an Update can skip the
// rewrite: the desired bytes hash to the already-observed SHA-256.
// Unknown hashes are never a no-op — the write must still run so
// Terraform can validate the result.
func powershellProfileUpdateIsNoop(plan, state windowsPowershellProfileModel) bool {
	if plan.ContentSHA256.IsNull() || plan.ContentSHA256.IsUnknown() ||
		state.ContentSHA256.IsNull() || state.ContentSHA256.IsUnknown() {
		return false
	}
	return plan.ContentSHA256.ValueString() == state.ContentSHA256.ValueString()
}

// warnLargePowershellProfileContent surfaces the 1 MiB advisory
// threshold inherited from windows_file.
func warnLargePowershellProfileContent(size int64, diags *diag.Diagnostics) {
	if size > winclient.FileWarnContentBytes {
		diags.AddWarning("Large profile content",
			fmt.Sprintf("This profile is %d bytes. Content managed by windows_powershell_profile is transferred on every apply; the hard limit is %d bytes.", size, winclient.FileMaxContentBytes))
	}
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

// setPowershellProfile resolves the content bytes and performs the write
// (Create or Update in the client), warning past the 1 MiB advisory
// threshold, then folds the observed state back into the model.
func (r *windowsPowershellProfileResource) setPowershellProfile(ctx context.Context, plan, config *windowsPowershellProfileModel, op string, diags *diag.Diagnostics) {
	body, ok := resolvePowershellProfileApplyBytes(plan, config, diags)
	if !ok {
		if !diags.HasError() {
			diags.AddError(fmt.Sprintf("windows_powershell_profile %s failed: no content", op),
				"no usable content source was resolved; this is a provider bug if the configuration passed validation")
		}
		return
	}
	warnLargePowershellProfileContent(int64(len(body)), diags)

	edition, profileType := powershellProfileIdentity(plan)
	overwrite := powershellProfileBoolValue(plan.Overwrite)
	if op == "Update" {
		// Belt-and-braces only: the delegated write already forces
		// overwrite for an owned resource. Force it on the client input
		// without mutating the plan model, so the saved state keeps
		// echoing the configured overwrite value (no perpetual diff).
		overwrite = true
	}
	input := winclient.PowershellProfileInput{
		Edition:       edition,
		ProfileType:   profileType,
		ContentBase64: encodeBase64(body),
		Overwrite:     overwrite,
		CreateParents: powershellProfileBoolValue(plan.CreateParents),
	}

	var st *winclient.PowershellProfileState
	var err error
	if op == "Update" {
		st, err = r.client.Update(ctx, input)
	} else {
		st, err = r.client.Create(ctx, input)
	}
	if err != nil {
		addPowershellProfileDiag(diags, op, err)
		return
	}
	applyPowershellProfileState(plan, st, diags)
}

// Create resolves the profile path host-side and writes the encoded
// content. overwrite=false fails already_exists when the resolved
// profile file already exists (the guardrail is create-only).
func (r *windowsPowershellProfileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config windowsPowershellProfileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	timeout, d := plan.Timeouts.Create(ctx, powershellProfileDefaultTimeout)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if r.client == nil {
		resp.Diagnostics.AddError("windows_powershell_profile client is not configured", "The windows_powershell_profile client has not been configured; check the provider configuration.")
		return
	}

	edition, profileType := powershellProfileIdentity(&plan)
	tflog.Debug(ctx, "windows_powershell_profile Create", map[string]interface{}{
		"edition": edition, "profile_type": profileType,
	})

	r.setPowershellProfile(ctx, &plan, &config, "Create", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	nullifyPowershellProfileWriteOnly(&plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes the observed attributes (path, content_sha256,
// size_bytes, last_write_time) host-side. The path is re-resolved from
// (edition, profile_type) on every Read; the stored path is output only.
// An absent file removes the resource from state (drift).
func (r *windowsPowershellProfileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsPowershellProfileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	timeout, d := state.Timeouts.Read(ctx, powershellProfileDefaultTimeout)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if r.client == nil {
		resp.Diagnostics.AddError("windows_powershell_profile client is not configured", "The windows_powershell_profile client has not been configured; check the provider configuration.")
		return
	}

	edition, profileType := powershellProfileIdentity(&state)
	tflog.Debug(ctx, "windows_powershell_profile Read", map[string]interface{}{
		"edition": edition, "profile_type": profileType,
	})

	st, err := r.client.Read(ctx, edition, profileType)
	if err != nil {
		addPowershellProfileDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if st == nil {
		// Resolved profile file is gone (drift): remove and recreate.
		resp.State.RemoveResource(ctx)
		return
	}

	applyPowershellProfileState(&state, st, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	nullifyPowershellProfileWriteOnly(&state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update rewrites the profile file in place. edition and profile_type
// are ForceNew, so only content/encoding/overwrite/create_parents
// changes reach this handler. An update always overwrites the owned
// file. When the desired SHA-256 equals the observed one, the observed
// state is refreshed instead of rewriting (last_write_time is not
// bumped).
func (r *windowsPowershellProfileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, config windowsPowershellProfileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID

	timeout, d := plan.Timeouts.Update(ctx, powershellProfileDefaultTimeout)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if r.client == nil {
		resp.Diagnostics.AddError("windows_powershell_profile client is not configured", "The windows_powershell_profile client has not been configured; check the provider configuration.")
		return
	}

	// The overwrite guardrail is create-only: an update always overwrites
	// the owned file. That is enforced on the client input inside
	// setPowershellProfile (and by the delegated winclient write); the
	// plan model is deliberately not mutated, so state echoes the
	// configured overwrite value instead of flipping false to true on
	// every plan.

	edition, profileType := powershellProfileIdentity(&plan)
	tflog.Debug(ctx, "windows_powershell_profile Update", map[string]interface{}{
		"edition": edition, "profile_type": profileType,
	})

	if powershellProfileUpdateIsNoop(plan, state) {
		tflog.Debug(ctx, "windows_powershell_profile Update: identical content, refreshing instead of rewriting",
			map[string]interface{}{"edition": edition, "profile_type": profileType})
		st, err := r.client.Read(ctx, edition, profileType)
		if err != nil {
			addPowershellProfileDiag(&resp.Diagnostics, "Update", fmt.Errorf("failed to refresh profile state: %w", err))
			return
		}
		if st == nil {
			resp.Diagnostics.AddError("windows_powershell_profile Update failed: profile not found",
				fmt.Sprintf("cannot update %s: the resolved profile file does not exist on the target host", powershellProfileCompositeID(edition, profileType)))
			return
		}
		applyPowershellProfileState(&plan, st, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		nullifyPowershellProfileWriteOnly(&plan)
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}

	r.setPowershellProfile(ctx, &plan, &config, "Update", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	nullifyPowershellProfileWriteOnly(&plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete removes the resolved profile file only; parent directories
// remain and already-absent is success.
func (r *windowsPowershellProfileResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsPowershellProfileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	timeout, d := state.Timeouts.Delete(ctx, powershellProfileDefaultTimeout)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if r.client == nil {
		resp.Diagnostics.AddError("windows_powershell_profile client is not configured", "The windows_powershell_profile client has not been configured; check the provider configuration.")
		return
	}

	edition, profileType := powershellProfileIdentity(&state)
	tflog.Debug(ctx, "windows_powershell_profile Delete", map[string]interface{}{
		"edition": edition, "profile_type": profileType,
	})

	if err := r.client.Delete(ctx, winclient.PowershellProfileInput{Edition: edition, ProfileType: profileType}); err != nil {
		if winclient.IsPowershellProfileError(err, winclient.PowershellProfileErrorNotFound) {
			return // already gone
		}
		addPowershellProfileDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState — decision (b)
// ---------------------------------------------------------------------------

// ImportState adopts an existing profile file.
//
// Import ID format: the composite "<edition>:<profile_type>", e.g.
// "pwsh:all_users_all_hosts". The path is resolved host-side on every
// Read, so the ID stays stable across host-side path changes.
//
// Below winclient.FileImportMaxBytes the real content is fetched (the
// ONLY content-transferring path) and written into `content` (valid
// UTF-8, BOM stripped with the matching `encoding`) or `content_base64`,
// so the first plan after the import is clean when the configuration
// matches, including `encoding` (a no-BOM file is seeded with
// encoding=utf8 and must set encoding="utf8" to adopt byte-identically).
// Above that ceiling the
// content is left unset and a warning explains that the first plan will
// show the diff — import never silently adopts empty content.
func (r *windowsPowershellProfileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// #568: bound the import remote calls with the resource default.
	ctx, cancel := context.WithTimeout(ctx, powershellProfileDefaultTimeout)
	defer cancel()

	id := strings.TrimSpace(req.ID)
	if id == "" || !powershellProfileIDRegex.MatchString(id) {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("import ID %q must be the composite \"<edition>:<profile_type>\" with edition pwsh|powershell and profile_type all_users_all_hosts|all_users_current_host|current_user_all_hosts|current_user_current_host, e.g. \"pwsh:all_users_all_hosts\"", req.ID))
		return
	}
	parts := strings.SplitN(id, ":", 2)
	edition, profileType := parts[0], parts[1]

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("edition"), edition)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("profile_type"), profileType)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("overwrite"), true)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("create_parents"), true)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if r.client == nil {
		return
	}

	content, err := r.client.ReadContent(ctx, edition, profileType, winclient.FileImportMaxBytes)
	if err != nil {
		if errors.Is(err, winclient.ErrPowershellProfileNotFound) {
			resp.Diagnostics.AddError("cannot import: profile does not exist",
				fmt.Sprintf("cannot import %q: profile does not exist on the target host for edition %q and profile_type %q", id, edition, profileType))
			return
		}
		addPowershellProfileDiag(&resp.Diagnostics, "Import", err)
		return
	}
	if content == nil {
		resp.Diagnostics.AddError("cannot import: profile does not exist",
			fmt.Sprintf("cannot import %q: profile does not exist on the target host for edition %q and profile_type %q", id, edition, profileType))
		return
	}

	if content.Truncated {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8BOM)...)
		resp.Diagnostics.AddWarning("Profile content not imported",
			fmt.Sprintf("%q is %d bytes, above the %d byte import ceiling, so its content was not read back. "+
				"The first plan will show a diff on the content attribute and the first apply will rewrite the file.",
				id, content.SizeBytes, winclient.FileImportMaxBytes))
		return
	}

	raw, derr := decodeBase64(content.ContentBase64)
	if derr != nil {
		resp.Diagnostics.AddError("Cannot decode imported content", derr.Error())
		return
	}

	// #634 review: the imported content is seeded into the plain
	// content/content_base64 attribute, which persists in state (Sensitive
	// only masks display) until the first apply with content_wo config
	// clears it — warn at import time.
	resp.Diagnostics.AddWarning("Imported content stored in state",
		fmt.Sprintf("The imported content of %q (below the %d byte import ceiling) was stored in the plain content/content_base64 state attribute, where it persists in state (Sensitive only masks display) until the first apply with content_wo configuration clears it from state.",
			id, winclient.FileImportMaxBytes))

	// Encoding is seeded from the detected BOM so the imported content
	// round-trips byte-identically through `content` (windows_file import
	// decision (b), profile BOM rule).
	switch {
	case hasUTF16LEBOM(raw):
		if text, ok := decodeUTF16LEBOM(raw); ok {
			resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF16LEBOM)...)
			resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content"), text)...)
			return
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content_base64"), content.ContentBase64)...)

	case hasUTF8BOM(raw):
		body := raw[len([]byte{0xEF, 0xBB, 0xBF}):]
		if utf8.Valid(body) {
			resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8BOM)...)
			resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content"), string(body))...)
			return
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8BOM)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content_base64"), content.ContentBase64)...)

	case utf8.Valid(raw):
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content"), string(raw))...)

	default:
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("encoding"), fileEncodingUTF8)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("content_base64"), content.ContentBase64)...)
	}
}

// hasUTF8BOM reports whether b starts with the UTF-8 byte order mark.
func hasUTF8BOM(b []byte) bool {
	return len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF
}

// hasUTF16LEBOM reports whether b starts with the UTF-16LE byte order mark.
func hasUTF16LEBOM(b []byte) bool {
	return len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE
}

// decodeUTF16LEBOM decodes a UTF-16LE-with-BOM payload to text. ok=false
// when the payload is not valid UTF-16LE: an odd-length body, a UTF-32LE
// BOM prefix (FF FE 00 00), or unpaired surrogates. utf16.Decode alone
// would silently substitute U+FFFD for unpaired surrogates, so the units
// are validated explicitly and the decoded text must round-trip back to
// the exact original units; callers fall back to content_base64 on false.
func decodeUTF16LEBOM(b []byte) (string, bool) {
	if len(b) < 2 {
		return "", false
	}
	if len(b) >= 4 && b[0] == 0xFF && b[1] == 0xFE && b[2] == 0x00 && b[3] == 0x00 {
		return "", false // UTF-32LE BOM, not UTF-16LE
	}
	body := b[2:]
	if len(body)%2 != 0 {
		return "", false
	}
	units := make([]uint16, 0, len(body)/2)
	for i := 0; i < len(body); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(body[i:i+2]))
	}
	for i := 0; i < len(units); i++ {
		switch {
		case units[i] >= 0xD800 && units[i] <= 0xDBFF:
			// High surrogate: valid only as the first half of a pair.
			if i+1 >= len(units) || units[i+1] < 0xDC00 || units[i+1] > 0xDFFF {
				return "", false
			}
			i++
		case units[i] >= 0xDC00 && units[i] <= 0xDFFF:
			return "", false // unpaired low surrogate
		}
	}
	text := string(utf16.Decode(units))
	roundTrip := utf16.Encode([]rune(text))
	if len(roundTrip) != len(units) {
		return "", false
	}
	for i := range units {
		if roundTrip[i] != units[i] {
			return "", false
		}
	}
	return text, true
}
