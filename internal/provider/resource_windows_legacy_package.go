// Terraform resource skeleton for windows_legacy_package.
//
// Manages installation / update / uninstallation of legacy Windows software
// distributed as MSI packages or EXE installers (InstallShield, NSIS, Inno
// Setup, ...). Complements windows_winget_package for software not available
// via winget or shipped as a local/internal binary.
//
// Spec alignment: windows_legacy_package spec v1 (2026-05-05).
// Framework:      terraform-plugin-framework v1.13.0.
//
// NOTE: This file is the SchemaArchitect skeleton. The CRUD handlers are
// intentional stubs that return ErrNotImplemented diagnostics. The
// ProviderCoder task will replace each stub body with the real PowerShell-
// over-SSH logic against winclient.LegacyPackageClient.
package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// lpDefaultTimeout is the fallback per-operation timeout when the user does
// not provide a `timeouts {}` block. Note: this is the *Terraform-level*
// wall-clock budget for the whole CRUD round-trip; the per-installer
// subprocess timeout remains controlled by the existing `timeout_seconds`
// attribute (kept for backwards compatibility).
const lpDefaultTimeout = 30 * time.Minute

// ---------------------------------------------------------------------------
// Pre-compiled regular expressions used by the schema validators.
// ---------------------------------------------------------------------------

var (
	// name: 1-128 chars, alnum / dot / underscore / hyphen.
	lpNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

	// source_path: absolute Windows path (drive letter + colon + backslash).
	lpSourcePathRe = regexp.MustCompile(`^[A-Za-z]:\\.+`)

	// source_url: http or https URL.
	lpSourceURLRe = regexp.MustCompile(`^https?://`)

	// checksum: <algo>:<hex>. sha256/sha512 are recommended; md5/sha1 are
	// still accepted for pre-existing configurations but trigger a
	// deprecation warning (see legacyPackageSourceValidator).
	// The algo name is case-insensitive (e.g. SHA256:abc is accepted):
	// both the Go-side validator and the PowerShell host script
	// normalise the algo before comparison (ToLowerInvariant /
	// ToUpperInvariant respectively).
	lpChecksumRe = regexp.MustCompile(`^(?i)(sha256|sha512|sha1|md5):[0-9a-fA-F]+$`)

	// product_id: GUID enclosed in braces.
	lpProductIDRe = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)
)

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                     = (*windowsLegacyPackageResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsLegacyPackageResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsLegacyPackageResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsLegacyPackageResource)(nil)
	_ resource.ResourceWithUpgradeState     = (*windowsLegacyPackageResource)(nil)
)

// NewWindowsLegacyPackageResource is the constructor registered in provider.go.
func NewWindowsLegacyPackageResource() resource.Resource {
	return &windowsLegacyPackageResource{}
}

// windowsLegacyPackageResource is the TPF resource type for windows_legacy_package.
type windowsLegacyPackageResource struct {
	lp winclient.LegacyPackageClient
}

type legacyPackageStringForceReplaceOnKnownPriorState struct {
	// caseInsensitive treats values that differ only by letter case as
	// equal (used for product_id, whose GUID hex casing is arbitrary and
	// would otherwise force a perpetual replacement when the host reports a
	// different casing than the explicit config).
	caseInsensitive bool
}

func (m legacyPackageStringForceReplaceOnKnownPriorState) Description(context.Context) string {
	return "Requires replacement when a known prior value changes."
}

func (m legacyPackageStringForceReplaceOnKnownPriorState) MarkdownDescription(context.Context) string {
	return "Requires replacement when a known prior value changes. During import, unobservable installer configuration is adopted into state without reinstalling the package."
}

func (m legacyPackageStringForceReplaceOnKnownPriorState) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.PlanValue.IsUnknown() {
		return
	}
	if !req.PlanValue.Equal(req.StateValue) {
		if m.caseInsensitive && !req.PlanValue.IsNull() && !req.StateValue.IsNull() &&
			strings.EqualFold(req.PlanValue.ValueString(), req.StateValue.ValueString()) {
			return
		}
		resp.RequiresReplace = true
	}
}

func legacyPackageStringRequiresReplaceOnKnownPriorState() planmodifier.String {
	return legacyPackageStringForceReplaceOnKnownPriorState{}
}

// legacyPackageStringRequiresReplaceOnKnownPriorStateCaseInsensitive is the
// EqualFold-aware variant used for product_id only: a GUID that differs from
// the state value only by hex casing denotes the same product and must not
// force replacement. All other string attributes keep the case-sensitive
// generic modifier.
func legacyPackageStringRequiresReplaceOnKnownPriorStateCaseInsensitive() planmodifier.String {
	return legacyPackageStringForceReplaceOnKnownPriorState{caseInsensitive: true}
}

type legacyPackageBoolForceReplaceOnKnownPriorState struct{}

func (legacyPackageBoolForceReplaceOnKnownPriorState) Description(context.Context) string {
	return "Requires replacement when a known prior value changes."
}

func (legacyPackageBoolForceReplaceOnKnownPriorState) MarkdownDescription(context.Context) string {
	return "Requires replacement when a known prior value changes. During import, unobservable installer configuration is adopted into state without reinstalling the package."
}

func (legacyPackageBoolForceReplaceOnKnownPriorState) PlanModifyBool(_ context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.PlanValue.IsUnknown() {
		return
	}
	if !req.PlanValue.Equal(req.StateValue) {
		resp.RequiresReplace = true
	}
}

func legacyPackageBoolRequiresReplaceOnKnownPriorState() planmodifier.Bool {
	return legacyPackageBoolForceReplaceOnKnownPriorState{}
}

type legacyPackageListForceReplaceOnKnownPriorState struct{}

func (legacyPackageListForceReplaceOnKnownPriorState) Description(context.Context) string {
	return "Requires replacement when a known prior value changes."
}

func (legacyPackageListForceReplaceOnKnownPriorState) MarkdownDescription(context.Context) string {
	return "Requires replacement when a known prior value changes. During import, unobservable installer configuration is adopted into state without reinstalling the package."
}

func (legacyPackageListForceReplaceOnKnownPriorState) PlanModifyList(_ context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.PlanValue.IsUnknown() {
		return
	}
	if !req.PlanValue.Equal(req.StateValue) {
		resp.RequiresReplace = true
	}
}

func legacyPackageListRequiresReplaceOnKnownPriorState() planmodifier.List {
	return legacyPackageListForceReplaceOnKnownPriorState{}
}

// ---------------------------------------------------------------------------
// Model — must match the schema attribute keys 1:1
// ---------------------------------------------------------------------------

type windowsLegacyPackageModel struct {
	ID                   types.String   `tfsdk:"id"`
	Name                 types.String   `tfsdk:"name"`
	InstallerType        types.String   `tfsdk:"installer_type"`
	SourcePath           types.String   `tfsdk:"source_path"`
	SourceURL            types.String   `tfsdk:"source_url"`
	Checksum             types.String   `tfsdk:"checksum"`
	InsecureSkipVerify   types.Bool     `tfsdk:"insecure_skip_verify"`
	ProductID            types.String   `tfsdk:"product_id"`
	DisplayNamePattern   types.String   `tfsdk:"display_name_pattern"`
	DisplayNameMatch     types.String   `tfsdk:"display_name_match"`
	InstallArgs          types.List     `tfsdk:"install_args"`
	InstallArgsWO        types.List     `tfsdk:"install_args_wo"`
	InstallArgsWOVersion types.Int64    `tfsdk:"install_args_wo_version"`
	UninstallArgs        types.List     `tfsdk:"uninstall_args"`
	UninstallCommand     types.String   `tfsdk:"uninstall_command"`
	ValidExitCodes       types.List     `tfsdk:"valid_exit_codes"`
	WorkingDirectory     types.String   `tfsdk:"working_directory"`
	TimeoutSeconds       types.Int64    `tfsdk:"timeout_seconds"`
	LogPath              types.String   `tfsdk:"log_path"`
	KeepLog              types.Bool     `tfsdk:"keep_log"`
	Environment          types.Map      `tfsdk:"environment"`
	EnvironmentWO        types.Map      `tfsdk:"environment_wo"`
	EnvironmentWOVersion types.Int64    `tfsdk:"environment_wo_version"`
	InstalledVersion     types.String   `tfsdk:"installed_version"`
	Installed            types.Bool     `tfsdk:"installed"`
	InstallDate          types.String   `tfsdk:"install_date"`
	Timeouts             timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func (r *windowsLegacyPackageResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_legacy_package"
}

func (r *windowsLegacyPackageResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Version:     1,
		Description: "Manages legacy Windows installers (.msi via msiexec; .exe via Start-Process) over SSH.",
		MarkdownDescription: "Installs, updates and uninstalls Windows software distributed as legacy installers " +
			"(`.exe` wrappers like InstallShield/NSIS/Inno Setup and Windows Installer `.msi` packages).\n\n" +
			"Complements `windows_winget_package` for software not available via winget or shipped as a " +
			"local/internal binary. Detection is performed against the standard Uninstall registry hives " +
			"(`HKLM:\\SOFTWARE\\...\\Uninstall\\*` and `Wow6432Node`).\n\n" +
			"**Partial failures:** if creation fails after the installer already ran and the package is " +
			"detected in the Uninstall registry, the provider persists the observed state before reporting " +
			"the error, so the resource is marked tainted. If update fails after part of the in-place change " +
			"applied, the provider saves the observed registry state before reporting the error. " +
			"Fix the cause and run `terraform apply` again to reconcile.\n\n" +
			"**Uninstall convergence (`still_installed`, #652):** uninstall waits and re-reads the " +
			"Uninstall registry hives; when the package is still detected after the uninstaller exits " +
			"the apply fails with the typed error kind `still_installed` instead of recording removal " +
			"as applied (the entry is left in state so a retry can converge it). Fix the cause on the " +
			"host (or uninstall out-of-band, then re-apply) to reconcile.\n\n" +
			"A nil state on error does not guarantee nothing was installed: a failure that returns no state " +
			"leaves an orphaned package that must be uninstalled out-of-band or re-adopted " +
			"with `terraform import`.",
		Attributes: map[string]schema.Attribute{

			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Terraform ID. ProductCode GUID for MSI; resolved exact DisplayName for EXE.",
				MarkdownDescription: "Terraform ID. **ProductCode GUID** for MSI; resolved exact `DisplayName` for EXE.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"name": schema.StringAttribute{
				Required:            true,
				Description:         "Logical Terraform identifier and display label for the package.",
				MarkdownDescription: "Logical Terraform identifier and display label for the package. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						lpNameRe,
						"must match ^[A-Za-z0-9._-]{1,128}$",
					),
				},
			},

			"installer_type": schema.StringAttribute{
				Required:            true,
				Description:         "Installer engine. msi uses msiexec; exe runs the binary directly.",
				MarkdownDescription: "Installer engine. `msi` uses `msiexec.exe`; `exe` runs the binary directly via `Start-Process`. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("msi", "exe"),
				},
			},

			"source_path": schema.StringAttribute{
				Optional:            true,
				Description:         "Local path on the target Windows host to the .msi/.exe file. Mutually exclusive with source_url.",
				MarkdownDescription: "Local path on the target Windows host to the `.msi`/`.exe` file. Mutually exclusive with `source_url`. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						lpSourcePathRe,
						"must be an absolute Windows path (e.g. C:\\\\path\\\\to\\\\file.msi)",
					),
				},
			},

			"source_url": schema.StringAttribute{
				Optional:            true,
				Description:         "HTTP/HTTPS URL fetched on the target host into $env:TEMP before exec (capped at 1 GiB; larger downloads abort). Mutually exclusive with source_path. An http:// URL requires checksum: without integrity verification anyone on the network path can substitute the installer, which then runs as the SSH user (typically an administrator). When WINDOWS_REQUIRE_CHECKSUM is set to 1/true/yes, a missing checksum is rejected as an error even over HTTPS.",
				MarkdownDescription: "HTTP/HTTPS URL fetched on the target host into `$env:TEMP` before exec (capped at 1 GiB; larger downloads abort). Mutually exclusive with `source_path`. Immutable (ForceNew).\n\n**Threat model:** the downloaded installer is executed as the SSH user (typically an administrator). An `http://` URL **requires** `checksum`: without integrity verification anyone on the network path can substitute the binary (remote code execution on the managed host). Even over HTTPS, always pin `checksum` so a compromised mirror or account cannot ship a trojaned installer unnoticed. When `WINDOWS_REQUIRE_CHECKSUM` is set to `1`/`true`/`yes`, a missing `checksum` is rejected as an error even over HTTPS.",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						lpSourceURLRe,
						"must be an http:// or https:// URL",
					),
					// Same userinfo defect as windows_file (#617): the
					// URL is stored in state and echoed into the
					// download error context, so credentials in it
					// would leak. Legacy package has no headers
					// attribute to redirect credentials to, hence
					// the removal guidance (no source_url_headers
					// exists here).
					sourceURLNoUserinfoValidator{detail: "source_url must not contain userinfo (credentials in URL); credentials in the URL are stored in state and appear in plans and error messages. Remove the userinfo from the URL."},
				},
			},

			"checksum": schema.StringAttribute{
				Optional:            true,
				Description:         "Expected installer checksum, format <algo>:<hex>. Verified before exec. Required with an http:// source_url; strongly recommended otherwise. Use sha256 or sha512 (md5 and sha1 are deprecated). When WINDOWS_REQUIRE_CHECKSUM is set to 1/true/yes, md5 and sha1 are rejected as errors.",
				MarkdownDescription: "Expected installer checksum, format `<algo>:<hex>` where `<algo>` is one of `sha256`, `sha512`, `sha1`, `md5`. Verified before exec. Immutable (ForceNew).\n\nRequired with an `http://` `source_url`, strongly recommended otherwise (see `source_url` threat model). Prefer `sha256` or `sha512`: `md5` and `sha1` are cryptographically broken for integrity purposes and trigger a deprecation warning. When `WINDOWS_REQUIRE_CHECKSUM` is set to `1`/`true`/`yes`, `md5` and `sha1` are rejected as errors.",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						lpChecksumRe,
						"must match ^(sha256|sha512|sha1|md5):[0-9a-fA-F]+$ (algo name is case-insensitive)",
					),
				},
			},

			"insecure_skip_verify": schema.BoolAttribute{
				Optional:            true,
				Description:         "Disable TLS cert validation when fetching source_url. Not recommended; use only for internal CAs.",
				MarkdownDescription: "Disable TLS certificate validation when fetching `source_url`. **Not recommended** — use only for internal CAs. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.Bool{
					legacyPackageBoolRequiresReplaceOnKnownPriorState(),
				},
			},

			"product_id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "MSI ProductCode GUID. Auto-extracted from the MSI at Create when omitted. Case-insensitive matching host-side; `product_id` preserves the configured spelling when it matches the host GUID case-insensitively, so a case-only spelling never forces replacement.",
				MarkdownDescription: "MSI **ProductCode** GUID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`). Auto-extracted from the MSI at Create when omitted. Immutable (ForceNew). Case-insensitive matching host-side; `product_id` preserves the configured spelling when it matches the host GUID case-insensitively, so a case-only spelling never forces replacement.",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorStateCaseInsensitive(),
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						lpProductIDRe,
						"must be a GUID enclosed in braces, e.g. {01234567-89AB-CDEF-0123-456789ABCDEF}",
					),
				},
			},

			"display_name_pattern": schema.StringAttribute{
				Optional:            true,
				Description:         "Pattern matched against DisplayName under HKLM Uninstall (and Wow6432Node) to locate EXE installs. Interpretation is controlled by display_name_match. Required for exe when uninstall_command is empty. Discovery-only: changing the pattern is applied in place without reinstalling (identity is the resolved DisplayName in the resource ID).",
				MarkdownDescription: "Pattern matched against `DisplayName` under `HKLM:\\SOFTWARE\\...\\Uninstall\\*` (and `Wow6432Node`) to locate EXE installs. Interpretation is controlled by `display_name_match`. Required for `installer_type=exe` when `uninstall_command` is empty. Discovery-only: changing the pattern is applied in place without reinstalling (identity is the resolved `DisplayName` in the resource ID).",
			},

			"display_name_match": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("legacy"),
				Validators: []validator.String{
					stringvalidator.OneOf("legacy", "wildcard", "regex", "exact"),
				},
				Description:         "How display_name_pattern is evaluated: legacy (default, -like then -match union), wildcard (-like only), regex (-match only, unanchored, anchor with ^...$ for a full match) or exact (-ceq). Discovery-only: changing the mode is applied in place. Ignored when installer_type is msi.",
				MarkdownDescription: "How `display_name_pattern` is evaluated: `legacy` (default, `-like` then `-match` union for backwards compatibility), `wildcard` (`-like` only), `regex` (`-match` only, unanchored — anchor with `^...$` for a full match, e.g. `^VLC media player$`) or `exact` (`-ceq`). Discovery-only: changing the mode is applied in place without reinstalling. Ignored when `installer_type` is `msi`.",
			},

			"install_args": schema.ListAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				Description:         "Extra args to the installer. MSI defaults injected by provider (/i,/qn,/norestart,/l*v <log>); EXE has no defaults. Values appear in plan output and state: never put secrets here, use install_args_wo (note host command-line visibility still applies there). A verbose MSI log records public property values.",
				MarkdownDescription: "Extra arguments to the installer. MSI defaults injected by provider (`/i`, `/qn`, `/norestart`, `/l*v <log>`); EXE has no defaults. Immutable (ForceNew).\n\n**Warning:** values appear in plan output and state, and a verbose MSI log records public property values in clear text on the host. Never put secrets here — use `install_args_wo` (note host command-line visibility still applies there).",
				PlanModifiers:       []planmodifier.List{legacyPackageListRequiresReplaceOnKnownPriorState()},
			},

			"install_args_wo": schema.ListAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				Sensitive:           true,
				WriteOnly:           true,
				Description:         "Write-only extra installer args for secrets (passwords, license keys). Concatenated after install_args at exec time; never persisted in state. Values are still passed on the installer command line (Start-Process -ArgumentList/msiexec) and may be visible to host process auditing (CommandLine, Sysmon event 1, Windows Security event 4688) during install; prefer environment/response files when supported. Requires install_args_wo_version.",
				MarkdownDescription: "Write-only extra installer arguments for secrets (passwords, license keys). Concatenated after `install_args` at exec time; never persisted in state. Immutable (ForceNew). Values are still passed on the installer command line (`Start-Process -ArgumentList`/`msiexec`) and may be visible to host process auditing (`CommandLine`, Sysmon event 1, Windows Security event 4688) during install; prefer environment/response files when supported. Requires `install_args_wo_version`: bump the version and re-apply with the new values to rotate. Changing only the values without bumping the version is a no-op.",
				PlanModifiers:       []planmodifier.List{listplanmodifier.RequiresReplace()},
				Validators: []validator.List{
					listvalidator.AlsoRequires(path.MatchRoot("install_args_wo_version")),
				},
			},

			"install_args_wo_version": schema.Int64Attribute{
				Optional:            true,
				Description:         "Version counter for install_args_wo rotation. Bump to replace the package with new secret args.",
				MarkdownDescription: "Version counter for `install_args_wo` rotation. Bump the version and re-apply with the new values to replace the package. Conventionally starts at `1`. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
					int64validator.AlsoRequires(path.MatchRoot("install_args_wo")),
				},
			},

			"uninstall_args": schema.ListAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				Description:         "Extra args for uninstallation. MSI default ['/x',<product_id>,'/qn','/norestart']; appended to UninstallString for EXE. Updatable in place: changing it only records the new value in state for the next uninstall, without reinstalling the package. Values appear in plan output and state: never put secrets here. The MSI uninstall log is deleted after a successful uninstall unless keep_log is true.",
				MarkdownDescription: "Extra arguments for uninstallation. MSI default `['/x', <product_id>, '/qn', '/norestart']`; appended to `UninstallString` for EXE. **Updatable in place**: changing it only records the new value in state for the next uninstall, without reinstalling the package.\n\n**Warning:** values appear in plan output and state. Never put secrets here: unlike install arguments there is no WriteOnly companion (WriteOnly values are unavailable at destroy time), and a verbose MSI log records public property values.",
			},

			"uninstall_command": schema.StringAttribute{
				Optional:            true,
				Description:         "Explicit EXE uninstall command when registry UninstallString is unreliable. Updatable in place: changing it only records the new value in state for the next uninstall, without reinstalling the package.",
				MarkdownDescription: "Explicit EXE uninstall command when registry `UninstallString` is unreliable. **Updatable in place**: changing it only records the new value in state for the next uninstall, without reinstalling the package.",
			},

			"valid_exit_codes": schema.ListAttribute{
				ElementType:         types.Int64Type,
				Optional:            true,
				Description:         "Exit codes treated as success. Default [0,3010]. Updatable in place (only affects future runs).",
				MarkdownDescription: "Exit codes treated as success. Default `[0, 3010]`. **Updatable in place** (only affects future runs).",
				Validators: []validator.List{
					// The PowerShell install/uninstall pipelines cast every
					// entry with [int]: values outside the int32 range throw
					// mid-script without an Emit-Err envelope and surface as
					// an opaque unknown error at apply time. Reject them at
					// plan time instead. Negative int32 values stay allowed:
					// Windows reports crash codes (e.g. 0xC0000005) as
					// negative int32 via .NET Process.ExitCode.
					listvalidator.ValueInt64sAre(int64validator.Between(-2147483648, 2147483647)),
				},
			},

			"working_directory": schema.StringAttribute{
				Optional:            true,
				Description:         "CWD for the installer process. Defaults to the parent dir of the resolved installer.",
				MarkdownDescription: "Working directory for the installer process. Defaults to the parent directory of the resolved installer. Immutable (ForceNew).",
				PlanModifiers: []planmodifier.String{
					legacyPackageStringRequiresReplaceOnKnownPriorState(),
				},
			},

			"timeout_seconds": schema.Int64Attribute{
				Optional:            true,
				Description:         "Hard timeout for install/uninstall. Default 1800. Updatable in place.",
				MarkdownDescription: "Hard timeout (seconds) for install/uninstall. Default `1800`. **Updatable in place**. Range: 1–86400.",
				Validators: []validator.Int64{
					int64validator.Between(1, 86400),
				},
			},

			"log_path": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Path to MSI /l*v log or EXE stdout/stderr capture. Auto-generated under $env:TEMP\\windows_legacy_package\\ when omitted. Updatable in place. A verbose MSI log records public property values: it is deleted after a successful run unless keep_log is true. A user-supplied log_path that already exists on the host (for exe, a .out/.err sibling too, or a directory at log_path) fails closed with invalid_parameter before the installer runs and is left untouched; remove or rename it (for example a log retained by a previous failed run) or choose a different log_path, then re-apply. The guard is evaluated at Create time on the resolved (absolutized) path; provider-generated paths under $env:TEMP\\windows_legacy_package\\ are exempt. Residual TOCTOU risk: a file created at log_path after the check by a same-trust actor is not covered.",
				MarkdownDescription: "Path to MSI `/l*v` log or EXE stdout/stderr capture. Auto-generated under `$env:TEMP\\windows_legacy_package\\` when omitted. **Updatable in place**. A user-supplied `log_path` that already exists on the host (for `exe`, a `.out`/`.err` sibling too, or a directory at `log_path`) fails closed with `invalid_parameter` before the installer runs and is left untouched; remove or rename it (for example a log retained by a previous failed run) or choose a different `log_path`, then re-apply. The guard is evaluated at Create time on the resolved (absolutized) path; provider-generated paths under `$env:TEMP\\windows_legacy_package\\` are exempt. Residual TOCTOU risk: a file created at `log_path` after the check by a same-trust actor is not covered.\n\n**Warning:** a verbose MSI log records public property values in clear text. The log file is deleted after a successful run unless `keep_log` is `true`, and kept after failure for troubleshooting.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"keep_log": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         "Preserve the installer log file after a successful run. Default false: the log is deleted after success and kept after failure. Set to true to preserve the previous behaviour (log always kept).",
				MarkdownDescription: "Preserve the installer log file after a successful run. Defaults to `false`: the log is deleted after success and kept after failure for troubleshooting. Set to `true` to keep the previous behaviour (log always kept). **Updatable in place** (only affects future runs).",
			},

			"environment": schema.MapAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
				Description: "Extra environment variables injected into the installer process. Updatable in place (recorded for the next installer run; changing it does not rerun the installer). Keys must be non-empty and must not contain '='. " +
					"**Warning:** `Sensitive` only masks display — values persist in state. For secrets (license keys, proxy credentials) use `environment_wo` with `environment_wo_version`, which is merged over this map at installer exec time and never persisted in state.",
				MarkdownDescription: "Extra environment variables injected into the installer process. **Updatable in place** (recorded for the next installer run; changing it does not rerun the installer). Keys must be non-empty and must not contain `=`.\n\n" +
					"**Warning:** `Sensitive` only masks display — values persist in state. For secrets (license keys, proxy credentials) use `environment_wo` with `environment_wo_version`: it is merged **over** this map at installer exec time and never persisted in state.",
			},

			"environment_wo": schema.MapAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "Write-only extra environment variables for secrets (license keys, proxy credentials). Merged OVER `environment` at installer exec time (write-only wins per key); never persisted in state. Requires environment_wo_version. Bumping the version replaces the package (see environment_wo_version). The installer process receives these values in its environment and may expose them (for example by logging its environment); the installer log kept on failure — or after success when `keep_log` is true — may therefore contain them. Keys must be non-empty and must not contain '='.",
				MarkdownDescription: "Write-only extra environment variables for secrets (license keys, proxy credentials). Merged **over** `environment` at installer exec time (write-only wins per key); never persisted in state. Requires `environment_wo_version`.\n\n" +
					"**Rotation semantics (#634):** bumping `environment_wo_version` forces replacement, mirroring `install_args_wo_version` — unlike the plain `environment` map, which records in place for the next run. The environment is only consumed while the installer process runs, and this resource's Update never reruns the installer (it only refreshes the Uninstall-registry state), so an in-place version bump could not apply the new secret anywhere; replacement is what actually delivers the rotated variables to a fresh installer run. Changing only the write-only values without bumping the version is a no-op.\n\n" +
					"**Exposure:** the installer process receives these values in its environment and may expose them (for example by logging its environment). The installer log — kept on failure, and after success when `keep_log` is `true` — may therefore contain values passed via `environment_wo`. Keys must be non-empty and must not contain `=`.",
				PlanModifiers: []planmodifier.Map{mapplanmodifier.RequiresReplace()},
				Validators: []validator.Map{
					mapvalidator.AlsoRequires(path.MatchRoot("environment_wo_version")),
				},
			},

			"environment_wo_version": schema.Int64Attribute{
				Optional:    true,
				Description: "Version counter for environment_wo rotation. Bump the version (and change environment_wo) to replace the package so the installer reruns with the new secret variables. Conventionally starts at 1. Immutable (ForceNew). Setting it for the first time — including the first apply after import, which seeds no version — and removing it also plan a replacement.",
				MarkdownDescription: "Version counter for `environment_wo` rotation. Bump the version and re-apply with the new values to replace the package, so the installer reruns with the new secret variables. Conventionally starts at `1`. **Immutable (ForceNew)** — see `environment_wo` for why rotation replaces instead of updating in place like the plain `environment` map.\n\n" +
					"**First set, import and removal:** because the modifier is the built-in `RequiresReplace` on a known prior state value, setting the version for the first time also plans a replacement — including the first apply after `terraform import`, which seeds no `environment_wo_version` — and removing it plans a replacement too.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
					int64validator.AlsoRequires(path.MatchRoot("environment_wo")),
				},
			},

			"installed_version": schema.StringAttribute{
				Computed:            true,
				Description:         "DisplayVersion read from Uninstall registry (or MSI properties) post-install.",
				MarkdownDescription: "`DisplayVersion` read from the Uninstall registry (or MSI properties) post-install.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"installed": schema.BoolAttribute{
				Computed:            true,
				Description:         "Whether the package is currently detected on the host.",
				MarkdownDescription: "Whether the package is currently detected on the host.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},

			"install_date": schema.StringAttribute{
				Computed:            true,
				Description:         "Install date from registry InstallDate, normalized to ISO-8601 when parseable.",
				MarkdownDescription: "Install date from registry `InstallDate`, normalized to ISO-8601 when parseable.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (Terraform-level wall-clock budget,
			// distinct from the installer-process `timeout_seconds`).
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func (r *windowsLegacyPackageResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.lp = winclient.NewLegacyPackageClient(c)
}

// ConfigValidators enforces cross-attribute spec rules:
//
//   - Exactly one of source_path / source_url must be set.
//   - For installer_type=exe, at least one of display_name_pattern or
//     uninstall_command must be set (plan-time validator below; Create
//     re-checks as defence in depth).
//   - environment/environment_wo keys must be non-empty with no '='.
func (r *windowsLegacyPackageResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.ExactlyOneOf(
			path.MatchRoot("source_path"),
			path.MatchRoot("source_url"),
		),
		// Source integrity: an http:// installer URL without a pinned
		// checksum is a remote-code-execution vector (issue #175).
		legacyPackageSourceValidator{},
		legacyPackageDisplayNameMatchValidator{},
		legacyPackageExeDiscoveryValidator{},
		legacyPackageEnvironmentKeyValidator{},
	}
}

// legacyPackageSourceValidator enforces download integrity coherence:
//
//   - source_url with an http:// scheme REQUIRES checksum (error): over
//     plaintext HTTP anyone on the network path can substitute the
//     installer, which is then executed as the SSH user (typically an
//     administrator).
//   - source_url without any checksum warns even over HTTPS: a compromised
//     mirror or account could otherwise ship a trojaned installer unnoticed.
//     When WINDOWS_REQUIRE_CHECKSUM is set to 1/true/yes, the missing
//     checksum is rejected as an error instead, even over HTTPS.
//   - md5:/sha1: checksums warn: both are broken for integrity purposes;
//     prefer sha256/sha512 (removal is reserved for a future minor).
//     When WINDOWS_REQUIRE_CHECKSUM is set to 1/true/yes, md5/sha1 are
//     rejected as errors.
type legacyPackageSourceValidator struct{}

func (v legacyPackageSourceValidator) Description(_ context.Context) string {
	return "validates source_url/checksum integrity coherence"
}

func (v legacyPackageSourceValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// strictChecksumMode reports whether WINDOWS_REQUIRE_CHECKSUM opts into
// strict checksum enforcement (value 1/true/yes, case-insensitive).
func strictChecksumMode() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("WINDOWS_REQUIRE_CHECKSUM"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func (v legacyPackageSourceValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsLegacyPackageModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if cfg.SourceURL.IsNull() || cfg.SourceURL.IsUnknown() {
		return
	}
	rawURL := cfg.SourceURL.ValueString()
	if rawURL == "" {
		return
	}

	checksumMissing := cfg.Checksum.IsNull() || cfg.Checksum.IsUnknown() || strings.TrimSpace(cfg.Checksum.ValueString()) == ""

	// URL schemes are case-insensitive; match http:// regardless of case.
	if strings.HasPrefix(strings.ToLower(rawURL), "http://") {
		if checksumMissing {
			resp.Diagnostics.AddAttributeError(path.Root("checksum"),
				"Checksum is required for http:// source_url",
				"An installer fetched over plaintext HTTP without a pinned checksum can be substituted by "+
					"anyone on the network path and is then executed as the SSH user (typically an administrator). "+
					"Set checksum (prefer sha256 or sha512) or switch source_url to https://.")
			return
		}
	} else if checksumMissing {
		if strictChecksumMode() {
			resp.Diagnostics.AddAttributeError(path.Root("source_url"),
				"Checksum is required when WINDOWS_REQUIRE_CHECKSUM is set",
				"WINDOWS_REQUIRE_CHECKSUM opts into strict mode: source_url without checksum is rejected "+
					"even over HTTPS. Pin checksum (sha256 or sha512).")
		} else {
			resp.Diagnostics.AddAttributeWarning(path.Root("source_url"),
				"Unpinned source_url",
				"Without checksum the downloaded installer is executed without integrity verification. "+
					"Pin checksum (prefer sha256 or sha512) so a compromised mirror or account cannot ship "+
					"a trojaned installer unnoticed.")
		}
	}

	if !checksumMissing {
		algo, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(cfg.Checksum.ValueString())), ":")
		if algo == "md5" || algo == "sha1" {
			if strictChecksumMode() {
				resp.Diagnostics.AddAttributeError(path.Root("checksum"),
					"Weak checksum algorithm rejected when WINDOWS_REQUIRE_CHECKSUM is set",
					"md5 and sha1 are cryptographically broken for integrity purposes and are rejected "+
						"in strict mode (WINDOWS_REQUIRE_CHECKSUM). Use sha256 or sha512.")
			} else {
				resp.Diagnostics.AddAttributeWarning(path.Root("checksum"),
					"Weak checksum algorithm",
					"md5 and sha1 are cryptographically broken for integrity purposes and are deprecated; "+
						"they will be rejected in a future minor version. Use sha256 or sha512.")
			}
		}
	}
}

// legacyPackageDisplayNameMatchValidator enforces display_name_match /
// display_name_pattern coherence (issue #405):
//
//   - display_name_match set explicitly in config while display_name_pattern
//     is null requires an error (a mode without a pattern is meaningless).
//     The config value is checked, not the plan value: the schema default
//     ("legacy") fills the plan even when the user sets nothing. Ignored
//     when installer_type is "msi" (the mode is not evaluated for MSI).
//   - display_name_pattern containing regex-only metacharacters while the
//     mode is legacy/unset warns that wildcard and regex disagree and
//     suggests an explicit mode.
type legacyPackageDisplayNameMatchValidator struct{}

func (v legacyPackageDisplayNameMatchValidator) Description(_ context.Context) string {
	return "validates display_name_match/display_name_pattern coherence"
}

func (v legacyPackageDisplayNameMatchValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// lpRegexOnlyMetachars are .NET regex metacharacters that are literal under
// -like (apart from * ? [ ] which are wildcard syntax): their presence in a
// legacy-mode pattern means wildcard and regex evaluation may disagree.
const lpRegexOnlyMetachars = ".+()^${}|\\"

func (v legacyPackageDisplayNameMatchValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var matchMode types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("display_name_match"), &matchMode)...)
	var pattern types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("display_name_pattern"), &pattern)...)
	var installerType types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("installer_type"), &installerType)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !installerType.IsNull() && !installerType.IsUnknown() && installerType.ValueString() == "msi" {
		return
	}
	matchSet := !matchMode.IsNull() && !matchMode.IsUnknown() && strings.TrimSpace(matchMode.ValueString()) != ""
	patternSet := !pattern.IsNull() && !pattern.IsUnknown() && strings.TrimSpace(pattern.ValueString()) != ""
	if matchSet && !patternSet {
		resp.Diagnostics.AddAttributeError(path.Root("display_name_match"),
			"Display_name_match requires display_name_pattern",
			"display_name_match selects how display_name_pattern is evaluated, so it must not be set when display_name_pattern is null. Either set display_name_pattern or remove display_name_match.")
		return
	}
	if !patternSet {
		return
	}
	mode := ""
	if matchSet {
		mode = strings.ToLower(strings.TrimSpace(matchMode.ValueString()))
	}
	if mode == "" || mode == "legacy" {
		if strings.ContainsAny(strings.TrimSpace(pattern.ValueString()), lpRegexOnlyMetachars) {
			resp.Diagnostics.AddAttributeWarning(path.Root("display_name_pattern"),
				"Ambiguous display_name_pattern",
				"display_name_pattern contains characters that are regex metacharacters but literal under wildcard matching, so -like and -match may disagree under the default legacy mode. Set display_name_match explicitly to wildcard, regex or exact.")
		}
	}
}

// legacyPackageExeDiscoveryValidator enforces EXE discovery coherence
// at plan time (#553): installer_type="exe" requires display_name_pattern
// or uninstall_command. Create has always rejected the neither-set
// combination, but since #553 both attributes are removable in place,
// so without this validator an in-place edit could persist a config
// that only fails at the next recreate. Unknown values skip validation
// (undecidable at plan time).
type legacyPackageExeDiscoveryValidator struct{}

func (v legacyPackageExeDiscoveryValidator) Description(_ context.Context) string {
	return "validates installer_type=exe discovery inputs (display_name_pattern or uninstall_command)"
}

func (v legacyPackageExeDiscoveryValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v legacyPackageExeDiscoveryValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var installerType, pattern, command types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("installer_type"), &installerType)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("display_name_pattern"), &pattern)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("uninstall_command"), &command)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if installerType.IsNull() || installerType.IsUnknown() || installerType.ValueString() != "exe" {
		return
	}
	if pattern.IsUnknown() || command.IsUnknown() {
		return
	}
	patternSet := !pattern.IsNull() && strings.TrimSpace(pattern.ValueString()) != ""
	commandSet := !command.IsNull() && strings.TrimSpace(command.ValueString()) != ""
	if !patternSet && !commandSet {
		resp.Diagnostics.AddAttributeError(path.Root("display_name_pattern"),
			"EXE installs require display_name_pattern or uninstall_command",
			"installer_type = \"exe\" requires either display_name_pattern (to locate the install in the Uninstall registry) or uninstall_command (an explicit uninstall command) to be set.")
	}
}

// legacyPackageEnvironmentKeyValidator rejects invalid environment
// variable names in `environment` and `environment_wo` at config-validation
// time (#634 review): an empty key, or a key containing '=', makes
// [Environment]::SetEnvironmentVariable throw on the host mid-loop. The
// host script also guards this (try/catch + snapshot restore before
// Emit-Err) so every caller — including state/import paths that bypass
// config validation — stays safe; this validator fails fast with a clear
// provider-side diagnostic. Unknown/null maps skip validation. Only the
// key (a variable name, never a value) is named in the diagnostic.
type legacyPackageEnvironmentKeyValidator struct{}

func (v legacyPackageEnvironmentKeyValidator) Description(_ context.Context) string {
	return "validates environment/environment_wo keys are non-empty and contain no '='"
}

func (v legacyPackageEnvironmentKeyValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v legacyPackageEnvironmentKeyValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	for _, attrName := range []string{"environment", "environment_wo"} {
		var m types.Map
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(attrName), &m)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if m.IsNull() || m.IsUnknown() {
			continue
		}
		keys := make([]string, 0, len(m.Elements()))
		for k := range m.Elements() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "" {
				resp.Diagnostics.AddAttributeError(path.Root(attrName),
					"Invalid environment variable name",
					"Environment variable names in `"+attrName+"` must not be empty: [Environment]::SetEnvironmentVariable rejects an empty name on the host.")
				continue
			}
			if strings.Contains(k, "=") {
				resp.Diagnostics.AddAttributeError(path.Root(attrName),
					"Invalid environment variable name",
					"Environment variable name "+fmt.Sprintf("%q", k)+" in `"+attrName+"` must not contain '=': [Environment]::SetEnvironmentVariable rejects such a name on the host.")
			}
		}
	}
}

// ---------------------------------------------------------------------------
// State upgrade (issue #405: display_name_match added, defaults to legacy)
// ---------------------------------------------------------------------------

// windowsLegacyPackageModelV0 is the prior (v0) state shape, which lacks the
// display_name_match attribute.
type windowsLegacyPackageModelV0 struct {
	ID                   types.String   `tfsdk:"id"`
	Name                 types.String   `tfsdk:"name"`
	InstallerType        types.String   `tfsdk:"installer_type"`
	SourcePath           types.String   `tfsdk:"source_path"`
	SourceURL            types.String   `tfsdk:"source_url"`
	Checksum             types.String   `tfsdk:"checksum"`
	InsecureSkipVerify   types.Bool     `tfsdk:"insecure_skip_verify"`
	ProductID            types.String   `tfsdk:"product_id"`
	DisplayNamePattern   types.String   `tfsdk:"display_name_pattern"`
	InstallArgs          types.List     `tfsdk:"install_args"`
	InstallArgsWO        types.List     `tfsdk:"install_args_wo"`
	InstallArgsWOVersion types.Int64    `tfsdk:"install_args_wo_version"`
	UninstallArgs        types.List     `tfsdk:"uninstall_args"`
	UninstallCommand     types.String   `tfsdk:"uninstall_command"`
	ValidExitCodes       types.List     `tfsdk:"valid_exit_codes"`
	WorkingDirectory     types.String   `tfsdk:"working_directory"`
	TimeoutSeconds       types.Int64    `tfsdk:"timeout_seconds"`
	LogPath              types.String   `tfsdk:"log_path"`
	KeepLog              types.Bool     `tfsdk:"keep_log"`
	Environment          types.Map      `tfsdk:"environment"`
	InstalledVersion     types.String   `tfsdk:"installed_version"`
	Installed            types.Bool     `tfsdk:"installed"`
	InstallDate          types.String   `tfsdk:"install_date"`
	Timeouts             timeouts.Value `tfsdk:"timeouts"`
}

// windowsLegacyPackagePriorSchemaV0 returns the v0 schema: the current
// schema without the display_name_match attribute (added in v1) and
// without the #634 environment_wo attributes (added after v1; v1 state
// gains them as null without a version bump, like install_args_wo).
func windowsLegacyPackagePriorSchemaV0(ctx context.Context) *schema.Schema {
	r := &windowsLegacyPackageResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, resp)
	s := resp.Schema
	s.Version = 0
	delete(s.Attributes, "display_name_match")
	delete(s.Attributes, "environment_wo")
	delete(s.Attributes, "environment_wo_version")
	return &s
}

// UpgradeState maps prior state versions to the current shape.
func (r *windowsLegacyPackageResource) UpgradeState(ctx context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {
			PriorSchema:   windowsLegacyPackagePriorSchemaV0(ctx),
			StateUpgrader: upgradeWindowsLegacyPackageStateV0ToV1,
		},
	}
}

// upgradeWindowsLegacyPackageStateV0ToV1 copies every v0 field into the
// current (v1) state shape, defaulting display_name_match to "legacy" so
// existing state converges with zero diff (legacy reproduces the v0 union).
func upgradeWindowsLegacyPackageStateV0ToV1(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
	var prior windowsLegacyPackageModelV0
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	upgraded := windowsLegacyPackageModel{
		ID:                   prior.ID,
		Name:                 prior.Name,
		InstallerType:        prior.InstallerType,
		SourcePath:           prior.SourcePath,
		SourceURL:            prior.SourceURL,
		Checksum:             prior.Checksum,
		InsecureSkipVerify:   prior.InsecureSkipVerify,
		ProductID:            prior.ProductID,
		DisplayNamePattern:   prior.DisplayNamePattern,
		DisplayNameMatch:     types.StringValue("legacy"),
		InstallArgs:          prior.InstallArgs,
		InstallArgsWO:        prior.InstallArgsWO,
		InstallArgsWOVersion: prior.InstallArgsWOVersion,
		UninstallArgs:        prior.UninstallArgs,
		UninstallCommand:     prior.UninstallCommand,
		ValidExitCodes:       prior.ValidExitCodes,
		WorkingDirectory:     prior.WorkingDirectory,
		TimeoutSeconds:       prior.TimeoutSeconds,
		LogPath:              prior.LogPath,
		KeepLog:              prior.KeepLog,
		Environment:          prior.Environment,
		EnvironmentWO:        types.MapNull(types.StringType),
		EnvironmentWOVersion: types.Int64Null(),
		InstalledVersion:     prior.InstalledVersion,
		Installed:            prior.Installed,
		InstallDate:          prior.InstallDate,
		Timeouts:             prior.Timeouts,
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &upgraded)...)
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

// Create runs the installer end-to-end: source resolution (local path or URL
// download), checksum verification, MSI ProductCode extraction (when needed),
// installer execution under timeout, exit-code validation, and state read-
// back from the Uninstall registry hives.
func (r *windowsLegacyPackageResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsLegacyPackageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, dt := plan.Timeouts.Create(ctx, lpDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	input, d := r.modelToInput(ctx, plan)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	// WriteOnly values are null in the plan handed to ApplyResourceChange,
	// so they must come from req.Config first (windows_certificate
	// pfx_base64_wo precedent); the plan value is still consulted as a
	// fallback for callers that bypass Config (unit tests driving Plan only).
	var cfgModel windowsLegacyPackageModel
	configProvided := !req.Config.Raw.IsNull()
	if configProvided {
		resp.Diagnostics.Append(req.Config.Get(ctx, &cfgModel)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	woArgs, wd := effectiveLegacyPackageInstallArgsWO(ctx, plan, cfgModel)
	resp.Diagnostics.Append(wd...)
	if resp.Diagnostics.HasError() {
		return
	}
	input.InstallArgsWO = woArgs

	// #634: same config-first overlay for the write-only environment; the
	// winclient merges it OVER the plain environment map at exec time.
	woEnv, wd := effectiveLegacyPackageEnvironmentWO(ctx, plan, cfgModel)
	resp.Diagnostics.Append(wd...)
	if resp.Diagnostics.HasError() {
		return
	}
	input.EnvironmentWO = woEnv

	// log_path discrimination (#623 review): modelToInput copies the plan
	// value verbatim, and UseStateForUnknown fills an omitted log_path
	// with the prior state value in the plan — on a replacement Create
	// that resurrects the previously generated TEMP path as if it were
	// user-supplied, so the host-side ownership guard would fire on the
	// provider's own retained log (e.g. after a keep_log=true run)
	// after Delete already uninstalled, failing the replacement
	// mid-apply. Discriminate on the config, not the plan: when
	// log_path is omitted from config (null/unknown), pass "" so the
	// host script generates a fresh provider-owned path (guard-exempt,
	// always a fresh stamp); applyState then records that fresh path,
	// exactly as on a first-time Create with log_path omitted. An
	// explicit config value passes through unchanged and the guard
	// applies to it. Callers that bypass Config (unit tests driving
	// Plan only, Raw null) keep the planned value as a fallback,
	// mirroring the install_args_wo overlay above. Update needs no
	// equivalent: the client Update is Read-only and never forwards
	// log_path to an installer run.
	if configProvided && (cfgModel.LogPath.IsNull() || cfgModel.LogPath.IsUnknown()) {
		input.LogPath = ""
	}

	tflog.Debug(ctx, "windows_legacy_package Create", map[string]interface{}{
		"installer_type":  input.InstallerType,
		"source_path":     input.SourcePath,
		"source_url":      input.SourceURL,
		"product_id":      plan.ProductID.ValueString(),
		"display_pattern": input.DisplayNamePattern,
	})

	// installer_type=exe requires display_name_pattern OR uninstall_command
	// (cross-attribute conditional rule, validated at apply time because TPF
	// lacks a native conditional validator on a sibling enum value).
	if input.InstallerType == "exe" && input.DisplayNamePattern == "" && input.UninstallCommand == "" {
		resp.Diagnostics.AddError(
			"Invalid configuration",
			"installer_type=\"exe\" requires either display_name_pattern or uninstall_command to be set.",
		)
		return
	}

	state, err := r.lp.Create(ctx, input)
	if err != nil {
		// Partial failure (ADR-0012): the installer may have run and the
		// package may already be detected in the Uninstall registry.
		// Persist the observed state so the resource is tainted rather
		// than dropped from state. A nil state stays error-only.
		if state != nil {
			r.applyState(&plan, state)
			plan.EnvironmentWO = types.MapNull(types.StringType)
			resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		}
		addLPDiag(&resp.Diagnostics, err, "Create")
		return
	}
	if state == nil {
		resp.Diagnostics.AddError(
			operationFailedTitleWithReason("Create", "windows_legacy_package", "package not detected after install"),
			"The installer reported success but the package could not be detected in the Uninstall registry hives.",
		)
		return
	}

	r.applyState(&plan, state)
	// #634: the write-only environment must never reach state (it is null
	// in a real plan; nullify defensively for plan-driven callers).
	plan.EnvironmentWO = types.MapNull(types.StringType)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes the computed attributes from the Uninstall registry hives.
// When the entry is gone (manual uninstall, drift), the resource is removed
// from state so Terraform schedules re-create on the next apply.
func (r *windowsLegacyPackageResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsLegacyPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	readTimeout, diags := state.Timeouts.Read(ctx, lpDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	id := state.ID.ValueString()
	if id == "" {
		// Nothing to refresh (fresh import edge-case).
		return
	}

	tflog.Debug(ctx, "windows_legacy_package Read", map[string]interface{}{"id": id})

	remote, err := r.lp.Read(ctx, id)
	if err != nil {
		addLPDiag(&resp.Diagnostics, err, "Read")
		return
	}
	if remote == nil {
		tflog.Debug(ctx, "windows_legacy_package Read found no uninstall entry", map[string]interface{}{"id": id})
		// Drift: the package was removed out of band.
		resp.State.RemoveResource(ctx)
		return
	}
	tflog.Debug(ctx, "windows_legacy_package Read refreshed", map[string]interface{}{
		"id": id, "installed": remote.Installed, "installed_version": remote.InstalledVersion,
	})

	r.applyState(&state, remote)
	// #634: write-only values are never read back into state.
	state.EnvironmentWO = types.MapNull(types.StringType)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update applies the in-place mutable attributes (valid_exit_codes,
// timeout_seconds, log_path, environment, and the uninstall-time inputs
// uninstall_args / uninstall_command / display_name_pattern, which only
// parameterise a future uninstall or discovery — #553: correcting a
// wrong uninstall command must not plan a replacement whose Delete step
// would run the old, wrong command from state). All other attributes
// are ForceNew at the schema level and never reach this method. No
// Windows action is required: the new values affect future invocations
// only. The current observed state is refreshed via the client's Read
// helper to keep the computed attributes consistent.
func (r *windowsLegacyPackageResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsLegacyPackageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var prior windowsLegacyPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, dt := plan.Timeouts.Update(ctx, lpDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	input, d := r.modelToInput(ctx, plan)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := prior.ID.ValueString()
	tflog.Debug(ctx, "windows_legacy_package Update", map[string]interface{}{
		"id":             id,
		"installer_type": input.InstallerType,
	})
	remote, err := r.lp.Update(ctx, id, input)
	if err != nil {
		// Partial failure (ADR-0012): persist the observed registry state
		// so the resource keeps its partial state rather than staying at
		// prior state. A nil state stays error-only. Non-observed mutable
		// fields (valid_exit_codes, timeout_seconds, environment, log_path,
		// keep_log) are restored from prior state: the in-place change may not have
		// applied, so the plan values must not overwrite the last-applied
		// configuration. The uninstall-time inputs (uninstall_args,
		// uninstall_command, display_name_pattern) are deliberately NOT
		// restored (#553): they are never applied remotely, only
		// recorded for the next uninstall, so persisting the planned
		// (corrected) value is the point of the in-place correction —
		// a later destroy must use the corrected command even when this
		// update failed for an unrelated reason.
		if remote != nil {
			plan.ID = prior.ID
			if plan.ProductID.IsUnknown() || plan.ProductID.IsNull() {
				plan.ProductID = prior.ProductID
			}
			plan.InstalledVersion = types.StringValue(remote.InstalledVersion)
			plan.Installed = types.BoolValue(remote.Installed)
			plan.InstallDate = types.StringValue(remote.InstallDate)
			plan.ValidExitCodes = prior.ValidExitCodes
			plan.TimeoutSeconds = prior.TimeoutSeconds
			plan.Environment = prior.Environment
			plan.EnvironmentWO = types.MapNull(types.StringType)
			plan.LogPath = prior.LogPath
			plan.KeepLog = prior.KeepLog
			resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		}
		addLPDiag(&resp.Diagnostics, err, "Update")
		return
	}
	// Preserve the stable identifier and the user-set log_path / product_id
	// from the plan so the in-place update is reflected in state.
	plan.ID = prior.ID
	if plan.ProductID.IsUnknown() || plan.ProductID.IsNull() {
		plan.ProductID = prior.ProductID
	}
	if remote != nil {
		// Refresh observable computed attributes from the registry.
		plan.InstalledVersion = types.StringValue(remote.InstalledVersion)
		plan.Installed = types.BoolValue(remote.Installed)
		plan.InstallDate = types.StringValue(remote.InstallDate)
	} else {
		// Package not detected — preserve prior computed values to avoid
		// nullifying state on a transient registry hiccup.
		plan.InstalledVersion = prior.InstalledVersion
		plan.Installed = prior.Installed
		plan.InstallDate = prior.InstallDate
	}
	// log_path is updatable in place: keep the planned value (auto-generated
	// log paths are treated as UseStateForUnknown by the schema).
	if plan.LogPath.IsUnknown() {
		plan.LogPath = prior.LogPath
	}

	// #634: write-only values never reach state.
	plan.EnvironmentWO = types.MapNull(types.StringType)

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete uninstalls the package. MSI uses msiexec /x; EXE prefers
// uninstall_command and falls back to the registry UninstallString
// (QuietUninstallString preferred). Idempotent: a missing entry is treated
// as success.
func (r *windowsLegacyPackageResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsLegacyPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, dt := state.Timeouts.Delete(ctx, lpDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	if id == "" {
		return
	}
	tflog.Debug(ctx, "windows_legacy_package Delete", map[string]interface{}{
		"id":             id,
		"installer_type": state.InstallerType.ValueString(),
	})
	delInput, d := r.modelToInput(ctx, state)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.lp.Delete(ctx, id, delInput); err != nil {
		addLPDiag(&resp.Diagnostics, err, "Delete")
		return
	}
}

// ImportState seeds the state with the supplied id (ProductCode GUID for MSI
// or exact DisplayName for EXE). The next Read populates all computed
// attributes. User-set configuration attributes (source_*, install_args, ...)
// are unknown at import time and must be re-supplied via the Terraform config
// to avoid plan drift.
//
// The schema defaults that are not observable on the host
// (display_name_match="legacy", keep_log=false) are seeded here as well:
// Read cannot populate them, and leaving them null would render a perpetual
// post-import diff (plan null -> default on every run).
func (r *windowsLegacyPackageResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			"Import ID must be a non-empty MSI ProductCode GUID (e.g. \"{01234567-89AB-CDEF-0123-456789ABCDEF}\") or the exact EXE DisplayName.",
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("display_name_match"), "legacy")...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("keep_log"), false)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// effectiveLegacyPackageInstallArgsWO resolves the WriteOnly install_args_wo
// values for Create from the already-decoded plan and config models.
// WriteOnly values are null in the plan handed to ApplyResourceChange, so
// the config model wins (windows_certificate effectiveCertificatePFX
// precedent); the plan value is a fallback for callers that bypass Config
// (unit tests driving Plan only). The returned slice is nil when unset.
func effectiveLegacyPackageInstallArgsWO(ctx context.Context, plan, config windowsLegacyPackageModel) ([]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	for _, m := range []windowsLegacyPackageModel{config, plan} {
		if m.InstallArgsWO.IsNull() || m.InstallArgsWO.IsUnknown() {
			continue
		}
		var v []string
		diags.Append(m.InstallArgsWO.ElementsAs(ctx, &v, false)...)
		if diags.HasError() {
			return nil, diags
		}
		return v, diags
	}
	return nil, diags
}

// effectiveLegacyPackageEnvironmentWO resolves the WriteOnly environment_wo
// values for Create from the already-decoded plan and config models (#634,
// effectiveLegacyPackageInstallArgsWO precedent): config wins (WriteOnly
// values are null in the plan handed to ApplyResourceChange); the plan
// value is a fallback for callers that bypass Config (unit tests driving
// Plan only). The returned map is nil when unset. The winclient merges it
// OVER the plain environment map at installer exec time.
func effectiveLegacyPackageEnvironmentWO(ctx context.Context, plan, config windowsLegacyPackageModel) (map[string]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	for _, m := range []windowsLegacyPackageModel{config, plan} {
		if m.EnvironmentWO.IsNull() || m.EnvironmentWO.IsUnknown() {
			continue
		}
		v := map[string]string{}
		diags.Append(m.EnvironmentWO.ElementsAs(ctx, &v, false)...)
		if diags.HasError() {
			return nil, diags
		}
		return v, diags
	}
	return nil, diags
}

// modelToInput converts the Terraform plan/state model into the LegacyPackageInput
// consumed by the winclient. List/map values are unmarshalled element-by-element
// to preserve typed semantics; null and unknown collections are flattened to
// empty slices/maps so the JSON payload is stable. WriteOnly install_args_wo
// and environment_wo are NOT read here: they are null in the plan handed to
// ApplyResourceChange and are overlaid from req.Config by
// effectiveLegacyPackageInstallArgsWO / effectiveLegacyPackageEnvironmentWO.
func (r *windowsLegacyPackageResource) modelToInput(ctx context.Context, m windowsLegacyPackageModel) (winclient.LegacyPackageInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	in := winclient.LegacyPackageInput{
		Name:               m.Name.ValueString(),
		InstallerType:      m.InstallerType.ValueString(),
		SourcePath:         m.SourcePath.ValueString(),
		SourceURL:          m.SourceURL.ValueString(),
		Checksum:           m.Checksum.ValueString(),
		InsecureSkipVerify: m.InsecureSkipVerify.ValueBool(),
		ProductID:          m.ProductID.ValueString(),
		DisplayNamePattern: m.DisplayNamePattern.ValueString(),
		DisplayNameMatch:   m.DisplayNameMatch.ValueString(),
		UninstallCommand:   m.UninstallCommand.ValueString(),
		WorkingDirectory:   m.WorkingDirectory.ValueString(),
		LogPath:            m.LogPath.ValueString(),
		KeepLog:            m.KeepLog.ValueBool(),
		TimeoutSeconds:     m.TimeoutSeconds.ValueInt64(),
	}

	if !m.InstallArgs.IsNull() && !m.InstallArgs.IsUnknown() {
		var v []string
		diags.Append(m.InstallArgs.ElementsAs(ctx, &v, false)...)
		in.InstallArgs = v
	}
	if !m.UninstallArgs.IsNull() && !m.UninstallArgs.IsUnknown() {
		var v []string
		diags.Append(m.UninstallArgs.ElementsAs(ctx, &v, false)...)
		in.UninstallArgs = v
	}
	if !m.ValidExitCodes.IsNull() && !m.ValidExitCodes.IsUnknown() {
		var v []int64
		diags.Append(m.ValidExitCodes.ElementsAs(ctx, &v, false)...)
		in.ValidExitCodes = v
	}
	if !m.Environment.IsNull() && !m.Environment.IsUnknown() {
		v := map[string]string{}
		diags.Append(m.Environment.ElementsAs(ctx, &v, false)...)
		in.Environment = v
	}
	return in, diags
}

// applyState writes the observed remote state into the Terraform model,
// keeping the user-supplied attributes untouched.
func (r *windowsLegacyPackageResource) applyState(m *windowsLegacyPackageModel, s *winclient.LegacyPackageState) {
	m.ID = types.StringValue(s.ID)
	// Preserve the configured/state spelling of product_id when it denotes
	// the same GUID modulo hex casing: product_id is ForceNew, so writing
	// the host-reported casing into state would force a perpetual
	// replacement on the next plan for any explicit config whose casing
	// differs from the host's. An omitted product_id (null/unknown plan)
	// or a different GUID falls back to the host-reported value.
	productID := s.ProductID
	if prior := m.ProductID.ValueString(); !m.ProductID.IsNull() && !m.ProductID.IsUnknown() &&
		prior != "" && strings.EqualFold(prior, s.ProductID) {
		productID = prior
	}
	m.ProductID = types.StringValue(productID)
	if s.LogPath != "" {
		m.LogPath = types.StringValue(s.LogPath)
	} else if m.LogPath.IsNull() || m.LogPath.IsUnknown() {
		m.LogPath = types.StringValue("")
	}
	m.InstalledVersion = types.StringValue(s.InstalledVersion)
	m.Installed = types.BoolValue(s.Installed)
	m.InstallDate = types.StringValue(s.InstallDate)
}

// addLPDiag translates a *winclient.LegacyPackageError into a Terraform error
// diagnostic. Context entries are appended in deterministic (sorted) order.
func addLPDiag(diags *diag.Diagnostics, err error, op string) {
	var le *winclient.LegacyPackageError
	if errors.As(err, &le) {
		summary := fmt.Sprintf("%s [%s]", operationFailedTitle(op, "windows_legacy_package"), le.Kind)
		detail := le.Message
		if le.Cause != nil {
			detail += ": " + le.Cause.Error()
		}
		if len(le.Context) > 0 {
			keys := make([]string, 0, len(le.Context))
			for k := range le.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, k+"="+le.Context[k])
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(
		operationFailedTitle(op, "windows_legacy_package"),
		err.Error(),
	)
}
