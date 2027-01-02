// Package provider contains the Terraform resource implementation for
// windows_local_user.
//
// Spec alignment: windows_local_user spec v1 (2026-04-25).
// Framework:      terraform-plugin-framework v1.13.0.
//
// Design notes:
//   - The Terraform resource ID is the user SID (ADR-LU-1), stable across renames.
//   - name changes trigger Rename-LocalUser -SID in place (EC-5, no ForceNew).
//   - Built-in accounts (RID 500/501/503/504) cannot be destroyed (ADR-LU-2, EC-2).
//   - Password is Sensitive only (ADR-LU-3, TPF v1.13.0 constraint); injected via
//     stdin, never in script body or logs.
//   - Import accepts SID ("S-" prefix) or SAM name (EC-11).
//   - account_never_expires=true conflicts with account_expires (EC-14).
//   - account_expires must be in the future at Create time (EC-13).
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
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
	_ resource.Resource                     = (*windowsLocalUserResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsLocalUserResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsLocalUserResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsLocalUserResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsLocalUserResource)(nil)
)

// NewWindowsLocalUserResource is the constructor registered in provider.go.
func NewWindowsLocalUserResource() resource.Resource {
	return &windowsLocalUserResource{}
}

// windowsLocalUserResource is the TPF resource type for windows_local_user.
type windowsLocalUserResource struct {
	user winclient.LocalUserClient
}

// localUserDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Account operations (password
// set, profile handling, forced removal) issue blocking Win32 calls that
// can stall on an unhealthy host; every CRUD handler bounds its work with
// this default so a stalled session surfaces a timeout diagnostic instead
// of blocking Terraform forever (issue #133).
const localUserDefaultTimeout = 10 * time.Minute

// ---------------------------------------------------------------------------
// windowsLocalUserModel — Terraform state / plan model
// ---------------------------------------------------------------------------

// windowsLocalUserModel is the Terraform state/plan model for windows_local_user.
// Field tags match the snake_case attribute names in the schema.
//
// Password handling — two mutually-exclusive paths (TPF v1.14+ WriteOnly):
//
//   - `password` (legacy, deprecated): Sensitive but persisted in state. The
//     value lands in `terraform.tfstate` (encrypted at rest by the backend
//     when so configured, but readable by anyone with state access).
//     Preserved verbatim from prior state on every Read because Windows
//     cannot return the plaintext (ADR-LU-3).
//   - `password_wo` (recommended, WriteOnly since Tier 3): the value
//     transits via Config/Plan but is **never written to state**. Triggers
//     rotation through the existing `password_wo_version` counter, which
//     IS persisted (the version, not the password).
//
// At most one of the two attributes may be set per the ConfigValidator on
// the resource. Both share the same `password_wo_version` mechanism for
// rotation detection during Update.
type windowsLocalUserModel struct {
	ID                          types.String   `tfsdk:"id"`
	SID                         types.String   `tfsdk:"sid"`
	Name                        types.String   `tfsdk:"name"`
	FullName                    types.String   `tfsdk:"full_name"`
	Description                 types.String   `tfsdk:"description"`
	Password                    types.String   `tfsdk:"password"`
	PasswordWO                  types.String   `tfsdk:"password_wo"`
	PasswordWoVersion           types.Int64    `tfsdk:"password_wo_version"`
	Enabled                     types.Bool     `tfsdk:"enabled"`
	PasswordNeverExpires        types.Bool     `tfsdk:"password_never_expires"`
	UserMayNotChangePassword    types.Bool     `tfsdk:"user_may_not_change_password"`
	AccountNeverExpires         types.Bool     `tfsdk:"account_never_expires"`
	AccountExpires              types.String   `tfsdk:"account_expires"`
	LastLogon                   types.String   `tfsdk:"last_logon"`
	PasswordLastSet             types.String   `tfsdk:"password_last_set"`
	PrincipalSource             types.String   `tfsdk:"principal_source"`
	UnsafeAllowLastAdminRemoval types.Bool     `tfsdk:"unsafe_allow_last_admin_removal"`
	Timeouts                    timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Schema validators
// ---------------------------------------------------------------------------

// localUserNameRegex enforces structural constraints for Windows local SAM
// account names (EC-10): 1..20 characters, none of which are the forbidden
// characters / \ [ ] : ; | = , + * ? < > " or C0/C1 controls and DEL
// (a truncated or multi-line SAM name would corrupt identity at apply time,
// so they fail fast here instead).
//
// Written as a double-quoted Go string (NOT a raw backtick string) to avoid
// the backtick-truncation issue documented in ADR-LU-5 / ADR-LG-9.
var localUserNameRegex = regexp.MustCompile(
	"^[^/\\\\\\[\\]:;|=,+*?<>\"\x00-\x1f\x7f]{1,20}$",
)

// localUserNameValidator enforces whitespace rules for the name attribute (EC-10).
type localUserNameValidator struct{}

// Description returns a plain-text description.
func (localUserNameValidator) Description(_ context.Context) string {
	return "must not consist solely of whitespace and must not start or end with a space"
}

// MarkdownDescription returns a Markdown description.
func (v localUserNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString enforces whitespace constraints for the name attribute.
func (localUserNameValidator) ValidateString(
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
			"Invalid local user name",
			fmt.Sprintf("name %q consists solely of whitespace characters, "+
				"which Windows rejects as a local SAM account name (EC-10)", val),
		)
		return
	}
	if len(val) > 0 && (val[0] == ' ' || val[len(val)-1] == ' ') {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid local user name",
			fmt.Sprintf("name %q must not start or end with a space (EC-10)", val),
		)
	}
}

// rfc3339Validator validates that a string attribute is a valid RFC3339 timestamp.
type rfc3339Validator struct{}

// Description returns a plain-text description.
func (rfc3339Validator) Description(_ context.Context) string {
	return "must be a valid RFC3339 timestamp (e.g. \"2027-12-31T23:59:59Z\")"
}

// MarkdownDescription returns a Markdown description.
func (v rfc3339Validator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString validates the RFC3339 format of account_expires.
func (rfc3339Validator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if val == "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid RFC3339 timestamp",
			"account_expires must not be empty; omit the attribute to leave the account expiry unset.",
		)
		return
	}
	if _, err := time.Parse(time.RFC3339, val); err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid RFC3339 timestamp",
			fmt.Sprintf("%q is not a valid RFC3339 timestamp "+
				"(expected e.g. \"2027-12-31T23:59:59Z\"): %s", val, err),
		)
	}
}

// accountExpiresConflictValidator checks that account_expires is not set when
// account_never_expires=true (EC-14, ADR-LU-8).
//
// A plain ConflictsWith validator cannot be used here because account_never_expires
// has Default: true and is always non-null in a valid config, which would make
// account_expires unusable even when account_never_expires=false.
type accountExpiresConflictValidator struct{}

// Description returns a plain-text description.
func (accountExpiresConflictValidator) Description(_ context.Context) string {
	return "account_expires is mutually exclusive with account_never_expires = true (EC-14)"
}

// MarkdownDescription returns a Markdown description.
func (v accountExpiresConflictValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString enforces the mutual exclusion when account_never_expires = true.
func (accountExpiresConflictValidator) ValidateString(
	ctx context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	// An empty string is deliberately not skipped here: EC-14 must also
	// fire for "" combined with account_never_expires=true, while the
	// rfc3339Validator above rejects "" itself.

	var neverExpires types.Bool
	diags := req.Config.GetAttribute(ctx, path.Root("account_never_expires"), &neverExpires)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !neverExpires.IsNull() && !neverExpires.IsUnknown() && neverExpires.ValueBool() {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Conflicting attributes (EC-14)",
			"account_never_expires and account_expires are mutually exclusive; "+
				"set account_never_expires = false when specifying account_expires.",
		)
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsLocalUserResource) Metadata(
	_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_local_user"
}

// Schema returns the complete TPF schema for the windows_local_user resource.
func (r *windowsLocalUserResource) Schema(
	ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse,
) {
	resp.Schema = windowsLocalUserSchemaDefinition(ctx)
}

// windowsLocalUserSchemaDefinition returns the complete TPF schema.
func windowsLocalUserSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages a Windows local user account (SAM database) on a remote host " +
			"via SSH and PowerShell (`Microsoft.PowerShell.LocalAccounts` module, available " +
			"from Windows Server 2016 / Windows 10 build 1607 and later).\n\n" +
			"The Terraform resource ID is set to the user **SID** (e.g. `S-1-5-21-…-1001`), " +
			"which is stable across renames. A change to the `name` attribute triggers " +
			"`Rename-LocalUser` in place — no resource replacement (ADR-LU-1).\n\n" +
			"~> **Password:** The `password` attribute is `Sensitive` but **not natively " +
			"write-only** in TPF v1.13.0 (write-only support requires TPF ≥ 1.14.0 + Terraform CLI " +
			"≥ 1.11). The plaintext is injected via stdin inside the PowerShell script and " +
			"**never appears in SSH trace logs or diagnostic output** (ADR-LU-3).\n\n" +
			"~> **Built-in accounts:** Attempting `terraform destroy` on a built-in account " +
			"(RID 500/501/503/504) results in a **hard error**. Use `terraform state rm` instead. " +
			"`unsafe_allow_last_admin_removal` does **not** bypass this refusal.\n\n" +
			"**Last-administrator lockout guard (#645):** deleting or disabling a user who is the " +
			"sole remaining enabled local administrator — the only member of the Administrators group " +
			"(`S-1-5-32-544`) that resolves via `Get-LocalUser -SID` to an enabled local account (the " +
			"built-in Administrator counts when enabled) — is refused fail-closed with " +
			"`last_administrator` before `Remove-LocalUser`/`Disable-LocalUser` runs. Domain, " +
			"AzureAD/MicrosoftAccount and nested-group principals in Administrators are **never** " +
			"counted as remaining administrators, and if the Administrators membership cannot be " +
			"enumerated the operation is refused fail-closed. Nested-group-mediated Administrators " +
			"membership is outside this guard entirely, including on the target side: a target whose " +
			"only Administrators membership is via a nested group is not treated as the sole enabled " +
			"local administrator, so the operation proceeds (recursive group expansion is not " +
			"performed). Counting is enabled-only: an expired or locked-out account that remains " +
			"enabled still counts, so setting `account_expires` in the past is an unguarded " +
			"disable-equivalent. Disabling the built-in Administrator " +
			"(RID 500) is refused only while it is the sole enabled local administrator; with another " +
			"enabled local administrator present it proceeds. Set " +
			"`unsafe_allow_last_admin_removal = true` to bypass the guard; the host may then be left " +
			"with no enabled local administrator. For `terraform destroy`, set it to `true` and run " +
			"an intervening `terraform apply` to persist it in state before destroying — setting it " +
			"only in configuration and immediately destroying still refuses, because destroy reads " +
			"the opt-out from state.\n\n" +
			"**Partial failures:** if creation fails after the account was already registered in SAM, " +
			"the provider persists the observed state before reporting the error, so the resource is marked " +
			"tainted. If update fails after Windows applied part of the change (rename, attributes, password " +
			"or enabled state), the provider saves the observed partial state before reporting the error, " +
			"restoring the credential markers (`password`, `password_wo_version`) from prior state so a " +
			"failed rotation still diffs on retry. Fix the cause and run `terraform apply` again to reconcile.\n\n" +
			"A nil state on error does not guarantee nothing was created: a failure that returns no state " +
			"leaves an orphaned account that must be removed with `Remove-LocalUser` or re-adopted " +
			"with `terraform import`.\n\n" +
			"~> **Domain controllers:** Not supported on domain controllers: operations fail with " +
			"`unsupported_on_domain_controller` when `DomainRole >= 4`; run against a member server or " +
			"workstation instead.",

		Attributes: map[string]schema.Attribute{
			// ---- Terraform ID / SID ----
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform resource ID. Equal to sid (the user SID). Stable across renames.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sid": schema.StringAttribute{
				Computed: true,
				Description: "Security Identifier of the user account (e.g. \"S-1-5-21-...-1001\"). " +
					"Assigned by Windows at creation time and stable across renames. " +
					"Used as the Terraform resource ID (ADR-LU-1). Read-only.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Identity ----
			"name": schema.StringAttribute{
				Required: true,
				Description: "SAM account name of the local user (e.g. \"svc-backup\", \"jdoe\"). " +
					"Length: 1..20 characters (SAM hard limit, EC-10, ADR-LU-5). " +
					"Forbidden characters: / \\ [ ] : ; | = , + * ? < > \". " +
					"A change triggers Rename-LocalUser (no resource replacement).",
				MarkdownDescription: "SAM account name of the local user (e.g. `svc-backup`, `jdoe`).\n\n" +
					"Constraints:\n" +
					"  * Length: 1..20 characters (Windows SAM hard limit, EC-10, ADR-LU-5)\n" +
					"  * Forbidden characters: `/` `\\\\` `[` `]` `:` `;` `|` `=` `,` `+` `*` `?` `<` `>` `\"`\n" +
					"  * Must not consist solely of whitespace\n" +
					"  * Must not start or end with a space\n\n" +
					"**In-place rename:** a name change issues `Rename-LocalUser -SID` \u2014 " +
					"no resource replacement (ADR-LU-1, EC-5).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					stringvalidator.RegexMatches(
						localUserNameRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					localUserNameValidator{},
				},
			},
			"full_name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Description: "Display name of the user (New-LocalUser -FullName / Set-LocalUser -FullName). " +
					"Optional; defaults to empty string.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(0, 256),
				},
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				MarkdownDescription: "Optional free-text description of the user account.\n\n" +
					"~> **48-character limit:** Windows hard-limits LocalUser descriptions to " +
					"**48 characters** (EC-8, ADR-LU-9). This is different from `windows_local_group` " +
					"which allows 256 characters. The schema enforces this limit at plan time.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthBetween(0, 48),
				},
			},

			// ---- Credentials ----
			"password": schema.StringAttribute{
				Optional:           true,
				Sensitive:          true,
				DeprecationMessage: "Use `password_wo` instead. The `password` attribute persists the plaintext in `terraform.tfstate` (sensitive but readable by anyone with state access). `password_wo` is a WriteOnly attribute (TPF v1.14+) and is never written to state. Both share the existing `password_wo_version` counter for rotation. This attribute will be removed in v2.x.",
				MarkdownDescription: "**Deprecated, use `password_wo`.** Password for the user account. Must satisfy the local password policy " +
					"(minimum length, complexity). Required at Create unless `password_wo` is set; if both are omitted the provider raises " +
					"a diagnostic error before calling `New-LocalUser`.\n\n" +
					"The plaintext is injected via stdin inside the PowerShell script and **never " +
					"appears in SSH trace logs or provider diagnostics** (ADR-LU-3, EC-6) — but it " +
					"**does land in `terraform.tfstate`** as a Sensitive value. For a no-state-leak " +
					"alternative, see `password_wo`.\n\n" +
					"The value must not contain carriage return or line feed characters " +
					"(rejected at plan time): secrets are read with `ReadLine()`, so anything " +
					"from the first line break on would be silently truncated. If the value " +
					"comes from `file()`, wrap it with `trimspace()` to strip the trailing newline.\n\n" +
					"After `terraform import`, this attribute is `null`. Set it in HCL before " +
					"the next apply (EC-11).",
				Validators: []validator.String{
					secretNoLineBreakValidator{},
				},
			},
			"password_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					// A WriteOnly value cannot be diffed, so the version
					// counter is what drives rotation and is mandatory
					// (windows_service service_password_wo precedent).
					stringvalidator.AlsoRequires(path.MatchRoot("password_wo_version")),
					secretNoLineBreakValidator{},
				},
				MarkdownDescription: "Write-only password for the user account (TPF v1.14+ WriteOnly). " +
					"Same semantics as `password` regarding stdin injection and Windows password " +
					"policy, **but the plaintext is never persisted in `terraform.tfstate`** — " +
					"the framework drops it from state automatically.\n\n" +
					"The value must not contain carriage return or line feed characters " +
					"(rejected at plan time against the configured value): secrets are read " +
					"with `ReadLine()`, so anything from the first line break on would be " +
					"silently truncated. If the value comes from `file()`, wrap it with " +
					"`trimspace()` to strip the trailing newline.\n\n" +
					"Because the value is not in state, Terraform cannot detect changes to the " +
					"password content. Rotation is driven exclusively by `password_wo_version`: " +
					"increment the version and re-apply with the new password value. The provider " +
					"calls `Set-LocalUser -Password` whenever the version changes between prior " +
					"state and current plan. Setting `password_wo` requires `password_wo_version` " +
					"to be set as well. Changing only `password_wo` without bumping the version " +
					"is a silent no-op.\n\n" +
					"Mutually exclusive with `password`. After `terraform import`, this attribute " +
					"is `null`; set it together with a fresh `password_wo_version` before the next " +
					"apply (EC-11).",
			},
			"password_wo_version": schema.Int64Attribute{
				Optional: true,
				Description: "Monotonically increasing version counter for password rotation (EC-6). " +
					"When this value changes between plan and apply, the provider re-applies the " +
					"password via Set-LocalUser -Password regardless of whether the password value " +
					"changed. Conventionally starts at 1. Must be a positive integer if set.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},

			// ---- Account state & flags ----
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
				Description: "Whether the account is enabled (true, default) or disabled (false). " +
					"Controlled via Enable-LocalUser / Disable-LocalUser.",
			},
			"password_never_expires": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "When true, the account password never expires regardless of the local " +
					"password policy. Maps to -PasswordNeverExpires.",
			},
			"user_may_not_change_password": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "When true, the user is prevented from changing their own password. " +
					"Maps to -UserMayNotChangePassword (double-negative Windows semantics: " +
					"true = cannot change, false = can change).",
			},
			"account_never_expires": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
				Description: "When true (default), the account never expires (-AccountNeverExpires). " +
					"When false, the account expires at account_expires. " +
					"Mutually exclusive with account_expires when true (EC-14, ADR-LU-8).",
			},
			"account_expires": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				MarkdownDescription: "RFC3339 timestamp at which the account expires " +
					"(e.g. `\"2027-12-31T23:59:59Z\"`). When set, `account_never_expires` must " +
					"be `false`. Must be in the future at Create time (EC-13). " +
					"At Update time, past values are forwarded to Windows without blocking. " +
					"Planned values are normalized to UTC at seconds precision: offsets and " +
					"fractional seconds are accepted and canonicalized (fractional seconds truncated). " +
					"Empty string values are rejected; omit the attribute for no expiry.",
				Validators: []validator.String{
					rfc3339Validator{},
					accountExpiresConflictValidator{},
				},
			},

			// ---- Computed / read-only ----
			"last_logon": schema.StringAttribute{
				Computed: true,
				Description: "RFC3339 timestamp of the last logon, or empty string if never logged on. " +
					"Informational only; drift on this field does not trigger an Update.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"password_last_set": schema.StringAttribute{
				Computed: true,
				Description: "RFC3339 timestamp of the last password change, or empty string if not set. " +
					"Refreshed after a provider-initiated password rotation. " +
					"Does NOT drive autonomous Update cycles (ADR-LU-4).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"principal_source": schema.StringAttribute{
				Computed: true,
				Description: "Origin of the account as reported by Windows (\"Local\" for local accounts). " +
					"Exposed for consistency with windows_local_group_member.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// unsafe_allow_last_admin_removal — guard control only (mirrors
			// windows_firewall_profile's unsafe_skip_management_check
			// placement: Optional+Computed with a false default, last
			// attribute before timeouts). Not a host setting: it is never
			// sent to Set-LocalUser, only threaded to Delete/Disable.
			"unsafe_allow_last_admin_removal": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Bypasses the last-administrator lockout guard (#645). By default (`false`), " +
					"deleting (`terraform destroy`) or disabling (`enabled = false`) this user is refused " +
					"fail-closed with `last_administrator` — before `Remove-LocalUser`/`Disable-LocalUser` runs — " +
					"when the user is the sole remaining enabled local administrator: the only member of the " +
					"Administrators group (`S-1-5-32-544`) resolving via `Get-LocalUser -SID` to an enabled local " +
					"account (the built-in Administrator counts when enabled). Domain, AzureAD/MicrosoftAccount " +
					"and nested-group principals in Administrators are never counted as remaining administrators, " +
					"and membership that cannot be enumerated refuses fail-closed. Nested-group-mediated " +
					"Administrators membership is outside this guard entirely, including on the target side, " +
					"and counting is enabled-only (an expired or locked-out enabled account still counts, so " +
					"an expiry in the past is an unguarded disable-equivalent). When `true`, the operation proceeds " +
					"anyway and may leave the host with no enabled local administrator. For destroy, set it to " +
					"`true` and run an intervening `terraform apply` to persist it in state before destroying — " +
					"destroy reads the opt-out from state, so setting it only in configuration and immediately " +
					"destroying still refuses. This attribute does NOT " +
					"bypass the built-in-account destroy refusal (RID 500/501/503/504). Defaults to `false`.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// localUserDefaultTimeout so a stalled account operation
			// surfaces a timeout diagnostic instead of blocking Terraform
			// indefinitely (issue #133).
			"timeouts": timeoutsAttribute(ctx, luTimeoutsOpts),
		},
	}
}

// ConfigValidators enforces cross-attribute invariants that cannot be
// expressed at the per-attribute level.
//
// Currently:
//
//   - `password` and `password_wo` are mutually exclusive. A user must pick
//     ONE rotation strategy: legacy state-persisted (`password`, deprecated)
//     or write-only (`password_wo`, recommended). Both being set is a
//     configuration error caught at plan time.
func (r *windowsLocalUserResource) ConfigValidators(
	_ context.Context,
) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.Conflicting(
			path.MatchRoot("password"),
			path.MatchRoot("password_wo"),
		),
	}
}

// Configure extracts the *winclient.Client from provider data and constructs
// a LocalUserClientImpl.
func (r *windowsLocalUserResource) Configure(
	_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse,
) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.user = winclient.NewLocalUserClient(c)
}

// ---------------------------------------------------------------------------
// ModifyPlan
// ---------------------------------------------------------------------------

// ModifyPlan marks password_last_set unknown whenever a password rotation is
// planned. The attribute is Computed + UseStateForUnknown, so without this
// the plan preserves the prior state value while Update persists the fresh
// PasswordLastSet timestamp read back from Windows, and Terraform aborts
// with "Provider produced inconsistent result after apply" on every
// rotation (password_wo_version bump or legacy password value change).
//
// It also reconciles account_expires when the config drops the expiry while
// account_never_expires is effectively true (F02): account_expires is
// Optional+Computed with UseStateForUnknown, so without this the plan carries
// the prior-state date while Update applies -AccountNeverExpires, Windows
// clears the expiry, and Read returns null — Terraform aborts with
// "Provider produced inconsistent result after apply".
//
// It further normalizes a planned account_expires to the canonical form
// Windows read-back returns (Format-PSDate: UTC, seconds precision, "Z"),
// truncating fractional seconds the same way the .NET format drops them.
// Without this, an offset or fractional-seconds form planned verbatim never
// equals the read-back state and every follow-up plan is non-empty.
// Normalization runs on create and update (after F02, which wins when it
// nulls the value); values that do not parse as RFC3339 are left untouched
// for the validator to reject.
func (r *windowsLocalUserResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}

	var plan windowsLocalUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)

	// State-dependent branches (F02, rotation) only run on update: on
	// create there is no prior state, exactly as before normalization was
	// added here.
	var prior windowsLocalUserModel
	hasPrior := !req.State.Raw.IsNull()
	if hasPrior {
		resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	planModified := false

	if hasPrior {
		// F02: config omitted account_expires (null) with an effective
		// account_never_expires=true means Windows will hold no expiry after
		// apply (Update sends -AccountNeverExpires and Read maps empty expiry to
		// null). Force the plan to null instead of the UseStateForUnknown
		// carry-over of the prior-state date.
		//
		// The effective flag prefers the configured value when known (explicit
		// true/false) and falls back to the plan value (covers Default: true
		// when the attribute is omitted from config). Unknown values never
		// trigger — the final value is not decidable at plan time.
		// Mirror case (never_expires=false, expires omitted) is intentionally
		// left to UseStateForUnknown: carrying the prior date forward matches
		// what Windows keeps.
		if !req.Config.Raw.IsNull() {
			var config windowsLocalUserModel
			resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
			if resp.Diagnostics.HasError() {
				return
			}
			if config.AccountExpires.IsNull() && !plan.AccountExpires.IsNull() {
				effectiveNeverExpires := false
				switch {
				case !config.AccountNeverExpires.IsNull() && !config.AccountNeverExpires.IsUnknown():
					effectiveNeverExpires = config.AccountNeverExpires.ValueBool()
				case !plan.AccountNeverExpires.IsNull() && !plan.AccountNeverExpires.IsUnknown():
					effectiveNeverExpires = plan.AccountNeverExpires.ValueBool()
				}
				if effectiveNeverExpires {
					plan.AccountExpires = types.StringNull()
					planModified = true
				}
			}
		}

		// Same rotation signals as Update step 3 (EC-6): version bump covers
		// both the legacy `password` and WriteOnly `password_wo` paths, while
		// the value comparisons cover the legacy path (post-import recovery).
		if localUserPasswordVersionChanged(plan, prior) ||
			(!plan.Password.IsNull() && !plan.Password.Equal(prior.Password)) {
			plan.PasswordLastSet = types.StringUnknown()
			planModified = true
		}
	}

	// Normalize account_expires to the host read-back canonical form (UTC,
	// seconds precision). Runs after F02 so a value F02 nulled stays null;
	// unparseable values are left for the validator.
	if !plan.AccountExpires.IsNull() && !plan.AccountExpires.IsUnknown() {
		if t, err := time.Parse(time.RFC3339, plan.AccountExpires.ValueString()); err == nil {
			canonical := t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
			if canonical != plan.AccountExpires.ValueString() {
				plan.AccountExpires = types.StringValue(canonical)
				planModified = true
			}
		}
	}

	if !planModified {
		return
	}

	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create creates the Windows local user and persists the full returned state.
//
// Pre-flight (delegated to client):
//   - Module guard.
//   - Name collision check (EC-1).
//
// EC-13: account_expires must be in the future at Create time.
func (r *windowsLocalUserResource) Create(
	ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse,
) {
	var plan, config windowsLocalUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, localUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_local_user Create", map[string]interface{}{
		"name":                plan.Name.ValueString(),
		"enabled":             plan.Enabled.ValueBool(),
		"password_wo_version": plan.PasswordWoVersion.ValueInt64(),
	})

	// EC-13: account_expires must be in the future at Create time.
	if !plan.AccountExpires.IsNull() && !plan.AccountExpires.IsUnknown() {
		expStr := plan.AccountExpires.ValueString()
		if expStr != "" {
			t, err := time.Parse(time.RFC3339, expStr)
			if err == nil && t.Before(time.Now().UTC()) {
				resp.Diagnostics.AddAttributeError(
					path.Root("account_expires"),
					"Account_expires must be in the future at Create time (EC-13)",
					fmt.Sprintf(
						"account_expires %q is already in the past. "+
							"To create an immediately-expired account, create without account_expires then update.",
						expStr,
					),
				)
				return
			}
		}
	}

	// Require password at Create time. Accept either the legacy `password`
	// attribute or the WriteOnly `password_wo` (mutually exclusive — see
	// ConfigValidators). The WriteOnly value is null in the plan handed to
	// ApplyResourceChange, so it must be read from req.Config (same pattern
	// as windows_file content_wo); for `password_wo` the value is dropped
	// from state by resp.State.Set() automatically.
	password, attrPath := effectiveLocalUserPassword(plan, config)
	if password == "" {
		resp.Diagnostics.AddAttributeError(
			attrPath,
			"Password is required at Create time",
			"Windows requires a password for local user accounts. "+
				"Set either `password` (deprecated, persisted in state) or "+
				"`password_wo` (WriteOnly, never persisted) in your configuration.",
		)
		return
	}

	input := planToUserInput(plan)

	us, err := r.user.Create(ctx, input, password)
	if err != nil {
		// Partial failure (ADR-0012): the account may already exist on
		// the host. Persist the observed state so the resource is tainted
		// rather than dropped from state. A nil state (for example, the
		// already_exists pre-flight) stays error-only.
		if us != nil {
			next := stateFromUser(us)
			next.Password = plan.Password
			next.PasswordWoVersion = plan.PasswordWoVersion
			next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(plan.UnsafeAllowLastAdminRemoval)
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addLocalUserDiag(&resp.Diagnostics, "Create windows_local_user failed", err)
		return
	}

	next := stateFromUser(us)
	next.Password = plan.Password
	// PasswordWO is intentionally NOT copied: WriteOnly attributes are
	// dropped from state by the framework. Setting it on `next` would be a
	// no-op but is omitted for clarity.
	next.PasswordWoVersion = plan.PasswordWoVersion
	// unsafe_allow_last_admin_removal is guard control, not a host setting:
	// preserve the planned intent (normalized so an unknown/null plan value
	// is stored as the fail-closed false).
	next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(plan.UnsafeAllowLastAdminRemoval)
	// Preserve the user-configured per-operation timeouts: stateFromUser
	// projects only Win32-observed fields, and Set overwrites the full state.
	next.Timeouts = plan.Timeouts

	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// effectiveLocalUserPassword returns the plaintext password to use for
// Create / Update along with the schema path that holds it (used for
// targeted diagnostics). At most one of `password` and `password_wo` may
// be non-null per the ConfigValidator, so the order of checks is purely
// for diagnostic-message routing — it does not introduce ambiguity.
//
// WriteOnly values are null in the plan handed to ApplyResourceChange, so
// the `password_wo` candidate must come from config (windows_file
// content_wo precedent). The plan value is still consulted as a fallback
// for callers that bypass Config (unit tests driving Plan only).
//
// Returns ("", path.Root("password")) when neither attribute is set, so
// the legacy attribute path is reported by default for back-compat with
// existing diagnostic-message tests.
func effectiveLocalUserPassword(plan, config windowsLocalUserModel) (string, path.Path) {
	if !config.PasswordWO.IsNull() && !config.PasswordWO.IsUnknown() {
		if v := config.PasswordWO.ValueString(); v != "" {
			return v, path.Root("password_wo")
		}
	}
	if !plan.PasswordWO.IsNull() && !plan.PasswordWO.IsUnknown() {
		if v := plan.PasswordWO.ValueString(); v != "" {
			return v, path.Root("password_wo")
		}
	}
	if !plan.Password.IsNull() && !plan.Password.IsUnknown() {
		if v := plan.Password.ValueString(); v != "" {
			return v, path.Root("password")
		}
	}
	if !config.Password.IsNull() && !config.Password.IsUnknown() {
		if v := config.Password.ValueString(); v != "" {
			return v, path.Root("password")
		}
	}
	return "", path.Root("password")
}

// localUserPasswordVersionChanged reports whether password_wo_version
// changed between prior state and plan. Unknown values (first apply, import
// paths) never count as a change: Int64 Equal returns false when either
// side is unknown, which would otherwise trigger a spurious rotation.
func localUserPasswordVersionChanged(plan, prior windowsLocalUserModel) bool {
	if plan.PasswordWoVersion.IsUnknown() || prior.PasswordWoVersion.IsUnknown() {
		return false
	}
	return !plan.PasswordWoVersion.Equal(prior.PasswordWoVersion)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes the Terraform state from the observed Windows state.
//
// EC-3: calls resp.State.RemoveResource() when the user no longer exists.
// EC-4: uses strings.EqualFold for name comparison to avoid spurious renames
// on case-only differences (Windows casing wins in state).
// ADR-LU-3: password and password_wo_version are preserved from prior state.
func (r *windowsLocalUserResource) Read(
	ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse,
) {
	var state windowsLocalUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, localUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	sid := state.SID.ValueString()
	if sid == "" {
		sid = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_local_user Read", map[string]interface{}{
		"sid":  sid,
		"name": state.Name.ValueString(),
	})

	us, err := r.user.Read(ctx, sid)
	if err != nil {
		addLocalUserDiag(&resp.Diagnostics, "Read windows_local_user failed", err)
		return
	}
	if us == nil {
		// EC-3: user disappeared outside Terraform — signal re-creation.
		resp.State.RemoveResource(ctx)
		return
	}

	next := stateFromUser(us)

	// Preserve sensitive/write-only fields (ADR-LU-3): Windows cannot return them.
	next.Password = state.Password
	next.PasswordWoVersion = state.PasswordWoVersion
	// Guard control is not host-observed either: preserve the prior intent,
	// normalized so state written before this attribute existed (or left
	// unknown) reads back as the fail-closed false.
	next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(state.UnsafeAllowLastAdminRemoval)
	// Preserve the user-configured per-operation timeouts across the refresh.
	next.Timeouts = state.Timeouts

	// EC-4 / ADR-LU: case-insensitive name normalisation.
	// Keep prior state name when Windows casing differs only in case.
	priorName := state.Name.ValueString()
	if strings.EqualFold(us.Name, priorName) {
		next.Name = types.StringValue(priorName)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place changes. The mandatory call order (ADR-LU-6) is:
//  1. Rename (if name changed, case-insensitive check).
//  2. Set-LocalUser (scalar attributes).
//  3. SetPassword (if password_wo_version changed or password value changed).
//  4. Enable / Disable (if enabled changed).
//
// All steps use -SID throughout. After all steps, state is refreshed via Read.
func (r *windowsLocalUserResource) Update(
	ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	var plan, prior, config windowsLocalUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, localUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	sid := prior.SID.ValueString()
	if sid == "" {
		sid = prior.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_local_user Update", map[string]interface{}{
		"sid":                       sid,
		"prior_name":                prior.Name.ValueString(),
		"plan_name":                 plan.Name.ValueString(),
		"plan_enabled":              plan.Enabled.ValueBool(),
		"plan_password_wo_version":  plan.PasswordWoVersion.ValueInt64(),
		"prior_password_wo_version": prior.PasswordWoVersion.ValueInt64(),
	})

	// Step 1: Rename if name changed (case-insensitive comparison, EC-5).
	if !strings.EqualFold(plan.Name.ValueString(), prior.Name.ValueString()) {
		if err := r.user.Rename(ctx, sid, plan.Name.ValueString()); err != nil {
			r.persistLocalUserUpdatePartial(ctx, resp, sid, plan, prior)
			addLocalUserDiag(&resp.Diagnostics, operationFailedTitle("Rename", "windows_local_user"), err)
			return
		}
	}

	// Step 2: Update scalar attributes if any changed.
	if scalarAttrsChanged(plan, prior) {
		input := planToUserInput(plan)
		if _, err := r.user.Update(ctx, sid, input); err != nil {
			r.persistLocalUserUpdatePartial(ctx, resp, sid, plan, prior)
			addLocalUserDiag(&resp.Diagnostics, operationFailedTitleWithReason("Update", "windows_local_user", "Set-LocalUser step"), err)
			return
		}
	}

	// Step 3: Password rotation (EC-6).
	//
	// Detection rules — fire a Set-LocalUser -Password whenever any of
	// the following is true:
	//
	//   a) password_wo_version changed between prior state and plan.
	//      This is the canonical rotation signal and works for BOTH the
	//      legacy `password` attribute and the WriteOnly `password_wo`
	//      (because the WriteOnly value is null in state, version-based
	//      detection is the only viable channel for it).
	//   b) `password` value changed in plan vs prior state. Legacy path
	//      only; meaningless for `password_wo` (always null in state).
	//   c) `password` was just introduced (null in prior state, non-null
	//      in plan). Covers post-import recovery (EC-11) for the legacy
	//      attribute. The WriteOnly equivalent is also covered through
	//      version bumping.
	needsPasswordRotation := localUserPasswordVersionChanged(plan, prior) ||
		(!plan.Password.IsNull() && !plan.Password.Equal(prior.Password)) ||
		(!plan.Password.IsNull() && prior.Password.IsNull())

	if needsPasswordRotation {
		pw, attrPath := effectiveLocalUserPassword(plan, config)
		if pw == "" {
			resp.Diagnostics.AddAttributeError(
				attrPath,
				"Password required for rotation",
				"password_wo_version changed or password value changed, "+
					"but neither `password` nor `password_wo` is set. "+
					"Provide a non-empty value on one of them.",
			)
			return
		}
		if err := r.user.SetPassword(ctx, sid, pw); err != nil {
			r.persistLocalUserUpdatePartial(ctx, resp, sid, plan, prior)
			addLocalUserDiag(&resp.Diagnostics, operationFailedTitle("SetPassword", "windows_local_user"), err)
			return
		}
	}

	// Step 4: Enable / Disable if enabled changed. The disable leg threads
	// unsafe_allow_last_admin_removal from the plan (#645): an unknown or
	// null plan value fails closed (guard runs, default refuses).
	if !plan.Enabled.Equal(prior.Enabled) {
		var err error
		if plan.Enabled.ValueBool() {
			err = r.user.Enable(ctx, sid)
		} else {
			err = r.user.Disable(ctx, sid, unsafeAllowLastAdminRemoval(plan.UnsafeAllowLastAdminRemoval))
		}
		if err != nil {
			r.persistLocalUserUpdatePartial(ctx, resp, sid, plan, prior)
			addLocalUserDiag(&resp.Diagnostics, operationFailedTitle("Enable/Disable", "windows_local_user"), err)
			return
		}
	}

	// Refresh state after all mutations.
	us, err := r.user.Read(ctx, sid)
	if err != nil {
		// Partial failure (ADR-0012): the mutations above may already have
		// applied on the host. Persist the observed state so the resource
		// keeps its partial state rather than staying at prior state. A
		// nil state stays error-only. Credential markers come from prior
		// state: a failed rotation must not advance the stored version
		// marker or a retry would no longer diff.
		if us != nil {
			next := stateFromUser(us)
			next.Password = prior.Password
			next.PasswordWoVersion = prior.PasswordWoVersion
			next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(plan.UnsafeAllowLastAdminRemoval)
			next.Timeouts = plan.Timeouts
			if strings.EqualFold(us.Name, plan.Name.ValueString()) {
				next.Name = plan.Name
			}
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addLocalUserDiag(&resp.Diagnostics, operationFailedTitleWithReason("Read", "windows_local_user", "after update"), err)
		return
	}
	if us == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	next := stateFromUser(us)
	next.Password = plan.Password
	next.PasswordWoVersion = plan.PasswordWoVersion
	next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(plan.UnsafeAllowLastAdminRemoval)
	// Preserve the user-configured per-operation timeouts across the refresh.
	next.Timeouts = plan.Timeouts

	// EC-4: if name was equal (case-fold), keep plan name to avoid diff.
	if strings.EqualFold(us.Name, plan.Name.ValueString()) {
		next.Name = plan.Name
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the Windows local user.
//
// EC-2 / ADR-LU-2: returns a hard error (not a warning) if the user's SID
// RID is 500/501/503/504 (built-in account). This check is performed inside
// the client before Remove-LocalUser is called and is NOT bypassed by
// unsafe_allow_last_admin_removal (#645). The state opt-out otherwise
// threads to the client's fail-closed last-administrator guard; an
// unknown/null state value fails closed (guard runs).
func (r *windowsLocalUserResource) Delete(
	ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	var state windowsLocalUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, localUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	sid := state.SID.ValueString()
	if sid == "" {
		sid = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_local_user Delete", map[string]interface{}{
		"sid":  sid,
		"name": state.Name.ValueString(),
	})

	if err := r.user.Delete(ctx, sid, unsafeAllowLastAdminRemoval(state.UnsafeAllowLastAdminRemoval)); err != nil {
		if winclient.IsLocalUserError(err, winclient.LocalUserErrorNotFound) {
			return // already gone
		}
		addLocalUserDiag(&resp.Diagnostics, "Delete windows_local_user failed", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState — EC-11
// ---------------------------------------------------------------------------

// ImportState handles terraform import for windows_local_user.
//
// The import ID may be either:
//   - A SID string (auto-detected: starts with "S-") → ImportBySID (EC-11)
//   - A SAM account name (all other values) → ImportByName (EC-11)
//
// After import, password is null. The operator MUST set the password in HCL
// and apply to reconcile (EC-11, ADR-LU-3).
func (r *windowsLocalUserResource) ImportState(
	ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse,
) {
	// #568: bound the import remote calls with the resource default.
	ctx, cancel := context.WithTimeout(ctx, localUserDefaultTimeout)
	defer cancel()

	importID := req.ID

	var us *winclient.UserState
	if r.user == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	var err error

	if strings.HasPrefix(importID, "S-") {
		us, err = r.user.ImportBySID(ctx, importID)
		if err != nil {
			addLocalUserDiag(&resp.Diagnostics,
				fmt.Sprintf("Cannot import windows_local_user by SID %q", importID), err)
			return
		}
	} else {
		us, err = r.user.ImportByName(ctx, importID)
		if err != nil {
			addLocalUserDiag(&resp.Diagnostics,
				fmt.Sprintf("Cannot import windows_local_user by name %q", importID), err)
			return
		}
	}

	if us == nil {
		resp.Diagnostics.AddError(
			"Import failed: user not found",
			fmt.Sprintf("No local user found with name or SID %q on the target host (EC-11).", importID),
		)
		return
	}

	next := stateFromUser(us)
	// Password and PasswordWoVersion are null after import (EC-11, ADR-LU-3).
	next.Password = types.StringNull()
	next.PasswordWoVersion = types.Int64Null()
	// Imported resources default to the fail-closed guard: the opt-out is
	// false until the operator sets it explicitly in configuration (#645,
	// windows_firewall_profile import precedent).
	next.UnsafeAllowLastAdminRemoval = types.BoolValue(false)
	// Import starts from no prior state: use a schema-typed null (the
	// subsequent Read fills in the configured values).
	next.Timeouts = luNullTimeouts()

	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// luTimeoutsOpts declares which per-operation timeouts the resource exposes.
// The schema and luNullTimeouts both derive from it; keep them together,
// since a null timeouts value whose attribute types disagree with the schema
// is rejected by the framework as a provider type error.
var luTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// luNullTimeouts returns a null timeouts value carrying the schema's attribute
// types. The zero timeouts.Value wraps an object with NO attribute types,
// which the framework rejects on State.Set — the failure mode on import,
// where there is no prior state to copy the value from.
func luNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if luTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if luTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if luTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if luTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// stateFromUser converts a *winclient.UserState into a windowsLocalUserModel.
// Password and PasswordWoVersion are intentionally NOT set — the caller is
// responsible for preserving or setting them (ADR-LU-3).
func stateFromUser(us *winclient.UserState) windowsLocalUserModel {
	m := windowsLocalUserModel{
		ID:                       types.StringValue(us.SID),
		SID:                      types.StringValue(us.SID),
		Name:                     types.StringValue(us.Name),
		FullName:                 types.StringValue(us.FullName),
		Description:              types.StringValue(us.Description),
		Enabled:                  types.BoolValue(us.Enabled),
		PasswordNeverExpires:     types.BoolValue(us.PasswordNeverExpires),
		UserMayNotChangePassword: types.BoolValue(us.UserMayNotChangePassword),
		AccountNeverExpires:      types.BoolValue(us.AccountNeverExpires),
		LastLogon:                types.StringValue(us.LastLogon),
		PasswordLastSet:          types.StringValue(us.PasswordLastSet),
		PrincipalSource:          types.StringValue(us.PrincipalSource),
	}

	if us.AccountExpires != "" {
		m.AccountExpires = types.StringValue(us.AccountExpires)
	} else {
		m.AccountExpires = types.StringNull()
	}

	// Caller sets Password and PasswordWoVersion.
	return m
}

// planToUserInput converts a plan/state model into a winclient.UserInput.
func planToUserInput(m windowsLocalUserModel) winclient.UserInput {
	return winclient.UserInput{
		Name:                     m.Name.ValueString(),
		FullName:                 m.FullName.ValueString(),
		Description:              m.Description.ValueString(),
		PasswordNeverExpires:     m.PasswordNeverExpires.ValueBool(),
		UserMayNotChangePassword: m.UserMayNotChangePassword.ValueBool(),
		AccountNeverExpires:      m.AccountNeverExpires.ValueBool(),
		AccountExpires:           m.AccountExpires.ValueString(),
		Enabled:                  m.Enabled.ValueBool(),
	}
}

// scalarAttrsChanged returns true if any Set-LocalUser-managed attribute
// differs between plan and prior state.
func scalarAttrsChanged(plan, prior windowsLocalUserModel) bool {
	return !plan.FullName.Equal(prior.FullName) ||
		!plan.Description.Equal(prior.Description) ||
		!plan.PasswordNeverExpires.Equal(prior.PasswordNeverExpires) ||
		!plan.UserMayNotChangePassword.Equal(prior.UserMayNotChangePassword) ||
		!plan.AccountNeverExpires.Equal(prior.AccountNeverExpires) ||
		!plan.AccountExpires.Equal(prior.AccountExpires)
}

// persistLocalUserUpdatePartial best-effort re-reads the account after an
// intermediate Update step failed (ADR-0012 partial-failure contract). A
// non-nil observation is projected with stateFromUser plus the
// prior-credential projection used by the final-refresh error path, so a
// partially applied Rename/Set-LocalUser/SetPassword/Enable-Disable keeps
// its partial state instead of staying at prior state. A nil observation
// (or Read error) stays error-only.
func (r *windowsLocalUserResource) persistLocalUserUpdatePartial(
	ctx context.Context, resp *resource.UpdateResponse, sid string,
	plan, prior windowsLocalUserModel,
) {
	us, err := r.user.Read(ctx, sid)
	if err != nil || us == nil {
		return
	}
	next := stateFromUser(us)
	next.Password = prior.Password
	next.PasswordWoVersion = prior.PasswordWoVersion
	next.UnsafeAllowLastAdminRemoval = lastAdminOptOutValue(plan.UnsafeAllowLastAdminRemoval)
	next.Timeouts = plan.Timeouts
	if strings.EqualFold(us.Name, plan.Name.ValueString()) {
		next.Name = plan.Name
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// unsafeAllowLastAdminRemoval reports whether the
// unsafe_allow_last_admin_removal opt-out (#645) is explicitly enabled.
// Null and unknown values fail closed (false): an opt-out that is not
// known at apply time must never lift the lockout guard (mirrors
// windows_firewall_profile's unsafe_skip_management_check forwarding,
// where null/unknown read as false).
func unsafeAllowLastAdminRemoval(v types.Bool) bool {
	return !v.IsNull() && !v.IsUnknown() && v.ValueBool()
}

// lastAdminOptOutValue normalizes an unsafe_allow_last_admin_removal value
// for state writes: a known true is preserved, everything else (false,
// null, unknown, or a zero value from pre-#645 state) becomes the explicit
// fail-closed false.
func lastAdminOptOutValue(v types.Bool) types.Bool {
	return types.BoolValue(unsafeAllowLastAdminRemoval(v))
}

// addLocalUserDiag converts a winclient error into a TPF diagnostic.
func addLocalUserDiag(diags *diag.Diagnostics, summary string, err error) {
	var lue *winclient.LocalUserError
	if errors.As(err, &lue) {
		detail := lue.Message
		if len(lue.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range lue.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if lue.Cause != nil {
			detail += "\n\nCause: " + lue.Cause.Error()
		}
		if lue.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", lue.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
