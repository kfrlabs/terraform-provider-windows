// Package provider contains the Terraform resource implementation for
// windows_ad_user.
//
// Spec alignment: windows_ad_user spec v1 (issue #534, foundation
// #531, ADR-0015, ADR-0012).
//
// Design notes:
//   - The Terraform resource ID is the objectGUID (unbraced lowercase),
//     stable across rename/move.
//   - Nothing is ForceNew: name changes rename in place, path changes
//     move in place, everything else applies via Set-ADUser.
//   - The password is WriteOnly only (no legacy password attribute in
//     v1), rotated via password_wo_version; it travels on stdin only.
//   - account_expiration_date is a canonical RFC3339 UTC string
//     (yyyy-MM-ddTHH:mm:ssZ); removal sets -AccountExpirationDate $null
//     (accountExpires itself is not deletable via -Clear).
//   - change_password_at_logon is derived on read from pwdLastSet == 0
//     and has no static default; see the spec header for the round-trip
//     contract.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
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
	_ resource.Resource                     = (*windowsADUserResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsADUserResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsADUserResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsADUserResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsADUserResource)(nil)
	_ resource.ConfigValidator              = adUserConfigValidator{}
)

// NewWindowsADUserResource is the constructor registered in provider.go.
func NewWindowsADUserResource() resource.Resource {
	return &windowsADUserResource{}
}

// windowsADUserResource is the TPF resource type for windows_ad_user.
type windowsADUserResource struct {
	client winclient.ADUserClient
}

// adUserDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Every AD call pays a
// cold PowerShell 5.1 start plus module import (ADR-0015), so account
// operations are bounded by this default instead of blocking forever.
const adUserDefaultTimeout = 10 * time.Minute

// adUserTimeoutsOpts declares which per-operation timeouts the
// resource exposes (windows_local_user precedent).
var adUserTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// ---------------------------------------------------------------------------
// windowsADUserModel — Terraform state / plan model
// ---------------------------------------------------------------------------

// windowsADUserModel is the Terraform state/plan model for
// windows_ad_user. Field tags match the snake_case attribute names in
// the schema.
type windowsADUserModel struct {
	ID                     types.String   `tfsdk:"id"`
	Name                   types.String   `tfsdk:"name"`
	SamAccountName         types.String   `tfsdk:"sam_account_name"`
	UserPrincipalName      types.String   `tfsdk:"user_principal_name"`
	Path                   types.String   `tfsdk:"path"`
	GivenName              types.String   `tfsdk:"given_name"`
	Surname                types.String   `tfsdk:"surname"`
	Initials               types.String   `tfsdk:"initials"`
	OtherName              types.String   `tfsdk:"other_name"`
	DisplayName            types.String   `tfsdk:"display_name"`
	Description            types.String   `tfsdk:"description"`
	Enabled                types.Bool     `tfsdk:"enabled"`
	AccountExpirationDate  types.String   `tfsdk:"account_expiration_date"`
	ChangePasswordAtLogon  types.Bool     `tfsdk:"change_password_at_logon"`
	CannotChangePassword   types.Bool     `tfsdk:"cannot_change_password"`
	PasswordNeverExpires   types.Bool     `tfsdk:"password_never_expires"`
	PasswordNotRequired    types.Bool     `tfsdk:"password_not_required"`
	SmartcardLogonRequired types.Bool     `tfsdk:"smartcard_logon_required"`
	AccountNotDelegated    types.Bool     `tfsdk:"account_not_delegated"`
	Title                  types.String   `tfsdk:"title"`
	Department             types.String   `tfsdk:"department"`
	Division               types.String   `tfsdk:"division"`
	Company                types.String   `tfsdk:"company"`
	Organization           types.String   `tfsdk:"organization"`
	Office                 types.String   `tfsdk:"office"`
	EmployeeID             types.String   `tfsdk:"employee_id"`
	EmployeeNumber         types.String   `tfsdk:"employee_number"`
	Manager                types.String   `tfsdk:"manager"`
	EmailAddress           types.String   `tfsdk:"email_address"`
	OfficePhone            types.String   `tfsdk:"office_phone"`
	MobilePhone            types.String   `tfsdk:"mobile_phone"`
	HomePhone              types.String   `tfsdk:"home_phone"`
	Fax                    types.String   `tfsdk:"fax"`
	HomePage               types.String   `tfsdk:"home_page"`
	StreetAddress          types.String   `tfsdk:"street_address"`
	POBox                  types.String   `tfsdk:"po_box"`
	City                   types.String   `tfsdk:"city"`
	State                  types.String   `tfsdk:"state"`
	PostalCode             types.String   `tfsdk:"postal_code"`
	Country                types.String   `tfsdk:"country"`
	HomeDirectory          types.String   `tfsdk:"home_directory"`
	HomeDrive              types.String   `tfsdk:"home_drive"`
	ProfilePath            types.String   `tfsdk:"profile_path"`
	ScriptPath             types.String   `tfsdk:"script_path"`
	LogonWorkstations      types.List     `tfsdk:"logon_workstations"`
	PasswordWO             types.String   `tfsdk:"password_wo"`
	PasswordWoVersion      types.Int64    `tfsdk:"password_wo_version"`
	DistinguishedName      types.String   `tfsdk:"distinguished_name"`
	SID                    types.String   `tfsdk:"sid"`
	Timeouts               timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Schema validators
// ---------------------------------------------------------------------------

// adUserForbiddenCharsRegex enforces the forbidden-character rules
// shared by name (CN, max 64) and sam_account_name (max 20): none of
// / \ [ ] : ; | = , + * ? < > " or C0/C1 controls and DEL. The length
// bounds are enforced by stringvalidator.LengthBetween on each
// attribute, so the regex only carries the character class.
//
// Written as a double-quoted Go string (NOT a raw backtick string) to
// avoid the backtick-truncation issue documented in ADR-LU-5.
var adUserForbiddenCharsRegex = regexp.MustCompile(
	"^[^/\\\\\\[\\]:;|=,+*?<>\"\x00-\x1f\x7f]+$",
)

// adUserUPNRegex matches the when-set user_principal_name form
// local@suffix with no whitespace.
var adUserUPNRegex = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)

// adUserManagerDNRegex matches a non-empty DN-shaped manager value;
// the empty string (the static default / clear) is also accepted.
// RDN values may contain backslash-escaped characters (notably
// `\,` for a literal comma, e.g. "CN=Doe\, John,DC=lab,DC=priv");
// an unescaped comma is always an RDN separator.
var adUserManagerDNRegex = regexp.MustCompile(`^([^=,]+=(\\.|[^,\\])+(,[^=,]+=(\\.|[^,\\])+)*)?$`)

// adUserCountryRegex matches a two-letter country code when set; the
// empty string (the static default / clear) is also accepted.
var adUserCountryRegex = regexp.MustCompile(`^([A-Za-z]{2})?$`)

// adUserHomeDriveRegex matches a drive letter such as "H:" when set;
// the empty string (the static default / clear) is also accepted.
var adUserHomeDriveRegex = regexp.MustCompile(`^([A-Za-z]:)?$`)

// adUserAccountExpirationRegex matches only the canonical RFC3339
// UTC second-precision Z form (yyyy-MM-ddTHH:mm:ssZ): non-Z offsets
// and fractional seconds are rejected so the planned string
// round-trips byte-identically through AD.
var adUserAccountExpirationRegex = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// adUserNameValidator enforces the whitespace rules shared by name
// and sam_account_name: not whitespace-only, no leading/trailing
// space.
type adUserNameValidator struct{}

// Description returns a plain-text description.
func (adUserNameValidator) Description(_ context.Context) string {
	return "must not consist solely of whitespace and must not start or end with a space"
}

// MarkdownDescription returns a Markdown description.
func (v adUserNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString enforces the whitespace constraints.
func (adUserNameValidator) ValidateString(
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
			"Invalid Active Directory user name",
			fmt.Sprintf("%q consists solely of whitespace characters, "+
				"which Active Directory rejects as a user name", val),
		)
		return
	}
	if len(val) > 0 && (val[0] == ' ' || val[len(val)-1] == ' ') {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Active Directory user name",
			fmt.Sprintf("%q must not start or end with a space", val),
		)
	}
}

// adUserAccountExpirationDateValidator validates the canonical
// RFC3339 UTC Z form of account_expiration_date: the regex pins the
// exact shape, time.Parse rejects impossible dates (e.g. month 13).
type adUserAccountExpirationDateValidator struct{}

// Description returns a plain-text description.
func (adUserAccountExpirationDateValidator) Description(_ context.Context) string {
	return "must be in canonical RFC3339 UTC form yyyy-MM-ddTHH:mm:ssZ (e.g. \"2027-12-31T23:59:59Z\")"
}

// MarkdownDescription returns a Markdown description.
func (v adUserAccountExpirationDateValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString validates the canonical form of account_expiration_date.
func (adUserAccountExpirationDateValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	// "" is rejected (it fails the regex below): never-expires is
	// expressed by omitting/null, and "" would never converge.
	if !adUserAccountExpirationRegex.MatchString(val) {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid account_expiration_date",
			fmt.Sprintf("%q is not in canonical RFC3339 UTC form "+
				"(expected yyyy-MM-ddTHH:mm:ssZ, e.g. \"2027-12-31T23:59:59Z\"); "+
				"non-Z offsets and fractional seconds are not accepted", val),
		)
		return
	}
	if _, err := time.Parse(time.RFC3339, val); err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid account_expiration_date",
			fmt.Sprintf("%q is not a valid RFC3339 timestamp: %s", val, err),
		)
	}
}

// adUserLogonWorkstationsValidator enforces the per-entry rules for
// logon_workstations: each entry is non-empty and contains no
// whitespace or comma. The minimum list length (1 when set) is
// enforced by listvalidator.SizeAtLeast.
type adUserLogonWorkstationsValidator struct{}

// Description returns a plain-text description.
func (adUserLogonWorkstationsValidator) Description(_ context.Context) string {
	return "each entry must be non-empty and contain no whitespace or comma"
}

// MarkdownDescription returns a Markdown description.
func (v adUserLogonWorkstationsValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateList enforces the per-entry rules for logon_workstations.
func (adUserLogonWorkstationsValidator) ValidateList(
	ctx context.Context,
	req validator.ListRequest,
	resp *validator.ListResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var elems []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &elems, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for i, elem := range elems {
		if elem.IsNull() || elem.IsUnknown() {
			continue
		}
		val := elem.ValueString()
		if val == "" || strings.Contains(val, ",") || strings.ContainsFunc(val, unicode.IsSpace) {
			resp.Diagnostics.AddAttributeError(
				req.Path.AtListIndex(i),
				"Invalid logon_workstations entry",
				fmt.Sprintf("logon_workstations entry %q must be non-empty and contain no whitespace or comma", val),
			)
			return
		}
	}
}

// adUserConfigValidator enforces the cross-attribute rule that
// cannot be expressed as a plain ConflictsWith (password_never_expires
// carries a static false default, so it is always non-null in a valid
// config): change_password_at_logon=true together with
// password_never_expires=true is an error.
type adUserConfigValidator struct{}

// Description returns a plain-text description.
func (adUserConfigValidator) Description(_ context.Context) string {
	return "change_password_at_logon = true conflicts with password_never_expires = true"
}

// MarkdownDescription returns a Markdown description.
func (v adUserConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateResource enforces the change_password_at_logon /
// password_never_expires conflict.
func (adUserConfigValidator) ValidateResource(
	ctx context.Context,
	req resource.ValidateConfigRequest,
	resp *resource.ValidateConfigResponse,
) {
	var changeAtLogon, neverExpires types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("change_password_at_logon"), &changeAtLogon)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("password_never_expires"), &neverExpires)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if changeAtLogon.IsNull() || changeAtLogon.IsUnknown() || neverExpires.IsNull() || neverExpires.IsUnknown() {
		return
	}
	if changeAtLogon.ValueBool() && neverExpires.ValueBool() {
		resp.Diagnostics.AddAttributeError(
			path.Root("change_password_at_logon"),
			"Conflicting attributes",
			"change_password_at_logon and password_never_expires cannot both be true: "+
				"a password that must change at next logon cannot simultaneously never expire.",
		)
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsADUserResource) Metadata(
	_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_ad_user"
}

// Schema returns the complete TPF schema for the windows_ad_user resource.
func (r *windowsADUserResource) Schema(
	ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an Active Directory user object (`New-ADUser` / `Get-ADUser` / " +
			"`Set-ADUser` / `Remove-ADUser`) via SSH and Windows PowerShell 5.1 through the RSAT " +
			"ActiveDirectory module (ADR-0015).\n\n" +
			"The Terraform resource ID is the user **objectGUID** (unbraced lowercase), stable across " +
			"renames and moves. No attribute forces replacement: a `name` change renames in place, a " +
			"`path` change moves the object in place, and every other change applies via `Set-ADUser`.\n\n" +
			"~> **Password:** `password_wo` is a WriteOnly attribute (never stored in state) sent on stdin " +
			"only. Rotation is driven by `password_wo_version`: change only the password value without " +
			"bumping the version is a silent no-op. After `terraform import`, set `password_wo` together " +
			"with a fresh `password_wo_version` before the next apply.\n\n" +
			"**Partial failures:** if creation or update fails after Active Directory already applied part " +
			"of the change, the provider persists the observed state before reporting the error, so the " +
			"resource is marked tainted; `password_wo_version` is not advanced on failure, so fixing the " +
			"cause and re-applying converges. A failure before the object exists returns no state — such an " +
			"orphan, if one was created, must be removed out-of-band or adopted via `terraform import`.\n\n" +
			"~> **Clearing attributes:** setting a plain-string attribute to `\"\"` (or omitting it, which " +
			"defaults to `\"\"`) after a non-empty value clears it in Active Directory. " +
			"`user_principal_name`, `display_name` and `path` cannot be cleared: omitting them leaves " +
			"the existing Active Directory value unchanged. At create, an omitted " +
			"`user_principal_name`/`display_name` is stored empty — Active Directory does not generate " +
			"them (generation is an ADUC GUI behaviour), so set them explicitly if needed.\n\n" +
			"~> **change_password_at_logon:** after the user signs in and changes their password, this " +
			"correctly reads `false`; a still-`true` config then shows a one-time diff whose apply would " +
			"re-force the change. Remove the attribute (or set it `false`) after first logon.",

		Attributes: map[string]schema.Attribute{
			// ---- Identity ----
			"name": schema.StringAttribute{
				Required:    true,
				Description: "CN of the user (-Name). A change renames in place via Rename-ADObject -NewName. Max 64 chars; no leading/trailing space.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 64),
					stringvalidator.RegexMatches(
						adUserForbiddenCharsRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					adUserNameValidator{},
				},
			},
			"sam_account_name": schema.StringAttribute{
				Required:    true,
				Description: "Pre-Windows-2000 logon name (-SamAccountName). Changed in place via Set-ADUser.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					stringvalidator.RegexMatches(
						adUserForbiddenCharsRegex,
						"must not contain any of the forbidden characters: / \\ [ ] : ; | = , + * ? < > \"",
					),
					adUserNameValidator{},
				},
			},
			"user_principal_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "User principal name (-UserPrincipalName). When omitted it is stored empty in Active Directory at create (AD does not generate a default UPN — generation is an ADUC GUI behaviour), so set it explicitly if needed; Computed so the read value is recorded in state. Cannot be cleared: omitting it leaves the existing value unchanged.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(1024),
					stringvalidator.RegexMatches(
						adUserUPNRegex,
						"must be in local@suffix form with no whitespace (e.g. \"jdoe@example.com\")",
					),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"path": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Distinguished name of the container/OU holding the user (-Path; plain DN string, no dependency on windows_ad_organizational_unit #532). Derived on read as the parent DN of distinguished_name. A change moves in place via Move-ADObject -TargetPath; cannot be cleared. Either the escaped canonical spelling AD returns (e.g. \"OU=A \\#B,DC=example,DC=com\") or the equivalent unescaped spelling is accepted: spellings that denote the same DN are treated as equal, and the configured spelling is preserved in state. The data source twin always surfaces the AD-canonical escaped spelling for this attribute, so the resource state spelling may differ textually from the data source for the same DN when configured unescaped.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"given_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "First name (-GivenName), static default \"\". Clear via -Clear givenName.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"surname": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Last name (-Surname), static default \"\". Clear via -Clear sn.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"initials": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Middle initials (-Initials), static default \"\". Clear via -Clear initials.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(6),
				},
			},
			"other_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Middle name / other name (-OtherName), static default \"\". Clear via -Clear middleName.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"display_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Display name (-DisplayName). When omitted it is stored empty in Active Directory at create (AD does not generate one from name/given+surname — generation is an ADUC GUI behaviour), so set it explicitly if needed; Computed with no default so the read value is recorded in state. Cannot be cleared: omitting it leaves the existing value unchanged.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.UTF8LengthAtMost(256),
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

			// ---- Account ----
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Whether the account is enabled (-Enabled), static default false (the AD default; New-ADUser creates disabled accounts). Create always builds the object disabled and applies the planned value in the final Set-ADUser phase.",
			},
			"account_expiration_date": schema.StringAttribute{
				Optional:    true,
				Description: "Account expiry (-AccountExpirationDate) in canonical RFC3339 UTC second-precision Z form; null means never expires. Optional-only so removal returns the account to never-expires (accountExpires is not deletable via -Clear). Past dates are accepted (account already expired).",
				Validators: []validator.String{
					adUserAccountExpirationDateValidator{},
				},
			},
			"change_password_at_logon": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Force password change at next logon (-ChangePasswordAtLogon), derived on read from pwdLastSet == 0 (PasswordLastSet null/1601 sentinel). No static default: omitted at create means do not send the parameter. Sent when known and different from prior state, and re-sent after a same-apply password rotation even when unchanged (a reset clears pwdLastSet); always applied after any password reset in the same apply. Conflicts with password_never_expires=true (config validator). Post-sign-in it correctly reads false.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"cannot_change_password": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "User may not change their own password (-CannotChangePassword), static default false.",
			},
			"password_never_expires": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Password never expires regardless of domain policy (-PasswordNeverExpires), static default false. Conflicts with change_password_at_logon=true (config validator).",
			},
			"password_not_required": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Account may have no password (-PasswordNotRequired), static default false. true permits creating/enabling the account without password_wo.",
			},
			"smartcard_logon_required": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Smart-card logon required (-SmartcardLogonRequired; note cmdlet spelling), static default false.",
			},
			"account_not_delegated": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Account is trusted for delegation sensitive flag, i.e. not delegated (-AccountNotDelegated), static default false.",
			},

			// ---- Organization ----
			"title": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Job title (-Title), static default \"\". Clear via -Clear title.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(128),
				},
			},
			"department": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Department (-Department), static default \"\". Clear via -Clear department.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"division": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Division (-Division), static default \"\". Clear via -Clear division.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(256),
				},
			},
			"company": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Company (-Company), static default \"\". Clear via -Clear company.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"organization": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Organization (-Organization), static default \"\". Clear via -Clear o.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(64),
				},
			},
			"office": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Office location (-Office), static default \"\". Clear via -Clear physicalDeliveryOfficeName.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(128),
				},
			},
			"employee_id": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Employee ID (-EmployeeID), static default \"\". Clear via -Clear employeeID.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(16),
				},
			},
			"employee_number": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Employee number (-EmployeeNumber), static default \"\". Clear via -Clear employeeNumber.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(512),
				},
			},
			"manager": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Distinguished name of the manager user (-Manager), static default \"\". Either the escaped canonical spelling AD returns (e.g. \"CN=Doe\\, John,DC=example,DC=com\") or the equivalent unescaped spelling is accepted: spellings that denote the same DN are treated as equal, and the configured spelling is preserved in state. Clear via -Clear manager. The data source twin always surfaces the AD-canonical escaped spelling for this attribute, so the resource state spelling may differ textually from the data source for the same DN when configured unescaped.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						adUserManagerDNRegex,
						"when non-empty, must be a distinguished name (e.g. \"CN=Jane Doe,OU=People,DC=example,DC=com\")",
					),
				},
			},

			// ---- Contact ----
			"email_address": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Email address (-EmailAddress), static default \"\". Clear via -Clear mail.",
				Validators: []validator.String{
					stringvalidator.UTF8LengthAtMost(256),
				},
			},
			"office_phone": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Office phone (-OfficePhone), static default \"\". Clear via -Clear telephoneNumber.",
			},
			"mobile_phone": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Mobile phone (-MobilePhone), static default \"\". Clear via -Clear mobile.",
			},
			"home_phone": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Home phone (-HomePhone), static default \"\". Clear via -Clear homePhone.",
			},
			"fax": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Fax number (-Fax), static default \"\". Clear via -Clear facsimileTelephoneNumber.",
			},
			"home_page": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Home page URL (-HomePage), static default \"\". Clear via -Clear wWWHomePage.",
			},

			// ---- Address ----
			"street_address": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Street address (-StreetAddress), static default \"\". Clear via -Clear streetAddress.",
			},
			"po_box": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "PO box (-POBox), static default \"\". Clear via -Clear postOfficeBox.",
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

			// ---- Profile ----
			"home_directory": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Home directory UNC path (-HomeDirectory), static default \"\". Clear via -Clear homeDirectory.",
			},
			"home_drive": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Home drive letter (-HomeDrive), static default \"\". Clear via -Clear homeDrive.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						adUserHomeDriveRegex,
						"when non-empty, must be a drive letter (e.g. \"H:\")",
					),
				},
			},
			"profile_path": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Profile path (-ProfilePath), static default \"\". Clear via -Clear profilePath.",
			},
			"script_path": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Logon script path (-ScriptPath), static default \"\". Clear via -Clear scriptPath.",
			},
			"logon_workstations": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Computer names this user may log on from (-LogonWorkstations comma-separated string). Optional-only: null/omitted means unrestricted and clears via -Clear userWorkStations; past an explicit value AD returns the list as stored. AD does not verify the named computers exist.",
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					adUserLogonWorkstationsValidator{},
				},
			},

			// ---- Password (WriteOnly) ----
			"password_wo": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "WriteOnly initial/rotation password (TPF WriteOnly, never in state). Sent on stdin only, converted to SecureString on the host. Requires password_wo_version (AlsoRequires). Changing only this value without bumping the version is a silent no-op. After import it is null; set it together with a fresh version before the next apply.",
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("password_wo_version")),
					secretNoLineBreakValidator{},
				},
			},
			"password_wo_version": schema.Int64Attribute{
				Optional:    true,
				Description: "Rotation counter for password_wo. Create applies the password when password_wo is set; update re-applies only when this value differs from prior state. On any partial failure it is restored from prior state (create: not advanced from null) so the retry still diffs (ADR-0012).",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},

			// ---- Computed ----
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform ID: the objectGUID as an unbraced lowercase GUID string ([string]$user.ObjectGuid). Stable across rename/move (ADR-0015).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"distinguished_name": schema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the user object as returned by AD.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sid": schema.StringAttribute{
				Computed:    true,
				Description: "Security identifier (S-1-5-21-...) of the user object as returned by AD.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to adUserDefaultTimeout
			// so a stalled AD operation surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely.
			"timeouts": timeouts.Attributes(ctx, adUserTimeoutsOpts),
		},
	}
}

// ConfigValidators returns the resource-level cross-field validators.
func (r *windowsADUserResource) ConfigValidators(
	_ context.Context,
) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		adUserConfigValidator{},
	}
}

// Configure extracts the *winclient.Client from provider data and
// constructs a winclient.ADUserClient.
func (r *windowsADUserResource) Configure(
	_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse,
) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewWindowsADUserClient(c)
}

// ---------------------------------------------------------------------------
// ModifyPlan — create-scoped enabled-without-password guard
// ---------------------------------------------------------------------------

// ModifyPlan rejects, at plan time and on CREATE only (prior state is
// null), a configuration that enables the account with no password
// material: enabled=true requires password_wo (with
// password_wo_version), or password_not_required=true, or
// enabled=false. A plain ConfigValidator cannot express this: it
// also runs on updates, where enabling an account whose password was
// set by an earlier apply is legitimate even when password_wo is no
// longer in config. The Create handler repeats the check as a
// pre-flight guard before any remote call (defense in depth for
// callers that bypass planning).
//
// On UPDATE it also handles the distinguished name: the attribute is
// Computed with UseStateForUnknown, so an unchanged update correctly
// plans the prior DN. A planned `path` change moves the object and a
// planned `name` change renames it (both in place, winclient
// Update), so the DN necessarily changes while the plan would
// otherwise carry the prior DN as a known value — Terraform core
// then rejects the successful post-move/rename read as an
// inconsistent result. When the planned path or name differs from
// prior state (unknown counts as differing — see
// adUserStringChanged), ModifyPlan therefore marks
// distinguished_name unknown in the plan so the applied read is
// accepted. The sibling computed attributes need no such treatment:
// `id` (objectGUID) and `sid` are stable across move/rename, and
// `path` either carries the known new value that triggered the move
// or (rename only) keeps the same parent DN the read returns.
//
// F19: the path comparison is DN-canonical (adUserDNPathChanged) —
// AD returns escaped DNs while configuration may spell the same DN
// unescaped, and a plan modifier rewriting a known configured value
// to the canonical form would be rejected by Terraform core as an
// invalid plan on create (windows_partition / windows_dns_client
// precedent). Instead, a spelling-only path/manager difference is
// folded back to the prior-state spelling here (core accepts a
// planned value matching prior state), the winclient move/Set diffs
// compare canonically, and Create/Update/Read echo the planned or
// prior spelling into state when the observed DN is canonically
// equal (adUserEchoPreferredDNSpelling).
func (r *windowsADUserResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}
	if !req.State.Raw.IsNull() {
		// Update: the create-scoped guard does not apply, but a
		// path/name change (unknown counts as changed) invalidates
		// the planned DN (see the doc comment above).
		var plan, prior windowsADUserModel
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
		// value back to the prior-state spelling. Terraform core
		// accepts a planned value that disagrees with configuration
		// when it exactly matches prior state (the windows_partition
		// canonicalisation precedent), which makes the plan empty
		// for these attributes; the winclient move/Set diffs and the
		// apply-time spelling echo are the second and third legs.
		if !plan.Path.IsNull() && !plan.Path.IsUnknown() &&
			!prior.Path.IsNull() && !prior.Path.IsUnknown() &&
			plan.Path.ValueString() != prior.Path.ValueString() &&
			winclient.ADUserDNsEqual(plan.Path.ValueString(), prior.Path.ValueString()) {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("path"), prior.Path)...)
		}
		if !plan.Manager.IsNull() && !plan.Manager.IsUnknown() &&
			!prior.Manager.IsNull() && !prior.Manager.IsUnknown() &&
			plan.Manager.ValueString() != prior.Manager.ValueString() &&
			winclient.ADUserDNsEqual(plan.Manager.ValueString(), prior.Manager.ValueString()) {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("manager"), prior.Manager)...)
		}
		return
	}

	var plan, config windowsADUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	if adUserEnabledWithoutPassword(plan.Enabled, plan.PasswordNotRequired) &&
		effectiveADUserPassword(plan, config) == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("enabled"),
			"enabled account requires a password at create time",
			"enabled = true at create requires either password_wo together with "+
				"password_wo_version, or password_not_required = true. "+
				"Otherwise set enabled = false and enable the account in a later apply "+
				"once a password has been set.",
		)
	}
}

// adUserStringChanged reports whether a planned string differs from
// its prior-state value. An unknown planned value counts as changed:
// basetypes Equal is false for unknown != known, and an unknown
// path/name is reachable on update when it depends on a same-apply
// computed value from another resource — the value resolves at
// apply, the move/rename then happens, and the read DN would differ
// from the known planned DN (UseStateForUnknown), reproducing the
// inconsistent-result failure. Marking DN unknown is safe because
// DN is computed-only and not an Update input (unlike path, which is
// an input and is therefore never marked unknown here).
func adUserStringChanged(planned, prior types.String) bool {
	return !planned.Equal(prior)
}

// adUserDNPathChanged reports whether a planned path differs from
// its prior-state value as a distinguished name (F19). Null/unknown
// values defer to exact equality (unknown counts as changed, per
// adUserStringChanged); known values compare canonically via
// winclient.ADUserDNsEqual, so a spelling-only difference (bare "#"
// vs escaped "\#", spaces after separators, attribute-name case)
// does not count as a move and therefore does not spuriously mark
// distinguished_name unknown.
func adUserDNPathChanged(planned, prior types.String) bool {
	if planned.IsNull() || planned.IsUnknown() || prior.IsNull() || prior.IsUnknown() {
		return !planned.Equal(prior)
	}
	return !winclient.ADUserDNsEqual(planned.ValueString(), prior.ValueString())
}

// adUserEnabledWithoutPassword reports whether the planned account
// is enabled while password_not_required is not known-true.
func adUserEnabledWithoutPassword(enabled, passwordNotRequired types.Bool) bool {
	if enabled.IsNull() || enabled.IsUnknown() || !enabled.ValueBool() {
		return false
	}
	return passwordNotRequired.IsNull() || passwordNotRequired.IsUnknown() || !passwordNotRequired.ValueBool()
}

// effectiveADUserPassword returns the WriteOnly password material
// for Create/Update. WriteOnly values are null in the plan handed
// to ApplyResourceChange, so the config value is authoritative; the
// plan value is consulted as a fallback for callers that bypass
// Config (unit tests driving Plan only). The value is never logged
// or placed in diagnostics.
func effectiveADUserPassword(plan, config windowsADUserModel) string {
	if !config.PasswordWO.IsNull() && !config.PasswordWO.IsUnknown() {
		if v := config.PasswordWO.ValueString(); v != "" {
			return v
		}
	}
	if !plan.PasswordWO.IsNull() && !plan.PasswordWO.IsUnknown() {
		if v := plan.PasswordWO.ValueString(); v != "" {
			return v
		}
	}
	return ""
}

// adUserPasswordVersionChanged reports whether password_wo_version
// changed between prior state and plan. Unknown values (first
// apply, import paths) never count as a change.
func adUserPasswordVersionChanged(plan, prior windowsADUserModel) bool {
	if plan.PasswordWoVersion.IsUnknown() || prior.PasswordWoVersion.IsUnknown() {
		return false
	}
	return !plan.PasswordWoVersion.Equal(prior.PasswordWoVersion)
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create creates the Active Directory user via the winclient phased
// flow (preflight, New-ADUser disabled without -Password, optional
// stdin password reset, finalize). Partial failures persist the
// observed state (tainted) without advancing password_wo_version
// from null, so fixing the cause and re-applying converges
// (ADR-0012).
func (r *windowsADUserResource) Create(
	ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse,
) {
	var plan, config windowsADUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, adUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_ad_user Create", map[string]interface{}{
		"name":                plan.Name.ValueString(),
		"sam_account_name":    plan.SamAccountName.ValueString(),
		"enabled":             plan.Enabled.ValueBool(),
		"password_wo_version": plan.PasswordWoVersion.ValueInt64(),
	})

	password := effectiveADUserPassword(plan, config)

	// Pre-flight (mirrors the ModifyPlan create guard): no remote
	// call is made for an enabled account with no password path.
	if adUserEnabledWithoutPassword(plan.Enabled, plan.PasswordNotRequired) && password == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("enabled"),
			"enabled account requires a password at create time",
			"enabled = true at create requires either password_wo together with "+
				"password_wo_version, or password_not_required = true. "+
				"Otherwise set enabled = false and enable the account in a later apply "+
				"once a password has been set.",
		)
		return
	}

	input, idiags := planToADUserInput(ctx, plan)
	resp.Diagnostics.Append(idiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	st, err := r.client.Create(ctx, input, password)
	if err != nil {
		if st != nil {
			// Partial failure (ADR-0012): persist the observed
			// (disabled, possibly password-less) account as
			// tainted. password_wo_version is NOT advanced from
			// null so the retry still diffs the password phase.
			next := adUserModelFromState(st)
			adUserEchoPreferredDNSpelling(&next, plan.Path, plan.Manager)
			next.PasswordWoVersion = types.Int64Null()
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADUserDiag(&resp.Diagnostics, "Create windows_ad_user failed", err)
		return
	}

	next := adUserModelFromState(st)
	adUserEchoPreferredDNSpelling(&next, plan.Path, plan.Manager)
	next.PasswordWoVersion = plan.PasswordWoVersion
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes state from Active Directory. A missing user
// removes the resource from state; password_wo_version and
// timeouts are preserved from prior state (AD cannot return them).
func (r *windowsADUserResource) Read(
	ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse,
) {
	var state windowsADUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, adUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_user Read", map[string]interface{}{
		"id":                 id,
		"sam_account_name":   state.SamAccountName.ValueString(),
		"distinguished_name": state.DistinguishedName.ValueString(),
	})

	st, err := r.client.Read(ctx, id)
	if err != nil {
		addADUserDiag(&resp.Diagnostics, "Read windows_ad_user failed", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	next := adUserModelFromState(st)
	// F19: keep the recorded spelling when the refreshed DN is
	// canonically the same DN, so a refresh never flips unescaped
	// state to the escaped form AD returns (perpetual diff).
	adUserEchoPreferredDNSpelling(&next, state.Path, state.Manager)
	next.PasswordWoVersion = state.PasswordWoVersion
	next.Timeouts = state.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place changes (nothing is ForceNew). Password
// rotation fires only when password_wo_version differs from prior
// state; requesting a rotation without password_wo material (e.g.
// right after import) is a pre-flight error before any remote call.
// On partial failure the observed state is persisted with
// password_wo_version restored from prior state so the retry still
// diffs the rotation (ADR-0012).
func (r *windowsADUserResource) Update(
	ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse,
) {
	var plan, prior, config windowsADUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, adUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	id := prior.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_user Update", map[string]interface{}{
		"id":                        id,
		"prior_sam_account_name":    prior.SamAccountName.ValueString(),
		"plan_sam_account_name":     plan.SamAccountName.ValueString(),
		"plan_password_wo_version":  plan.PasswordWoVersion.ValueInt64(),
		"prior_password_wo_version": prior.PasswordWoVersion.ValueInt64(),
	})

	rotationPassword := ""
	if adUserPasswordVersionChanged(plan, prior) {
		rotationPassword = effectiveADUserPassword(plan, config)
		if rotationPassword == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("password_wo"),
				"password rotation requested without password material",
				"password_wo_version changed, but password_wo is not set. "+
					"Set password_wo together with the new password_wo_version before applying "+
					"(right after terraform import, password_wo is null in state and must be supplied in configuration).",
			)
			return
		}
	}

	input, idiags := planToADUserInput(ctx, plan)
	resp.Diagnostics.Append(idiags...)
	priorState, pdiags := adUserStateFromModel(ctx, prior)
	resp.Diagnostics.Append(pdiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	st, err := r.client.Update(ctx, id, priorState, input, rotationPassword)
	if err != nil {
		if st != nil {
			next := adUserModelFromState(st)
			adUserEchoPreferredDNSpelling(&next, plan.Path, plan.Manager)
			// Restore the version marker from PRIOR state: a
			// failed rotation must never advance it (ADR-0012).
			next.PasswordWoVersion = prior.PasswordWoVersion
			next.Timeouts = plan.Timeouts
			resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
		}
		addADUserDiag(&resp.Diagnostics, "Update windows_ad_user failed", err)
		return
	}

	next := adUserModelFromState(st)
	adUserEchoPreferredDNSpelling(&next, plan.Path, plan.Manager)
	next.PasswordWoVersion = plan.PasswordWoVersion
	next.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the Active Directory user by objectGUID.
// not_found is treated as success (already gone).
func (r *windowsADUserResource) Delete(
	ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse,
) {
	var state windowsADUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, adUserDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	tflog.Debug(ctx, "windows_ad_user Delete", map[string]interface{}{"id": id})

	if err := r.client.Delete(ctx, id); err != nil {
		if winclient.IsADUserError(err, winclient.ADUserErrorNotFound) {
			return // already gone
		}
		addADUserDiag(&resp.Diagnostics, "Delete windows_ad_user failed", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState imports an existing user by objectGUID (braced or
// unbraced), distinguished name, or sAMAccountName — a single
// Get-ADUser -Identity lookup resolves all three. The state id is
// always the unbraced lowercase objectGUID; password_wo and
// password_wo_version start null.
func (r *windowsADUserResource) ImportState(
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
			"Provide the objectGUID, distinguished name (DN), or sAMAccountName of the windows_ad_user to import.")
		return
	}

	st, err := r.client.Import(ctx, identity)
	if err != nil {
		addADUserDiag(&resp.Diagnostics,
			fmt.Sprintf("Cannot import windows_ad_user %q", identity), err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: user not found",
			fmt.Sprintf("No Active Directory user found with identity %q.", identity),
		)
		return
	}

	next := adUserModelFromState(st)
	next.PasswordWoVersion = types.Int64Null()
	next.Timeouts = adUserNullTimeouts()
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// adUserNullTimeouts returns a null timeouts value carrying the
// schema's attribute types (import starts from no prior state; the
// zero timeouts.Value wraps an object with no attribute types,
// which the framework rejects on State.Set — windows_local_user
// luNullTimeouts precedent).
func adUserNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if adUserTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if adUserTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if adUserTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if adUserTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// adUserEchoPreferredDNSpelling preserves the preferred spelling
// of the DN-valued attributes (path, manager) in the model built
// from observed state when the observed DN is canonically equal to
// it (F19 mechanism B): AD returns DNs in escaped canonical form
// ("\#Hash") while the configuration may spell the same DN
// unescaped ("#Hash") — writing the observed spelling verbatim
// would make Terraform core reject the apply as an inconsistent
// result. Callers pass the planned value on Create/Update (the
// windows_timezone / windows_smb_share spelling-preservation
// precedent) and the prior state value on Read, so neither a
// refresh nor an escaped<->unescaped configuration switch ever
// flips the recorded spelling without a genuine DN change. A
// null/unknown/empty preference, or a genuinely different observed
// DN, keeps the observed value so drift still surfaces.
func adUserEchoPreferredDNSpelling(m *windowsADUserModel, preferredPath, preferredManager types.String) {
	if !preferredPath.IsNull() && !preferredPath.IsUnknown() && preferredPath.ValueString() != "" &&
		m.Path.ValueString() != "" &&
		winclient.ADUserDNsEqual(preferredPath.ValueString(), m.Path.ValueString()) {
		m.Path = preferredPath
	}
	if !preferredManager.IsNull() && !preferredManager.IsUnknown() && preferredManager.ValueString() != "" &&
		m.Manager.ValueString() != "" &&
		winclient.ADUserDNsEqual(preferredManager.ValueString(), m.Manager.ValueString()) {
		m.Manager = preferredManager
	}
}

// adUserModelFromState converts observed winclient state into the
// Terraform model. PasswordWoVersion and Timeouts are intentionally
// left unset — callers preserve or set them per operation
// (ADR-LU-3-style contract: AD cannot return them). Plain strings
// keep "" (the static-default clear value); account_expiration_date
// and logon_workstations map "" / nil to null.
func adUserModelFromState(st *winclient.ADUserState) windowsADUserModel {
	m := windowsADUserModel{
		ID:                     types.StringValue(st.ID),
		Name:                   types.StringValue(st.Name),
		SamAccountName:         types.StringValue(st.SamAccountName),
		UserPrincipalName:      types.StringValue(st.UserPrincipalName),
		Path:                   types.StringValue(st.Path),
		GivenName:              types.StringValue(st.GivenName),
		Surname:                types.StringValue(st.Surname),
		Initials:               types.StringValue(st.Initials),
		OtherName:              types.StringValue(st.OtherName),
		DisplayName:            types.StringValue(st.DisplayName),
		Description:            types.StringValue(st.Description),
		Enabled:                types.BoolValue(st.Enabled),
		ChangePasswordAtLogon:  types.BoolValue(st.ChangePasswordAtLogon),
		CannotChangePassword:   types.BoolValue(st.CannotChangePassword),
		PasswordNeverExpires:   types.BoolValue(st.PasswordNeverExpires),
		PasswordNotRequired:    types.BoolValue(st.PasswordNotRequired),
		SmartcardLogonRequired: types.BoolValue(st.SmartcardLogonRequired),
		AccountNotDelegated:    types.BoolValue(st.AccountNotDelegated),
		Title:                  types.StringValue(st.Title),
		Department:             types.StringValue(st.Department),
		Division:               types.StringValue(st.Division),
		Company:                types.StringValue(st.Company),
		Organization:           types.StringValue(st.Organization),
		Office:                 types.StringValue(st.Office),
		EmployeeID:             types.StringValue(st.EmployeeID),
		EmployeeNumber:         types.StringValue(st.EmployeeNumber),
		Manager:                types.StringValue(st.Manager),
		EmailAddress:           types.StringValue(st.EmailAddress),
		OfficePhone:            types.StringValue(st.OfficePhone),
		MobilePhone:            types.StringValue(st.MobilePhone),
		HomePhone:              types.StringValue(st.HomePhone),
		Fax:                    types.StringValue(st.Fax),
		HomePage:               types.StringValue(st.HomePage),
		StreetAddress:          types.StringValue(st.StreetAddress),
		POBox:                  types.StringValue(st.POBox),
		City:                   types.StringValue(st.City),
		State:                  types.StringValue(st.State),
		PostalCode:             types.StringValue(st.PostalCode),
		Country:                types.StringValue(st.Country),
		HomeDirectory:          types.StringValue(st.HomeDirectory),
		HomeDrive:              types.StringValue(st.HomeDrive),
		ProfilePath:            types.StringValue(st.ProfilePath),
		ScriptPath:             types.StringValue(st.ScriptPath),
		DistinguishedName:      types.StringValue(st.DistinguishedName),
		SID:                    types.StringValue(st.SID),
	}

	if st.AccountExpirationDate != "" {
		m.AccountExpirationDate = types.StringValue(st.AccountExpirationDate)
	} else {
		m.AccountExpirationDate = types.StringNull()
	}

	if st.LogonWorkstations == nil {
		m.LogonWorkstations = types.ListNull(types.StringType)
	} else {
		elems := make([]attr.Value, 0, len(st.LogonWorkstations))
		for _, v := range st.LogonWorkstations {
			elems = append(elems, types.StringValue(v))
		}
		m.LogonWorkstations = types.ListValueMust(types.StringType, elems)
	}

	return m
}

// planToADUserInput converts a plan model into winclient desired
// state. Pointer fields (user_principal_name, path, display_name,
// account_expiration_date, change_password_at_logon) are set only
// for known, non-empty planned values: null/unknown means "not
// configured" (AD default / no diff), never an explicit clear —
// clearing is expressed by the static-default "" plain strings and
// by account_expiration_date / logon_workstations going null.
func planToADUserInput(ctx context.Context, m windowsADUserModel) (winclient.ADUserInput, diag.Diagnostics) {
	var diags diag.Diagnostics

	in := winclient.ADUserInput{
		Name:                   m.Name.ValueString(),
		SamAccountName:         m.SamAccountName.ValueString(),
		GivenName:              m.GivenName.ValueString(),
		Surname:                m.Surname.ValueString(),
		Initials:               m.Initials.ValueString(),
		OtherName:              m.OtherName.ValueString(),
		Description:            m.Description.ValueString(),
		Enabled:                m.Enabled.ValueBool(),
		CannotChangePassword:   m.CannotChangePassword.ValueBool(),
		PasswordNeverExpires:   m.PasswordNeverExpires.ValueBool(),
		PasswordNotRequired:    m.PasswordNotRequired.ValueBool(),
		SmartcardLogonRequired: m.SmartcardLogonRequired.ValueBool(),
		AccountNotDelegated:    m.AccountNotDelegated.ValueBool(),
		Title:                  m.Title.ValueString(),
		Department:             m.Department.ValueString(),
		Division:               m.Division.ValueString(),
		Company:                m.Company.ValueString(),
		Organization:           m.Organization.ValueString(),
		Office:                 m.Office.ValueString(),
		EmployeeID:             m.EmployeeID.ValueString(),
		EmployeeNumber:         m.EmployeeNumber.ValueString(),
		Manager:                m.Manager.ValueString(),
		EmailAddress:           m.EmailAddress.ValueString(),
		OfficePhone:            m.OfficePhone.ValueString(),
		MobilePhone:            m.MobilePhone.ValueString(),
		HomePhone:              m.HomePhone.ValueString(),
		Fax:                    m.Fax.ValueString(),
		HomePage:               m.HomePage.ValueString(),
		StreetAddress:          m.StreetAddress.ValueString(),
		POBox:                  m.POBox.ValueString(),
		City:                   m.City.ValueString(),
		State:                  m.State.ValueString(),
		PostalCode:             m.PostalCode.ValueString(),
		Country:                m.Country.ValueString(),
		HomeDirectory:          m.HomeDirectory.ValueString(),
		HomeDrive:              m.HomeDrive.ValueString(),
		ProfilePath:            m.ProfilePath.ValueString(),
		ScriptPath:             m.ScriptPath.ValueString(),
	}

	if !m.UserPrincipalName.IsNull() && !m.UserPrincipalName.IsUnknown() {
		if v := m.UserPrincipalName.ValueString(); v != "" {
			in.UserPrincipalName = &v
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
	if !m.AccountExpirationDate.IsNull() && !m.AccountExpirationDate.IsUnknown() {
		if v := m.AccountExpirationDate.ValueString(); v != "" {
			in.AccountExpirationDate = &v
		}
	}
	if !m.ChangePasswordAtLogon.IsNull() && !m.ChangePasswordAtLogon.IsUnknown() {
		v := m.ChangePasswordAtLogon.ValueBool()
		in.ChangePasswordAtLogon = &v
	}
	if !m.LogonWorkstations.IsNull() && !m.LogonWorkstations.IsUnknown() {
		var elems []types.String
		diags.Append(m.LogonWorkstations.ElementsAs(ctx, &elems, false)...)
		if !diags.HasError() && len(elems) > 0 {
			strs := make([]string, 0, len(elems))
			for _, e := range elems {
				strs = append(strs, e.ValueString())
			}
			in.LogonWorkstations = strs
		}
	}

	return in, diags
}

// adUserStateFromModel reconstructs the prior observed winclient
// state from Terraform state, for the winclient Update diff. Only
// fields the diff reads are populated beyond identity.
func adUserStateFromModel(ctx context.Context, m windowsADUserModel) (*winclient.ADUserState, diag.Diagnostics) {
	var diags diag.Diagnostics

	st := &winclient.ADUserState{
		ID:                     m.ID.ValueString(),
		Name:                   m.Name.ValueString(),
		SamAccountName:         m.SamAccountName.ValueString(),
		UserPrincipalName:      m.UserPrincipalName.ValueString(),
		Path:                   m.Path.ValueString(),
		GivenName:              m.GivenName.ValueString(),
		Surname:                m.Surname.ValueString(),
		Initials:               m.Initials.ValueString(),
		OtherName:              m.OtherName.ValueString(),
		DisplayName:            m.DisplayName.ValueString(),
		Description:            m.Description.ValueString(),
		Enabled:                m.Enabled.ValueBool(),
		AccountExpirationDate:  m.AccountExpirationDate.ValueString(),
		ChangePasswordAtLogon:  m.ChangePasswordAtLogon.ValueBool(),
		CannotChangePassword:   m.CannotChangePassword.ValueBool(),
		PasswordNeverExpires:   m.PasswordNeverExpires.ValueBool(),
		PasswordNotRequired:    m.PasswordNotRequired.ValueBool(),
		SmartcardLogonRequired: m.SmartcardLogonRequired.ValueBool(),
		AccountNotDelegated:    m.AccountNotDelegated.ValueBool(),
		Title:                  m.Title.ValueString(),
		Department:             m.Department.ValueString(),
		Division:               m.Division.ValueString(),
		Company:                m.Company.ValueString(),
		Organization:           m.Organization.ValueString(),
		Office:                 m.Office.ValueString(),
		EmployeeID:             m.EmployeeID.ValueString(),
		EmployeeNumber:         m.EmployeeNumber.ValueString(),
		Manager:                m.Manager.ValueString(),
		EmailAddress:           m.EmailAddress.ValueString(),
		OfficePhone:            m.OfficePhone.ValueString(),
		MobilePhone:            m.MobilePhone.ValueString(),
		HomePhone:              m.HomePhone.ValueString(),
		Fax:                    m.Fax.ValueString(),
		HomePage:               m.HomePage.ValueString(),
		StreetAddress:          m.StreetAddress.ValueString(),
		POBox:                  m.POBox.ValueString(),
		City:                   m.City.ValueString(),
		State:                  m.State.ValueString(),
		PostalCode:             m.PostalCode.ValueString(),
		Country:                m.Country.ValueString(),
		HomeDirectory:          m.HomeDirectory.ValueString(),
		HomeDrive:              m.HomeDrive.ValueString(),
		ProfilePath:            m.ProfilePath.ValueString(),
		ScriptPath:             m.ScriptPath.ValueString(),
		DistinguishedName:      m.DistinguishedName.ValueString(),
		SID:                    m.SID.ValueString(),
	}

	if !m.LogonWorkstations.IsNull() && !m.LogonWorkstations.IsUnknown() {
		var elems []types.String
		diags.Append(m.LogonWorkstations.ElementsAs(ctx, &elems, false)...)
		if !diags.HasError() && len(elems) > 0 {
			strs := make([]string, 0, len(elems))
			for _, e := range elems {
				strs = append(strs, e.ValueString())
			}
			st.LogonWorkstations = strs
		}
	}

	return st, diags
}

// addADUserDiag converts a winclient AD user error into a TPF
// diagnostic (kind, message, context map, cause — never secrets).
func addADUserDiag(diags *diag.Diagnostics, summary string, err error) {
	var aue *winclient.ADUserError
	if errors.As(err, &aue) {
		detail := aue.Message
		if len(aue.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range aue.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if aue.Cause != nil {
			detail += "\n\nCause: " + aue.Cause.Error()
		}
		if aue.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", aue.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
