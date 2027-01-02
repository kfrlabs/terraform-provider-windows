// Package provider: windows_smb_share resource implementation.
//
// Manages a single SMB share on a remote Windows host over SSH + PowerShell:
// the share itself (New-SmbShare / Set-SmbShare / Remove-SmbShare) plus its
// share-level access entries (Grant / Block / Revoke-SmbShareAccess).
//
// The shared directory itself is never created here: pair this resource with
// windows_directory, which owns the directory entry, and optionally with
// windows_file_acl for the NTFS permissions (Windows evaluates share and
// NTFS permissions together, the most restrictive winning).
//
// Access-set semantics (authoritative): when all four of full_access,
// change_access, read_access and no_access are omitted, the host access list
// is left untouched and never diffed. When at least one is configured, all
// four become authoritative: an empty set revokes every entry at that level,
// and any out-of-band entry (including the Everyone:Read entry New-SmbShare
// creates by default) is revoked as stale.
//
// observed_access is computed-only and always mirrors the host access list
// as "<Name>:<Level>" entries, in both modes. In unmanaged mode a broad
// observed entry (Everyone / Authenticated Users) warns on every
// apply/read until an access set is configured.
//
// Spec alignment: windows_smb_share spec v1 (issue #221).
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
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
	_ resource.Resource                     = (*windowsSmbShareResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsSmbShareResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsSmbShareResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsSmbShareResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsSmbShareResource)(nil)
)

// NewWindowsSmbShareResource is the constructor registered in provider.go.
func NewWindowsSmbShareResource() resource.Resource {
	return &windowsSmbShareResource{}
}

// windowsSmbShareResource is the TPF resource type for windows_smb_share.
type windowsSmbShareResource struct {
	client winclient.SmbShareClient
}

// windowsSmbShareModel is the Terraform plan/state model for windows_smb_share.
type windowsSmbShareModel struct {
	ID                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	Path                  types.String `tfsdk:"path"`
	Description           types.String `tfsdk:"description"`
	FolderEnumerationMode types.String `tfsdk:"folder_enumeration_mode"`
	CachingMode           types.String `tfsdk:"caching_mode"`
	ConcurrentUserLimit   types.Int64  `tfsdk:"concurrent_user_limit"`
	EncryptData           types.Bool   `tfsdk:"encrypt_data"`

	FullAccess   types.Set `tfsdk:"full_access"`
	ChangeAccess types.Set `tfsdk:"change_access"`
	ReadAccess   types.Set `tfsdk:"read_access"`
	NoAccess     types.Set `tfsdk:"no_access"`

	ObservedAccess types.Set `tfsdk:"observed_access"`

	Special  types.Bool     `tfsdk:"special"`
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// smbShareDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Share operations are normally fast,
// but a stalled PowerShell/SSH session must never block Terraform forever:
// every CRUD handler bounds its work with this default.
const smbShareDefaultTimeout = 10 * time.Minute

// windowsSmbShareNameRegex accepts 1-80 characters excluding the characters
// Windows forbids in a share name plus control characters. Reserved
// administrative names (IPC$, ADMIN$, <letter>$) are rejected separately by
// smbShareNameValidator so the diagnostic names the rule that was broken.
var windowsSmbShareNameRegex = regexp.MustCompile("^[^\x00-\x1f\x7f\\\\/\\[\\]:|<>+=;,*?\"]{1,80}$")

// windowsSmbSharePathRegex accepts a local drive-letter path (C:\dir\subdir).
// UNC paths are rejected: a share path must be local to the target host.
var windowsSmbSharePathRegex = regexp.MustCompile(`^[A-Za-z]:\\`)

// ---------------------------------------------------------------------------
// Metadata / Schema / ConfigValidators
// ---------------------------------------------------------------------------

func (r *windowsSmbShareResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_smb_share"
}

func (r *windowsSmbShareResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsSmbShareSchemaDefinition(ctx)
}

func windowsSmbShareSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages a single SMB share on a remote Windows host over SSH + PowerShell: " +
			"the share itself (`New-SmbShare` / `Set-SmbShare` / `Remove-SmbShare`) plus its share-level access entries " +
			"(`Grant-SmbShareAccess` / `Block-SmbShareAccess` / `Revoke-SmbShareAccess`).\n\n" +
			"The shared directory itself is never created here: pair this resource with `windows_directory`, which owns " +
			"the directory entry. NTFS permissions stay with `windows_file_acl`; Windows evaluates share and NTFS " +
			"permissions together, the most restrictive winning.\n\n" +
			"When all four of `full_access`, `change_access`, `read_access` and `no_access` are omitted, the host access " +
			"list is unmanaged: it is left untouched and never diffed, and the plan warns that the Windows " +
			"default `Everyone:Read` grant remains. `observed_access` (computed) always reports the host access " +
			"list as `<Name>:<Level>` entries; in unmanaged mode a broad observed entry warns on apply and " +
			"refresh until an access set is configured. When at least one is configured, all four become authoritative: " +
			"an empty set revokes every entry at that level, and any out-of-band entry is revoked as stale. Managed " +
			"creation never passes through `New-SmbShare`'s default `Everyone:Read` grant (#613): trustees are resolved " +
			"before the share exists (an unresolvable principal fails with `principal_not_found` and leaves no share), the " +
			"share is born with the desired ACL, and a failed post-create sync removes the just-created share before " +
			"reporting the error. An effectively-empty managed configuration (every set empty or omitted) ends with the Windows zero-access floor: SMB cannot " +
			"carry a zero-ACE ACL, so the share is created with a restrictive `Everyone` deny placeholder and keeps that " +
			"lone deny ACE (visible as `Everyone:No` in `observed_access`); `no_access` state stays empty and the share " +
			"never carries `Everyone:Read`. A principal may belong to at " +
			"most one set.\n\n" +
			"`encrypt_data` defaults to `false`, matching the Windows default; enabling it (`true`) is recommended " +
			"whenever the share carries sensitive data, so traffic cannot be read off the wire.\n\n" +
			"**Partial failures:** if creation fails after the share was already registered on the host, " +
			"the provider persists the observed state before reporting the error, so the resource is marked " +
			"tainted. If update fails after Windows applied part of the change (share properties or access " +
			"entries), the provider saves the observed partial state before reporting the error. " +
			"Fix the cause and run `terraform apply` again to reconcile.\n\n" +
			"A nil state on error does not guarantee nothing was created: a failure that returns no state " +
			"leaves an orphaned share that must be removed with `Remove-SmbShare` or re-adopted " +
			"with `terraform import`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "Share name. Identical to the import ID format.",
			},
			"name": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 80),
					stringvalidator.RegexMatches(windowsSmbShareNameRegex,
						`must be 1-80 characters without \ / [ ] : | < > + = ; , * ? " or control characters`),
					smbShareNameValidator{},
				},
				Description: "SMB share name. ForceNew. Reserved administrative names (IPC$, ADMIN$, <drive-letter>$) are rejected at plan time.",
			},
			"path": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{
					stringvalidator.RegexMatches(windowsSmbSharePathRegex,
						`must be a local absolute Windows path (D:\Shares\Finance); UNC paths are not accepted`),
				},
				Description: "Local absolute path of the shared directory on the target host (a trailing backslash is " +
					"normalised away). The directory must already exist at apply time; it is never created here. ForceNew.",
			},
			"description": schema.StringAttribute{
				Optional: true,
				Validators: []validator.String{
					smbShareDescriptionValidator{},
				},
				Description: "Free-form description of the share (≤256 characters).",
			},
			"folder_enumeration_mode": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(winclient.SmbShareFolderEnumerationUnrestricted),
				Validators: []validator.String{
					stringvalidator.OneOf(winclient.SmbShareValidFolderEnumerationModes()...),
				},
				Description: "Whether users see only the files they can read (`AccessBased`) or everything " +
					"(`Unrestricted`, the default).",
			},
			"caching_mode": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(winclient.SmbShareCachingManual),
				Validators: []validator.String{
					stringvalidator.OneOf(winclient.SmbShareValidCachingModes()...),
				},
				Description: "Offline file caching mode: `None`, `Manual` (the default), `Programs`, `Documents` or `BranchCache`.",
			},
			"concurrent_user_limit": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
				PlanModifiers: []planmodifier.Int64{
					smbShareConcurrentUserLimitModifier{},
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(0),
					int64validator.AtMost(winclient.SmbShareMaxConcurrentUserLimit),
				},
				Description: "Maximum number of concurrent users (0 means no limit).",
			},
			"encrypt_data": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Whether SMB encryption is required for the share. Defaults to `false`; enabling it " +
					"(`true`) is recommended whenever the share carries sensitive data.",
			},

			"full_access": schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
				MarkdownDescription: "Trustees granted full share access, as SIDs (`S-1-5-32-544`), qualified names " +
					"(`BUILTIN\\Administrators`, `DOMAIN\\user`) or bare local names. Compared by SID: renaming or " +
					"re-qualifying an account spelled as a SID (which matches regardless of its current name or " +
					"qualifier) or a bare name (which matches any qualifier) does not produce a spurious diff. " +
					"A qualified name must match exactly (case-insensitively), so renaming or re-qualifying a " +
					"qualified identity does produce a diff. Authoritative when any access set is configured; " +
					"unmanaged when all four are omitted, which emits a plan warning: the Windows default " +
					"`Everyone:Read` grant then remains on the share (visible in `observed_access`). Configure at least one set (an empty set " +
					"manages authoritatively to no access at that level) to control access explicitly.",
			},
			"change_access": schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
				MarkdownDescription: "Trustees granted change share access. Same identity semantics as `full_access`. " +
					"When all four access sets are omitted, the plan warns that the Windows default `Everyone:Read` grant remains, and the host list stays visible in `observed_access`. " +
					"Granting `Everyone` or `Authenticated Users` here warns (but still applies): prefer least privilege.",
			},
			"read_access": schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
				MarkdownDescription: "Trustees granted read share access. Same identity semantics as `full_access`. " +
					"When all four access sets are omitted, the plan warns that the Windows default `Everyone:Read` grant remains, and the host list stays visible in `observed_access`.",
			},
			"no_access": schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
				MarkdownDescription: "Trustees explicitly denied share access (`Block-SmbShareAccess`). Same identity " +
					"semantics as `full_access`. When all four access sets are omitted, the plan warns that the Windows " +
					"default `Everyone:Read` grant remains, and the host list stays visible in `observed_access`.",
			},

			// No plan modifier (deliberately, unlike `special` above): the
			// observed ACL legitimately changes on ACL-changing applies and
			// on replacement creates, so pinning prior state as the planned
			// value would fail with an inconsistent result after apply
			// (same precedent as windows_ssh_server's config_hash, F12).
			// Terraform core reuses prior state for a computed-only
			// attribute when nothing else changed, so the second plan
			// still stays empty without a modifier.
			"observed_access": schema.SetAttribute{
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: "Observed share access entries as `<Name>:<Level>` (`Full`, `Change`, `Read` or `No`), " +
					"computed-only and populated in both managed and unmanaged modes (an empty set when the host carries no entries). " +
					"In unmanaged mode a broad entry (`Everyone` / `Authenticated Users`) warns on apply and refresh until an access set is configured.",
			},

			"special": schema.BoolAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					// A normalised concurrent_user_limit plan must not flip
					// `special` unknown and loop forever: keep the prior state
					// while the value is undecided (F03).
					boolplanmodifier.UseStateForUnknown(),
				},
				MarkdownDescription: "Whether the share is administrative (`ADMIN$`, `C$`, `IPC$`). Special shares " +
					"are owned by Windows and cannot be imported; they are reported here for visibility.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to smbShareDefaultTimeout
			// so a stalled remote command surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// ConfigValidators delegates the cross-set duplicate rule to winclient so
// validation and apply cannot drift apart, and warns about over-broad grants.
func (r *windowsSmbShareResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{smbShareConfigValidator{}}
}

// ModifyPlan warns conditionally when the access sets cannot yet be decided:
// at least one set is wholly unknown and every other set is known null, so
// the plan may resolve to no access set at all and leave the unmanaged
// Windows default Everyone:Read in place. Any known non-null set (including
// an empty set, or a known set with unknown elements) counts as configured
// and suppresses the warning. All four sets known null is a no-op here —
// normally the ValidateConfig warning (#557) already owns that case, and
// duplicating it would warn twice — unless one of the attributes on
// smbShareConfigValidator's deferral list is unknown in config, in which
// case the validator early-returns without warning and ModifyPlan owns the
// warning instead. Destroy plans (null plan) and null configs are guarded
// no-ops.
func (r *windowsSmbShareResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.Config.Raw.IsNull() {
		return
	}
	var cfg windowsSmbShareModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	sets := []types.Set{cfg.FullAccess, cfg.ChangeAccess, cfg.ReadAccess, cfg.NoAccess}
	anyUnknown := false
	anyConfigured := false
	for _, s := range sets {
		switch {
		case s.IsUnknown():
			anyUnknown = true
		case !s.IsNull():
			anyConfigured = true
		}
	}
	if anyConfigured {
		return
	}
	if !anyUnknown {
		// All four sets are known null (unmanaged). The ValidateConfig
		// warning (#557) owns this case — except when a validator-deferral
		// attribute (the exact unknown list smbShareConfigValidator
		// early-returns on, minus the access sets themselves, which are
		// known null here) is unknown: the validator then warns nowhere,
		// so emit its warning here instead of leaving the plan silent.
		validatorDeferred := cfg.Name.IsUnknown() || cfg.Path.IsUnknown() || cfg.Description.IsUnknown() ||
			cfg.FolderEnumerationMode.IsUnknown() || cfg.CachingMode.IsUnknown() ||
			cfg.ConcurrentUserLimit.IsUnknown() || cfg.EncryptData.IsUnknown()
		if !validatorDeferred {
			return
		}
		resp.Diagnostics.AddAttributeWarning(
			path.Root("full_access"),
			"No access set configured: Everyone:Read default remains",
			"No access set is configured (full_access, change_access, read_access and no_access are all "+
				"omitted), so the share's access list is unmanaged and the Windows default Everyone:Read "+
				"grant will remain on the share. Configure at least one of full_access, change_access, "+
				"read_access or no_access to control access explicitly; an empty set (e.g. read_access = []) "+
				"manages authoritatively to no access at that level. The remaining access stays visible in "+
				"observed_access.",
		)
		return
	}
	resp.Diagnostics.AddAttributeWarning(
		path.Root("full_access"),
		"Access set unknown: Everyone:Read default may remain",
		"One or more of full_access, change_access, read_access and no_access is unknown and no other "+
			"access set is configured, so if this resolves to no access set, the unmanaged default "+
			"Everyone:Read will remain on the share. Configure at least one access set (an empty set "+
			"manages authoritatively to no access at that level), or accept that the remaining access "+
			"stays visible in observed_access.",
	)
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

// smbShareNameValidator rejects the reserved administrative share names
// (IPC$, ADMIN$, <drive-letter>$) that the character-class regex above lets
// through, so the diagnostic names the rule that was broken.
type smbShareNameValidator struct{}

func (v smbShareNameValidator) Description(_ context.Context) string {
	return "must not be a reserved administrative share name (IPC$, ADMIN$, <drive-letter>$)"
}
func (v smbShareNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (v smbShareNameValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	p := req.ConfigValue.ValueString()
	upper := strings.ToUpper(p)
	reserved := upper == "IPC$" || upper == "ADMIN$" ||
		(len(p) == 2 && upper[1] == '$' && upper[0] >= 'A' && upper[0] <= 'Z')
	if reserved {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid share name",
			fmt.Sprintf("share name %q is a reserved administrative share name (IPC$, ADMIN$, <drive-letter>$)", p))
	}
}

// smbShareDescriptionValidator caps the description at
// winclient.SmbShareMaxDescriptionLength characters counted in runes
// (utf8.RuneCountInString), matching the winclient check. The generic
// stringvalidator.LengthAtMost counts bytes (Go len), so a valid 256-rune
// multi-byte description (e.g. 256 runes / 318 UTF-8 bytes) would be
// wrongly rejected at plan time (F01).
type smbShareDescriptionValidator struct{}

func (v smbShareDescriptionValidator) Description(_ context.Context) string {
	return fmt.Sprintf("description must be at most %d characters", winclient.SmbShareMaxDescriptionLength)
}
func (v smbShareDescriptionValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (v smbShareDescriptionValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	n := utf8.RuneCountInString(req.ConfigValue.ValueString())
	if n > winclient.SmbShareMaxDescriptionLength {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid description length",
			fmt.Sprintf("description must be at most %d characters, got %d.", winclient.SmbShareMaxDescriptionLength, n))
	}
}

// smbShareConcurrentUserLimitModifier normalises the documented upper bound
// winclient.SmbShareMaxConcurrentUserLimit (4294967295, the Windows UInt32
// max meaning unlimited) to 0: the host stores unlimited as 0, so keeping
// 4294967295 in the plan would end in "inconsistent result after apply"
// plus a perpetual diff (F03). The normalisation only fires when the prior
// state is known and already 0: then plan==prior keeps the plan valid under
// Terraform core's rule (planned value must match config OR prior). On
// create (null prior) or when prior differs from 0, the plan keeps the
// configured max so plan and destroy stay valid; the handler still sends 0
// to the host (defence-in-depth in smbShareSettingsFromModel) and Read
// preserves the configured max when the host reports 0 (semantic equality
// unlimited==unlimited, mirroring the F02 path echo). A warning records the
// normalisation for the operator.
type smbShareConcurrentUserLimitModifier struct{}

func (m smbShareConcurrentUserLimitModifier) Description(_ context.Context) string {
	return "Normalises the unlimited upper bound (4294967295) to 0, the value the host stores for unlimited."
}
func (m smbShareConcurrentUserLimitModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}
func (m smbShareConcurrentUserLimitModifier) PlanModifyInt64(_ context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if req.ConfigValue.ValueInt64() != winclient.SmbShareMaxConcurrentUserLimit {
		return
	}
	// Guarded rewrite (F03): only normalise when prior state is known and
	// already 0. Any other prior (null on create, or a foreign value on
	// update) keeps the configured max so the plan is not rejected as
	// invalid; convergence to the host's 0 happens via Read's echo below.
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return
	}
	if req.StateValue.ValueInt64() != 0 {
		return
	}
	resp.PlanValue = types.Int64Value(0)
	resp.Diagnostics.AddAttributeWarning(req.Path, "Unlimited concurrent user limit normalised",
		fmt.Sprintf("concurrent_user_limit %d means unlimited; the host stores unlimited as 0, so the plan is normalised to 0.",
			winclient.SmbShareMaxConcurrentUserLimit))
}

// smbShareConfigValidator runs the winclient cross-set validation at plan
// time and warns about over-broad grants.
type smbShareConfigValidator struct{}

func (v smbShareConfigValidator) Description(_ context.Context) string {
	return "validates that a principal belongs to at most one access set"
}
func (v smbShareConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v smbShareConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsSmbShareModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// An unknown value cannot be validated yet: defer to apply time.
	if cfg.Name.IsUnknown() || cfg.Path.IsUnknown() || cfg.Description.IsUnknown() ||
		cfg.FolderEnumerationMode.IsUnknown() || cfg.CachingMode.IsUnknown() ||
		cfg.ConcurrentUserLimit.IsUnknown() || cfg.EncryptData.IsUnknown() ||
		cfg.FullAccess.IsUnknown() || cfg.ChangeAccess.IsUnknown() ||
		cfg.ReadAccess.IsUnknown() || cfg.NoAccess.IsUnknown() {
		return
	}

	// A known set can still carry unknown elements (e.g.
	// change_access=[windows_local_group.x.name]): validation must wait
	// until they resolve instead of failing on a value that is undecided.
	for _, s := range []types.Set{cfg.FullAccess, cfg.ChangeAccess, cfg.ReadAccess, cfg.NoAccess} {
		if smbShareSetHasUnknownElements(s) {
			return
		}
	}

	settings, ok := smbShareSettingsFromModel(ctx, &cfg, &resp.Diagnostics)
	if !ok {
		return
	}
	if err := winclient.ValidateSmbShareSettings(&settings); err != nil {
		var se *winclient.SmbShareError
		if errors.As(err, &se) {
			resp.Diagnostics.AddError("Invalid windows_smb_share configuration", se.Message)
			return
		}
		resp.Diagnostics.AddError("Invalid windows_smb_share configuration", err.Error())
		return
	}

	// No access set configured (#557): the access list stays unmanaged and
	// the Windows default Everyone:Read grant remains on the share, so warn
	// loudly instead of silently keeping it. The unknown deferrals above
	// (whole-set unknowns and unknown elements) have already returned, so
	// this only fires when all four sets are known null; an empty but
	// configured set is non-null and manages authoritatively, so it does
	// not warn. Anchored to full_access like the broad-grant warnings
	// below (path.Root of the primary access attribute); the detail names
	// all four sets, so the path is an anchor, not a single culprit.
	if cfg.FullAccess.IsNull() && cfg.ChangeAccess.IsNull() &&
		cfg.ReadAccess.IsNull() && cfg.NoAccess.IsNull() {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("full_access"),
			"No access set configured: Everyone:Read default remains",
			"No access set is configured (full_access, change_access, read_access and no_access are all "+
				"omitted), so the share's access list is unmanaged and the Windows default Everyone:Read "+
				"grant will remain on the share. Configure at least one of full_access, change_access, "+
				"read_access or no_access to control access explicitly; an empty set (e.g. read_access = []) "+
				"manages authoritatively to no access at that level.",
		)
	}

	// Over-broad grants are flagged rather than rejected: an operator who
	// writes them may mean it, but full/change for Everyone (or
	// Authenticated Users) deserves a second look.
	for _, bucket := range []struct {
		level string
		items []string
	}{
		{"full_access", settings.FullAccess},
		{"change_access", settings.ChangeAccess},
	} {
		for _, p := range bucket.items {
			if winclient.SmbShareBroadPrincipal(p) {
				resp.Diagnostics.AddAttributeWarning(
					path.Root(bucket.level),
					"Over-broad share access grant",
					fmt.Sprintf("principal %q in %s grants access to nearly anybody; prefer least privilege and "+
						"scope the share to the accounts that need it.", p, bucket.level),
				)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func (r *windowsSmbShareResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewSmbShareClient(c)
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

// addSmbShareDiag appends a diagnostic from a SmbShareClient error.
func addSmbShareDiag(diags *diag.Diagnostics, op string, err error) {
	var se *winclient.SmbShareError
	if errors.As(err, &se) {
		switch se.Kind {
		case winclient.SmbShareErrorAlreadyExists:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "already exists"),
				se.Message,
			)
		case winclient.SmbShareErrorNotFound:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "not found"),
				se.Message+" — the share was removed out-of-band; apply will recreate it, or remove the resource from configuration.",
			)
		case winclient.SmbShareErrorPathNotFound:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "share path not found"),
				se.Message+" — the shared directory must already exist on the target host. Manage it with windows_directory.",
			)
		case winclient.SmbShareErrorAccessDenied:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "permission denied"),
				se.Message+" — managing shares requires an elevated (administrator) connection.",
			)
		case winclient.SmbShareErrorInvalidName:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "invalid name"),
				se.Message,
			)
		case winclient.SmbShareErrorPrincipalNotFound:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "unknown trustee"),
				se.Message+" — the trustee could not be resolved on the target host. Use a SID, or a name "+
					"qualified with the domain or machine it belongs to.",
			)
		case winclient.SmbShareErrorServerServiceUnavailable:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_smb_share", "Server service unavailable"),
				se.Message+" — the LanmanServer service must be running on the target host to manage SMB shares.",
			)
		default:
			diags.AddError(
				operationFailedTitle(op, "windows_smb_share"),
				se.Message,
			)
		}
		return
	}
	diags.AddError(
		operationFailedTitle(op, "windows_smb_share"),
		err.Error(),
	)
}

// smbShareSettingsFromModel builds the winclient settings from a plan or
// config model. ManageAccess is derived via smbShareSetConfigured: all four
// null (or unknown/undecided) means unmanaged, any configured set (even
// empty) means authoritative. A wholly unknown set — or a known set with
// unknown elements (e.g. a group name that is not decided until apply) —
// cannot be decided yet: the handler aborts with a diagnostic so the run is
// deferred instead of silently skipping (or forcing) the access sync on a
// value that is not resolved.
func smbShareSettingsFromModel(ctx context.Context, m *windowsSmbShareModel, diags *diag.Diagnostics) (winclient.SmbShareSettings, bool) {
	if m.FullAccess.IsUnknown() || m.ChangeAccess.IsUnknown() || m.ReadAccess.IsUnknown() || m.NoAccess.IsUnknown() {
		diags.AddError(
			"Unknown SMB share access set",
			"One or more of full_access, change_access, read_access, no_access is unknown. "+
				"Retry the apply once the referenced values are known instead of converging the access list on a guess.",
		)
		return winclient.SmbShareSettings{}, false
	}
	decode := func(s types.Set) ([]string, bool) {
		if s.IsNull() || s.IsUnknown() {
			return nil, true
		}
		// A known set with unknown elements (e.g. a group name that is not
		// decided until apply) cannot be decoded yet: defer the run instead
		// of surfacing a framework Value Conversion Error.
		if smbShareSetHasUnknownElements(s) {
			diags.AddError(
				"Unknown SMB share access set",
				"One or more of full_access, change_access, read_access, no_access is unknown. "+
					"Retry the apply once the referenced values are known instead of converging the access list on a guess.",
			)
			return nil, false
		}
		var out []string
		diags.Append(s.ElementsAs(ctx, &out, false)...)
		if diags.HasError() {
			return nil, false
		}
		if out == nil {
			out = []string{}
		}
		return out, true
	}
	full, ok := decode(m.FullAccess)
	if !ok {
		return winclient.SmbShareSettings{}, false
	}
	change, ok := decode(m.ChangeAccess)
	if !ok {
		return winclient.SmbShareSettings{}, false
	}
	read, ok := decode(m.ReadAccess)
	if !ok {
		return winclient.SmbShareSettings{}, false
	}
	no, ok := decode(m.NoAccess)
	if !ok {
		return winclient.SmbShareSettings{}, false
	}
	folderMode := m.FolderEnumerationMode.ValueString()
	if m.FolderEnumerationMode.IsNull() || m.FolderEnumerationMode.IsUnknown() {
		folderMode = ""
	}
	caching := m.CachingMode.ValueString()
	if m.CachingMode.IsNull() || m.CachingMode.IsUnknown() {
		caching = ""
	}
	// Defence in depth for F03: the plan modifier already normalises the
	// unlimited upper bound to 0, but a value reaching the handler without
	// the modifier (or a stale plan) must still hit the host as 0, the
	// value the host stores for unlimited.
	limit := m.ConcurrentUserLimit.ValueInt64()
	if !m.ConcurrentUserLimit.IsNull() && !m.ConcurrentUserLimit.IsUnknown() &&
		limit == winclient.SmbShareMaxConcurrentUserLimit {
		limit = 0
	}
	return winclient.SmbShareSettings{
		Description:           m.Description.ValueString(),
		FolderEnumerationMode: folderMode,
		CachingMode:           caching,
		ConcurrentUserLimit:   limit,
		EncryptData:           m.EncryptData.ValueBool(),
		FullAccess:            full,
		ChangeAccess:          change,
		ReadAccess:            read,
		NoAccess:              no,
		ManageAccess: smbShareSetConfigured(m.FullAccess) ||
			smbShareSetConfigured(m.ChangeAccess) ||
			smbShareSetConfigured(m.ReadAccess) ||
			smbShareSetConfigured(m.NoAccess),
	}, true
}

// smbShareSetHasUnknownElements reports whether a set carries at least one
// unknown element. A known set with unknown elements is undecided: callers
// defer instead of validating, decoding or reconciling a value that has not
// resolved yet.
func smbShareSetHasUnknownElements(s types.Set) bool {
	if s.IsNull() || s.IsUnknown() {
		return false
	}
	for _, e := range s.Elements() {
		if e.IsUnknown() {
			return true
		}
	}
	return false
}

// smbShareAccessManaged reports whether the model manages the host access
// list: true when at least one access set is configured, false when all four
// are null (unmanaged). Unknown sets are never managed, and neither is a
// known set with unknown elements: an undecided value must not flip the
// access list into authoritative mode (or surface its drift) until it
// resolves.
func smbShareAccessManaged(m *windowsSmbShareModel) bool {
	return smbShareSetConfigured(m.FullAccess) ||
		smbShareSetConfigured(m.ChangeAccess) ||
		smbShareSetConfigured(m.ReadAccess) ||
		smbShareSetConfigured(m.NoAccess)
}

// smbShareSetConfigured reports whether a single access set counts as
// configured: non-null, known, and with no unknown elements.
func smbShareSetConfigured(s types.Set) bool {
	if s.IsNull() || s.IsUnknown() || smbShareSetHasUnknownElements(s) {
		return false
	}
	return true
}

// smbShareIdentityMatches compares a declared trustee against an observed one.
//
// The SID is authoritative. Names are compared case-insensitively, and a bare
// declared name is accepted against a qualified observed one: the machine
// name of the host is not something a configuration should have to spell out.
// The fallback is one-way (#547): a qualified declared name
// ("DOMAINE1\svc-app") must match the observed name exactly — it never
// matches the same account name under a different qualifier, which may be a
// different trustee.
func smbShareIdentityMatches(declared, observedName, observedSID string) bool {
	d := strings.TrimSpace(declared)
	if d == "" {
		return false
	}
	if strings.EqualFold(d, observedSID) || strings.EqualFold(d, observedName) {
		return true
	}
	// A SID that does not match the observed SID is never the same trustee.
	if strings.HasPrefix(strings.ToUpper(d), "S-1-") {
		return false
	}
	// A qualified declared name matches only the exact observed name (or
	// SID) above; there is no bare fallback for it (#547).
	if strings.Contains(d, `\`) {
		return false
	}
	return strings.EqualFold(smbShareBareName(d), smbShareBareName(observedName))
}

// smbShareBareName strips the domain or machine qualifier from an account name.
func smbShareBareName(name string) string {
	if i := strings.LastIndex(name, `\`); i >= 0 {
		return name[i+1:]
	}
	return name
}

// reconcileSmbShareSet matches a declared access set against the observed
// trustees at the same level:
//
//   - matched: the declared spelling is kept verbatim, so "Modify"-style
//     rewrites and re-qualifications never show a diff.
//   - vanished on the host: dropped from state, so the plan recreates it.
//   - observed but not declared: appended (authoritative mode), so the plan
//     shows it has to be revoked.
//
// A null declared set means unmanaged and stays null — unless the access list
// as a whole is managed (managed=true), in which case a null set is
// authoritative-empty: observed names are returned as a non-null set so the
// plan shows the revoke, while an empty observed list keeps null (nothing to
// revoke, and a null plan already converges). An unknown declared set — or a
// known set with unknown elements — is returned unchanged: its value cannot
// be reconciled yet.
func reconcileSmbShareSet(ctx context.Context, declared types.Set, observed []winclient.SmbShareTrustee, managed bool, diags *diag.Diagnostics) types.Set {
	if declared.IsUnknown() {
		return declared
	}
	if declared.IsNull() {
		if !managed {
			return declared
		}
		// Authoritative-empty: nothing observed means nothing to revoke, so
		// keep null (a null plan already converges — materialising an empty
		// set here would perpetual-diff null vs empty). A non-empty observed
		// list is returned verbatim so the plan shows the revoke.
		if len(observed) == 0 {
			return declared
		}
		names := make([]string, 0, len(observed))
		for _, o := range observed {
			names = append(names, o.Name)
		}
		set, d := types.SetValueFrom(ctx, types.StringType, names)
		diags.Append(d...)
		if d.HasError() {
			return declared
		}
		return set
	}
	var elems []string
	// A known set with unknown elements cannot be reconciled yet: keep it
	// unchanged instead of failing the decode on an undecided value.
	if smbShareSetHasUnknownElements(declared) {
		return declared
	}
	diags.Append(declared.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return declared
	}
	consumed := make([]bool, len(observed))
	out := make([]string, 0, len(elems)+len(observed))
	for _, d := range elems {
		idx := -1
		for i, o := range observed {
			if consumed[i] {
				continue
			}
			if smbShareIdentityMatches(d, o.Name, o.SID) {
				idx = i
				break
			}
		}
		if idx < 0 {
			continue // vanished on the host
		}
		consumed[idx] = true
		out = append(out, d)
	}
	for i, o := range observed {
		if consumed[i] {
			continue
		}
		out = append(out, o.Name)
	}
	set, d := types.SetValueFrom(ctx, types.StringType, out)
	diags.Append(d...)
	if d.HasError() {
		return declared
	}
	return set
}

// smbShareObservedAccess flattens the observed host access lists into
// "<Name>:<Level>" entries. The level labels match the winclient read/sync
// script (Full, Change, Read, No — NoAccess covers Deny entries). The name
// falls back to the trustee SID when empty: winclient populates Name from
// AccountName and SID best-effort, so an empty name is defensive only; a
// trustee with neither is skipped because it cannot be represented. The
// second return carries the subset of entries whose trustee is broad
// (Everyone / Authenticated Users, by name or by SID) for the unmanaged
// warning in applySmbShareInfo. Only the grant buckets (Full, Change,
// Read) contribute to it: a broad trustee in the NoAccess bucket is a
// deny (Everyone:No), which still appears in entries but grants nothing
// and must not warn as a broad grant.
func smbShareObservedAccess(st *winclient.SmbShareInfo) (entries []string, broad []string) {
	entries = []string{}
	for _, bucket := range []struct {
		level    string
		trustees []winclient.SmbShareTrustee
		grant    bool
	}{
		{"Full", st.FullAccess, true},
		{"Change", st.ChangeAccess, true},
		{"Read", st.ReadAccess, true},
		{"No", st.NoAccess, false},
	} {
		for _, trustee := range bucket.trustees {
			name := trustee.Name
			if name == "" {
				name = trustee.SID
			}
			if name == "" {
				continue
			}
			entry := name + ":" + bucket.level
			entries = append(entries, entry)
			if bucket.grant && (winclient.SmbShareBroadPrincipal(trustee.Name) || winclient.SmbShareBroadPrincipal(trustee.SID)) {
				broad = append(broad, entry)
			}
		}
	}
	return entries, broad
}

// smbShareAllSetsDeclaredEmpty reports whether the configuration is
// effectively empty (#613): every access set is null (omitted — in
// managed mode a null set is authoritative-empty) or a known set with
// zero elements, with no unknown set and no unknown elements. This is
// the same effective-empty shape the winclient placeholder keys on
// (all desired lists empty), so e.g. read_access = [] alone qualifies.
func smbShareAllSetsDeclaredEmpty(m *windowsSmbShareModel) bool {
	for _, s := range []types.Set{m.FullAccess, m.ChangeAccess, m.ReadAccess, m.NoAccess} {
		if s.IsUnknown() {
			return false
		}
		if !s.IsNull() && len(s.Elements()) != 0 {
			return false
		}
	}
	return true
}

// smbShareIsLoneEveryoneDeny reports whether the observed deny list is
// exactly the Windows zero-access floor entry: one Everyone trustee
// (SID S-1-1-0, or the unauthenticated fallback spelling "Everyone"
// when the host payload carried no SID).
func smbShareIsLoneEveryoneDeny(trustees []winclient.SmbShareTrustee) bool {
	if len(trustees) != 1 {
		return false
	}
	t := trustees[0]
	if strings.EqualFold(t.SID, "S-1-1-0") {
		return true
	}
	return t.SID == "" && strings.EqualFold(t.Name, "Everyone")
}

// applySmbShareInfo folds the observed host state into the model. Declared
// access entries that still match are kept verbatim (no spurious diffs);
// the timeouts block is never touched here.
func applySmbShareInfo(ctx context.Context, m *windowsSmbShareModel, st *winclient.SmbShareInfo, diags *diag.Diagnostics) {
	name := st.Name
	if m.Name.ValueString() != "" && strings.EqualFold(m.Name.ValueString(), st.Name) {
		name = m.Name.ValueString()
	}
	m.ID = types.StringValue(name)
	m.Name = types.StringValue(name)

	sharePath := st.Path
	if planned := m.Path.ValueString(); planned != "" {
		// The configured spelling is preserved in state while it denotes
		// the observed directory: a trailing backslash normalises away on
		// the host (NormalizeSmbSharePath), but path is Required (not
		// Computed), so a plan-time rewrite would be rejected as an
		// invalid plan on core v1.16.5 (same reason the net_ip_address /
		// net_route fixes reject instead of rewriting, and the iis_binding
		// fix preserves the configured spelling). Preserving the spelling
		// keeps plan and state concordant (F02: no "inconsistent result
		// after apply"); a genuinely different directory surfaces the
		// observed value so the next plan reconciles it.
		if norm, err := winclient.NormalizeSmbSharePath(planned); err == nil && strings.EqualFold(norm, st.Path) {
			sharePath = planned
		} else if strings.EqualFold(planned, st.Path) {
			sharePath = planned
		}
	}
	m.Path = types.StringValue(sharePath)

	if st.Description == "" && m.Description.IsNull() {
		m.Description = types.StringNull()
	} else {
		m.Description = types.StringValue(st.Description)
	}
	m.FolderEnumerationMode = types.StringValue(st.FolderEnumerationMode)
	m.CachingMode = types.StringValue(st.CachingMode)
	// The host stores unlimited as 0 while the configuration may spell it
	// as 4294967295: when the model already holds the max spelling (plan on
	// create/update-from-nonzero, or prior on Read) and the host reports 0,
	// the configured spelling is preserved in state so plan and state agree
	// (F03, same state-echoes-config pattern as the F02 path preservation).
	// A genuinely different host limit surfaces the observed value.
	if limit := m.ConcurrentUserLimit; !limit.IsNull() && !limit.IsUnknown() &&
		limit.ValueInt64() == winclient.SmbShareMaxConcurrentUserLimit && st.ConcurrentUserLimit == 0 {
		m.ConcurrentUserLimit = types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit)
	} else {
		m.ConcurrentUserLimit = types.Int64Value(st.ConcurrentUserLimit)
	}
	m.EncryptData = types.BoolValue(st.EncryptData)
	m.Special = types.BoolValue(st.Special)

	managed := smbShareAccessManaged(m)
	m.FullAccess = reconcileSmbShareSet(ctx, m.FullAccess, st.FullAccess, managed, diags)
	m.ChangeAccess = reconcileSmbShareSet(ctx, m.ChangeAccess, st.ChangeAccess, managed, diags)
	m.ReadAccess = reconcileSmbShareSet(ctx, m.ReadAccess, st.ReadAccess, managed, diags)
	observedNoAccess := st.NoAccess
	if managed && smbShareAllSetsDeclaredEmpty(m) && len(st.FullAccess) == 0 && len(st.ChangeAccess) == 0 && len(st.ReadAccess) == 0 && smbShareIsLoneEveryoneDeny(observedNoAccess) {
		// Windows zero-access floor (#613, lab-verified on LAB 202): an
		// SMB share cannot carry a zero-ACE ACL — revoking the last ACE
		// leaves an Everyone deny ACE. Map that lone floor entry back
		// to an empty no_access so an all-empty managed configuration
		// converges instead of failing with an inconsistent result;
		// observed_access below still reports the host truth
		// (Everyone:No). An explicit no_access = ["Everyone"] config is
		// unaffected (its declared set is non-empty).
		observedNoAccess = nil
	}
	m.NoAccess = reconcileSmbShareSet(ctx, m.NoAccess, observedNoAccess, managed, diags)

	// observed_access always mirrors the host access list, in both modes:
	// an empty (but non-null) set when the host carries no entries, never
	// null or unknown in state. This is the single funnel for Create,
	// Read, Update, Import and partial-failure persistence, so the
	// unmanaged broad-access warning below fires on every apply/refresh
	// while such an entry remains (by design — silence would hide it).
	observed, broad := smbShareObservedAccess(st)
	observedSet, d := types.SetValueFrom(ctx, types.StringType, observed)
	diags.Append(d...)
	if !d.HasError() {
		m.ObservedAccess = observedSet
	}
	if !managed && len(broad) > 0 {
		diags.AddAttributeWarning(
			path.Root("observed_access"),
			"Unmanaged share exposes broad access",
			fmt.Sprintf("The share is unmanaged (full_access, change_access, read_access and no_access are all "+
				"omitted) and observed_access includes broad entries (%s) that grant access to nearly anybody. "+
				"Configure at least one access set to control access explicitly; an empty set (e.g. read_access = []) "+
				"manages authoritatively to no access at that level.", strings.Join(broad, ", ")),
		)
	}
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

func (r *windowsSmbShareResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsSmbShareModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, smbShareDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	settings, ok := smbShareSettingsFromModel(ctx, &plan, &resp.Diagnostics)
	if !ok {
		return
	}

	normPath, err := winclient.NormalizeSmbSharePath(plan.Path.ValueString())
	if err != nil {
		addSmbShareDiag(&resp.Diagnostics, "Create", err)
		return
	}

	tflog.Debug(ctx, "windows_smb_share Create", map[string]interface{}{
		"name": plan.Name.ValueString(),
		"path": normPath,
	})

	st, err := r.client.Create(ctx, winclient.SmbShareInput{
		Name:             plan.Name.ValueString(),
		Path:             normPath,
		SmbShareSettings: settings,
	})
	if err != nil {
		// Partial failure (ADR-0012): the share may already exist on the
		// host. Persist the observed state so the resource is tainted
		// rather than dropped from state. A nil state (for example, the
		// already_exists pre-flight) stays error-only.
		if st != nil {
			applySmbShareInfo(ctx, &plan, st, &resp.Diagnostics)
			if !resp.Diagnostics.HasError() {
				resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
			}
		}
		addSmbShareDiag(&resp.Diagnostics, "Create", err)
		return
	}

	applySmbShareInfo(ctx, &plan, st, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *windowsSmbShareResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsSmbShareModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, smbShareDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_smb_share Read", map[string]interface{}{"name": name})

	st, err := r.client.Read(ctx, name)
	if err != nil {
		addSmbShareDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	applySmbShareInfo(ctx, &state, st, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *windowsSmbShareResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state windowsSmbShareModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID

	updateTimeout, diags := plan.Timeouts.Update(ctx, smbShareDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	settings, ok := smbShareSettingsFromModel(ctx, &plan, &resp.Diagnostics)
	if !ok {
		return
	}

	tflog.Debug(ctx, "windows_smb_share Update", map[string]interface{}{"name": plan.Name.ValueString()})

	st, err := r.client.Update(ctx, winclient.SmbShareUpdateInput{
		Name:             plan.Name.ValueString(),
		SmbShareSettings: settings,
	})
	if err != nil {
		// Partial failure (ADR-0012): persist the observed state so the
		// resource keeps its partial state rather than staying at prior
		// state. A nil state stays error-only.
		if st != nil {
			applySmbShareInfo(ctx, &plan, st, &resp.Diagnostics)
			if !resp.Diagnostics.HasError() {
				resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
			}
		}
		addSmbShareDiag(&resp.Diagnostics, "Update", err)
		return
	}

	applySmbShareInfo(ctx, &plan, st, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *windowsSmbShareResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsSmbShareModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, smbShareDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_smb_share Delete", map[string]interface{}{"name": name})

	if err := r.client.Delete(ctx, name); err != nil {
		addSmbShareDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState adopts an existing share by name:
//
//	terraform import windows_smb_share.finance 'Finance'
//
// Special (administrative) shares are refused: they are owned by Windows, not
// by Terraform. Access sets start unmanaged (null); declare them to take
// over the access list authoritatively.
func (r *windowsSmbShareResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	name := strings.TrimSpace(req.ID)
	if err := winclient.ValidateSmbShareName(name); err != nil {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("import ID %q must be a valid SMB share name (1-80 characters, no reserved administrative name).", req.ID))
		return
	}

	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	tflog.Debug(ctx, "windows_smb_share ImportState", map[string]interface{}{"name": name})

	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, smbShareDefaultTimeout)
	defer cancel()

	st, err := r.client.Read(ctx, name)
	if err != nil {
		addSmbShareDiag(&resp.Diagnostics, "ImportState", err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: SMB share not found",
			fmt.Sprintf("SMB share %q does not exist on the target host. Verify the name, or use config+apply to create it.", name),
		)
		return
	}
	if st.Special {
		resp.Diagnostics.AddError(
			"Import failed: special share",
			fmt.Sprintf("SMB share %q is a special (administrative) share owned by Windows; it cannot be imported or managed by Terraform.", name),
		)
		return
	}

	model := windowsSmbShareModel{
		Timeouts:     smbNullTimeouts(),
		FullAccess:   types.SetNull(types.StringType),
		ChangeAccess: types.SetNull(types.StringType),
		ReadAccess:   types.SetNull(types.StringType),
		NoAccess:     types.SetNull(types.StringType),
	}
	applySmbShareInfo(ctx, &model, st, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Import starts unmanaged (the four declared sets stay null):
	// observed_access, populated by applySmbShareInfo above, reports the
	// host access list immediately, and declaring the sets takes it over
	// authoritatively.
	model.FullAccess = types.SetNull(types.StringType)
	model.ChangeAccess = types.SetNull(types.StringType)
	model.ReadAccess = types.SetNull(types.StringType)
	model.NoAccess = types.SetNull(types.StringType)
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// smbNullTimeouts returns a null timeouts value carrying the schema's
// attribute types. The zero timeouts.Value wraps an object with NO attribute
// types, which the framework rejects on State.Set — the failure mode on
// import, where there is no prior state to copy the value from.
func smbNullTimeouts() timeouts.Value {
	return timeouts.Value{Object: types.ObjectNull(map[string]attr.Type{
		"create": types.StringType,
		"read":   types.StringType,
		"update": types.StringType,
		"delete": types.StringType,
	})}
}
