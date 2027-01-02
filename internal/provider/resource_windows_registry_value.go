// Package provider: windows_registry_value resource implementation.
//
// This file contains the Terraform Plugin Framework schema, model, validators,
// and full CRUD + ImportState handlers for the windows_registry_value resource.
// SSH interaction is delegated to winclient.RegistryValueClientImpl.
//
// Spec alignment: windows_registry_value spec v1 (2026-04-25).
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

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
	_ resource.Resource                     = (*windowsRegistryValueResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsRegistryValueResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsRegistryValueResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsRegistryValueResource)(nil)
)

// NewWindowsRegistryValueResource is the constructor registered in provider.go.
func NewWindowsRegistryValueResource() resource.Resource {
	return &windowsRegistryValueResource{}
}

// windowsRegistryValueResource is the TPF resource type for windows_registry_value.
type windowsRegistryValueResource struct {
	client winclient.RegistryValueClient
}

// registryValueDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Registry operations (key
// creation, binary/multi-string coercion, forced removal) issue blocking
// Win32 calls that can stall on an unhealthy host; every CRUD handler bounds
// its work with this default so a stall surfaces a timeout diagnostic
// instead of blocking Terraform indefinitely (issue #139).
const registryValueDefaultTimeout = 10 * time.Minute

// windowsRegistryValueModel is the Terraform state/plan model for windows_registry_value.
type windowsRegistryValueModel struct {
	ID                  types.String `tfsdk:"id"`
	Hive                types.String `tfsdk:"hive"`
	Path                types.String `tfsdk:"path"`
	Name                types.String `tfsdk:"name"`
	Type                types.String `tfsdk:"type"`
	ValueString         types.String `tfsdk:"value_string"`
	ValueStringExpanded types.String `tfsdk:"value_string_expanded"`
	ValueStrings        types.List   `tfsdk:"value_strings"`
	ValueBinary         types.String `tfsdk:"value_binary"`
	// Write-only companions (#634), one per plain value family so each
	// registry kind keeps its native shape (string / list / hex). They are
	// null in plan and state and are read from config at apply time only
	// (windows_environment_variable value_wo precedent, #574). In
	// write-only mode every plain value attribute (including the computed
	// value_string_expanded) stays null in state so the secret is never
	// persisted. ValueWOVersion is the rotation token stored in state:
	// bumping it is what produces the plan diff that drives Update;
	// changing only a _wo value without bumping the version is invisible
	// at plan time and therefore a no-op. After `terraform import` it
	// holds the state-only sentinel 0 (never a valid configured value,
	// which must be at least 1), so the first apply always reconciles.
	ValueStringWO              types.String   `tfsdk:"value_string_wo"`
	ValueStringsWO             types.List     `tfsdk:"value_strings_wo"`
	ValueBinaryWO              types.String   `tfsdk:"value_binary_wo"`
	ValueWOVersion             types.Int64    `tfsdk:"value_wo_version"`
	ExpandEnvironmentVariables types.Bool     `tfsdk:"expand_environment_variables"`
	Timeouts                   timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / ConfigValidators
// ---------------------------------------------------------------------------

// Metadata sets the resource type name ("windows_registry_value").
func (r *windowsRegistryValueResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_registry_value"
}

// Schema returns the full TPF schema for windows_registry_value.
func (r *windowsRegistryValueResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsRegistryValueSchemaDefinition(ctx)
}

// ConfigValidators returns resource-level cross-attribute validators (CV-1..CV-7).
func (r *windowsRegistryValueResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return windowsRegistryValueConfigValidators()
}

// ---------------------------------------------------------------------------
// Schema definition (inlined from work/schema.go)
// ---------------------------------------------------------------------------

// registryPathRegex validates path format (EC-6c/d/e).
// Regex: ^[^\\\x00]+(\\[^\\\x00]+)*$
var registryPathRegex = regexp.MustCompile(`^[^\\\x00]+(\\[^\\\x00]+)*$`)

// knownHiveAbbreviations used to detect hive prefix in path (EC-6b).
var knownHiveAbbreviations = []string{
	"HKLM", "HKCU", "HKCR", "HKU", "HKCC",
	"HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER", "HKEY_CLASSES_ROOT",
	"HKEY_USERS", "HKEY_CURRENT_CONFIG",
}

// windowsRegistryValueSchemaDefinition returns the schema.Schema for windows_registry_value.
func windowsRegistryValueSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages a single named value (or the unnamed Default value) inside a Windows " +
			"registry key on a remote host via SSH + PowerShell.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Composite ID: \"<HIVE>\\<PATH>\\<NAME>\". Trailing backslash when name=\"\" (Default value).",
			},
			"hive": schema.StringAttribute{
				Required: true,
				// Contract B+: no normalising plan modifier. Terraform core
				// rejects a plan that rewrites a known Required-only config
				// value, so lowercase input cannot be normalised at plan time.
				// The hive must be supplied uppercase; the validator rejects
				// anything else with an explicit diagnostic.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators:  []validator.String{hiveEnumValidator{}},
				Description: "Registry hive: HKLM, HKCU, HKCR, HKU, or HKCC (case-sensitive, uppercase only, e.g. \"HKCU\"). ForceNew.",
			},
			"path": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators:  []validator.String{registryPathValidator{}},
				Description: "Subkey path under the hive (backslash-separated, no leading/trailing backslash). ForceNew.",
			},
			"name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[^\x00]*$`),
						"value name must not contain NUL bytes",
					),
				},
				Description: "Value name (\"\" = Default value). ForceNew.",
			},
			"type": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_DWORD", "REG_QWORD", "REG_BINARY", "REG_NONE"),
				},
				Description: "Registry value type (case-sensitive). ForceNew.",
			},
			"value_string": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Description: "String value for REG_SZ, REG_EXPAND_SZ, REG_DWORD (decimal uint32), REG_QWORD (decimal uint64). Always the raw (unexpanded) value. " +
					"Sensitive: registry values may carry secrets and Terraform displays/plans this attribute masked. " +
					"**Warning:** `Sensitive` only masks display — the value still persists in state. For secrets use `value_string_wo` with `value_wo_version` so the value never enters state. " +
					"Exactly one of `value_string` / `value_string_wo` must be set for these types.",
			},
			"value_string_expanded": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Expanded form of value_string when expand_environment_variables=true (host environment expansion); null otherwise, and always null in write-only mode so the expanded secret is never persisted in state. Sensitive: registry values may carry secrets and Terraform displays/plans this attribute masked.",
			},
			"value_strings": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
				Description: "Multi-string value for REG_MULTI_SZ. Empty list [] is valid (EC-10). " +
					"Sensitive: registry values may carry secrets and Terraform displays/plans this attribute masked. " +
					"**Warning:** `Sensitive` only masks display — the value still persists in state. For secrets use `value_strings_wo` with `value_wo_version` so the value never enters state. " +
					"Exactly one of `value_strings` / `value_strings_wo` must be set for REG_MULTI_SZ.",
			},
			"value_binary": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]*$"),
						"value_binary must be a lowercase hexadecimal string without separators",
					),
					hexEvenLengthValidator{},
				},
				Description: "Binary value for REG_BINARY/REG_NONE as a lowercase hex string (e.g. \"deadbeef\", \"\" for zero bytes). " +
					"Sensitive: registry values may carry secrets and Terraform displays/plans this attribute masked. " +
					"**Warning:** `Sensitive` only masks display — the value still persists in state. For secrets use `value_binary_wo` with `value_wo_version` so the value never enters state. " +
					"Exactly one of `value_binary` / `value_binary_wo` must be set for REG_BINARY.",
			},
			"value_string_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("value_wo_version")),
				},
				Description: "Write-only string value for REG_SZ, REG_EXPAND_SZ, REG_DWORD (decimal uint32) and REG_QWORD (decimal uint64), mirroring `value_string`. " +
					"The plaintext is never persisted in state — state keeps every plain value attribute (including `value_string_expanded`) null in this mode. " +
					"Exactly one of `value_string` / `value_string_wo` must be set, and `value_string_wo` requires `value_wo_version`. " +
					"Rotation requires bumping `value_wo_version`: a changed value alone produces no plan diff (WriteOnly values are undetectable state-side), while bumping the version rotates the value in place via Update. " +
					"Changing only the write-only value without bumping the version is a no-op.",
			},
			"value_strings_wo": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Validators: []validator.List{
					listvalidator.AlsoRequires(path.MatchRoot("value_wo_version")),
				},
				Description: "Write-only multi-string value for REG_MULTI_SZ, mirroring `value_strings` (empty list [] is valid). " +
					"The plaintext is never persisted in state — state keeps `value_strings` null in this mode. " +
					"Exactly one of `value_strings` / `value_strings_wo` must be set, and `value_strings_wo` requires `value_wo_version`. " +
					"Rotation requires bumping `value_wo_version`; changing only the write-only value without bumping the version is a no-op.",
			},
			"value_binary_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]*$"),
						"value_binary_wo must be a lowercase hexadecimal string without separators",
					),
					hexEvenLengthValidator{},
					stringvalidator.AlsoRequires(path.MatchRoot("value_wo_version")),
				},
				Description: "Write-only binary value for REG_BINARY/REG_NONE as a lowercase hex string, mirroring `value_binary`. " +
					"The plaintext is never persisted in state — state keeps `value_binary` null in this mode. " +
					"Exactly one of `value_binary` / `value_binary_wo` must be set for REG_BINARY, and `value_binary_wo` requires `value_wo_version`. " +
					"Rotation requires bumping `value_wo_version`; changing only the write-only value without bumping the version is a no-op.",
			},
			"value_wo_version": schema.Int64Attribute{
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
				Description: "Version counter for the write-only value rotation (`value_string_wo` / `value_strings_wo` / `value_binary_wo`). " +
					"Bump to rotate the value in place via Update. Conventionally starts at `1`. Changing only a write-only value without bumping the version leaves the stored value untouched: a changed WriteOnly value alone produces no plan diff. " +
					"After `terraform import` this holds the state-only sentinel `0` (never a valid configured value, which must be at least `1`); " +
					"setting the plain value attribute — or a `_wo` attribute with a version of at least `1` — before the first apply reconciles the imported value in place.",
			},
			"expand_environment_variables": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "When true, Read returns the raw value in value_string and the expanded form in value_string_expanded. Only valid with type=REG_EXPAND_SZ (CV-7).",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// registryValueDefaultTimeout so a stalled registry operation
			// surfaces a timeout diagnostic instead of blocking Terraform
			// indefinitely (issue #139).
			"timeouts": timeoutsAttribute(ctx, rvTimeoutsOpts),
		},
	}
}

// ---------------------------------------------------------------------------
// Validators (from work/schema.go)
// ---------------------------------------------------------------------------

// hiveEnumValidator validates the hive attribute (case-sensitive: uppercase
// abbreviations only; lowercase input is rejected with an explicit diagnostic
// telling the user to use uppercase).
type hiveEnumValidator struct{}

func (hiveEnumValidator) Description(_ context.Context) string {
	return "must be one of HKLM, HKCU, HKCR, HKU, HKCC (case-sensitive, uppercase only)"
}
func (v hiveEnumValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }
func (hiveEnumValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	switch req.ConfigValue.ValueString() {
	case "HKLM", "HKCU", "HKCR", "HKU", "HKCC":
	default:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid registry hive",
			fmt.Sprintf("hive must be uppercase, e.g. \"HKCU\"; got %q. Must be one of HKLM, HKCU, HKCR, HKU, HKCC (EC-6a).", req.ConfigValue.ValueString()))
	}
}

// registryPathValidator validates path format and detects hive prefix (EC-6).
type registryPathValidator struct{}

func (registryPathValidator) Description(_ context.Context) string {
	return "registry subkey path must be non-empty, no leading/trailing backslash, no hive prefix"
}
func (v registryPathValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// validateRegistryPathString enforces the shared path rules (EC-6) plus
// traversal-segment rejection. It is used by registryPathValidator (both
// registry resources, including the value data source) and by the key and
// value ImportState handlers so config validation and import accept the
// same paths.
//
// A whitespace-only path (or segment) is rejected plan-time, mirroring the
// server-side validateRegistryKeyPath defence (winclient/registry_key.go)
// which TrimSpaces before its own empty check: without this, `path = "   "`
// passes the EC-6c/d regex and the segment loop but is refused at apply.
func validateRegistryPathString(val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("path %q is invalid: must not be empty or whitespace-only (EC-6c/d/e)", val)
	}
	upper := strings.ToUpper(val)
	for _, hive := range knownHiveAbbreviations {
		if upper == hive || strings.HasPrefix(upper, hive+"\\") {
			return fmt.Errorf("path %q must not include the hive prefix (EC-6b). Use the hive attribute instead", val)
		}
	}
	if !registryPathRegex.MatchString(val) {
		return fmt.Errorf("path %q is invalid: must be non-empty, no leading/trailing backslash, no NUL bytes (EC-6c/d/e)", val)
	}
	for _, seg := range strings.Split(val, "\\") {
		if t := strings.TrimSpace(seg); t == "" || t == "." || t == ".." {
			return fmt.Errorf("path %q is invalid: path segments must not be empty, whitespace-only, %q, or %q (path traversal)", val, ".", "..")
		}
	}
	return nil
}

func (registryPathValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if err := validateRegistryPathString(val); err != nil {
		if strings.Contains(err.Error(), "hive prefix") {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid registry path — hive prefix detected", err.Error())
			return
		}
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid registry path", err.Error())
	}
}

// hexEvenLengthValidator rejects odd-length value_binary strings (EC-8).
type hexEvenLengthValidator struct{}

func (hexEvenLengthValidator) Description(_ context.Context) string {
	return "value_binary must have an even number of hex characters"
}
func (v hexEvenLengthValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (hexEvenLengthValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if len(val)%2 != 0 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid binary value — odd hex length",
			fmt.Sprintf("value_binary must have an even number of hex characters; got %d character(s) (EC-8).", len(val)))
	}
}

// registryValueTypeDataValidator enforces CV-1..CV-6 cross-attribute type/value rules.
type registryValueTypeDataValidator struct{}

func (registryValueTypeDataValidator) Description(_ context.Context) string {
	return "Validates that the correct value_* attribute is set for the declared registry value type (CV-1..CV-6)"
}
func (v registryValueTypeDataValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (registryValueTypeDataValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var typeVal types.String
	var valueString types.String
	var valueStringWO types.String
	var valueStrings types.List
	var valueStringsWO types.List
	var valueBinary types.String
	var valueBinaryWO types.String
	var valueWOVersion types.Int64

	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("type"), &typeVal)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_string"), &valueString)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_string_wo"), &valueStringWO)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_strings"), &valueStrings)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_strings_wo"), &valueStringsWO)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_binary"), &valueBinary)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_binary_wo"), &valueBinaryWO)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_wo_version"), &valueWOVersion)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// #634: the version token is meaningless without a write-only value to
	// rotate (the per-attribute AlsoRequires validators enforce the reverse
	// direction; a single AlsoRequires from the version cannot name all
	// three _wo siblings). Unknown version defers to a later stage.
	woAnySet := !valueStringWO.IsNull() || !valueStringsWO.IsNull() || !valueBinaryWO.IsNull()
	if !valueWOVersion.IsNull() && !valueWOVersion.IsUnknown() && !woAnySet {
		resp.Diagnostics.AddAttributeError(path.Root("value_wo_version"), "Value_wo_version requires a write-only value",
			"value_wo_version must not be set without one of value_string_wo, value_strings_wo or value_binary_wo: the version counter only rotates the corresponding write-only value (#634).")
	}

	if typeVal.IsNull() || typeVal.IsUnknown() {
		return
	}

	t := typeVal.ValueString()
	valueStringSet := !valueString.IsNull()
	valueStringWOSet := !valueStringWO.IsNull()
	valueStringsSet := !valueStrings.IsNull()
	valueStringsWOSet := !valueStringsWO.IsNull()
	valueBinarySet := !valueBinary.IsNull()
	valueBinaryWOSet := !valueBinaryWO.IsNull()

	// forbidden reports a plain or write-only attribute that the declared
	// type cannot carry (CV-1..CV-6, #634 write-only companions included).
	forbidden := func(attr string, set bool) {
		if set {
			resp.Diagnostics.AddAttributeError(path.Root(attr), "Forbidden attribute",
				fmt.Sprintf("%s must not be set when type = %q.", attr, t))
		}
	}
	// exactlyOneOf enforces the per-family plain XOR write-only rule (#634).
	exactlyOneOf := func(plainRoot, woRoot string, plainSet, woSet bool, requiredDetail string) {
		switch {
		case plainSet && woSet:
			resp.Diagnostics.AddAttributeError(path.Root(woRoot), "Conflicting attributes",
				fmt.Sprintf("exactly one of %s / %s must be set when type = %q; both are set (#634).", plainRoot, woRoot, t))
		case !plainSet && !woSet:
			resp.Diagnostics.AddAttributeError(path.Root(plainRoot), "Required attribute missing", requiredDetail)
		}
	}

	switch t {
	case "REG_SZ", "REG_EXPAND_SZ":
		// Empty string is legitimate Windows state (e.g. an application
		// clearing a value without deleting it), so only a missing (null)
		// value is rejected here. Unknown values are validated once known.
		// DWORD/QWORD keep the non-empty rule because "" is never a valid
		// decimal encoding (their parse check reports it clearly).
		exactlyOneOf("value_string", "value_string_wo", valueStringSet, valueStringWOSet,
			fmt.Sprintf("exactly one of value_string / value_string_wo is required when type = %q (CV-1).", t))
		forbidden("value_strings", valueStringsSet)
		forbidden("value_strings_wo", valueStringsWOSet)
		forbidden("value_binary", valueBinarySet)
		forbidden("value_binary_wo", valueBinaryWOSet)
	case "REG_DWORD":
		exactlyOneOf("value_string", "value_string_wo", valueStringSet, valueStringWOSet,
			"exactly one of value_string / value_string_wo is required for REG_DWORD (decimal uint32 in [0,4294967295]) (CV-2).")
		if valueStringSet && !valueString.IsUnknown() {
			// #636: the stored plain value_string is compared against the
			// read-back value, which the host/winclient canonicalise
			// (e.g. "001" -> "1"). Non-canonical spellings would therefore
			// produce a perpetual diff, so reject them at plan time.
			// value_string_wo is exempt: it is never persisted to state,
			// so canonicalisation cannot cause a diff there.
			if parsed, err := strconv.ParseUint(valueString.ValueString(), 10, 32); err != nil {
				// ParseUint rejects a leading '+', so on failure retry
				// with a single leading '+' stripped: if the remainder is
				// a valid in-range decimal, the input is merely spelled
				// non-canonically and must name the canonical form (#636).
				// Anything else ("++1", "+ 1", "+", out-of-range like
				// "+4294967296") keeps the generic range error below.
				raw := valueString.ValueString()
				signedCanonical := ""
				if strings.HasPrefix(raw, "+") && len(raw) > 1 && raw[1] >= '0' && raw[1] <= '9' {
					if signedParsed, serr := strconv.ParseUint(raw[1:], 10, 32); serr == nil {
						signedCanonical = strconv.FormatUint(signedParsed, 10)
					}
				}
				if signedCanonical != "" {
					resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_DWORD value",
						fmt.Sprintf("value_string for REG_DWORD must use the canonical decimal form %q (no sign and no leading zeros unless the value is exactly \"0\"); got %q (CV-2).", signedCanonical, raw))
				} else {
					resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_DWORD value",
						fmt.Sprintf("value_string for REG_DWORD must be a decimal integer in [0,4294967295]; got %q (CV-2).", raw))
				}
			} else if canonical := strconv.FormatUint(parsed, 10); canonical != valueString.ValueString() {
				resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_DWORD value",
					fmt.Sprintf("value_string for REG_DWORD must use the canonical decimal form %q (no sign and no leading zeros unless the value is exactly \"0\"); got %q (CV-2).", canonical, valueString.ValueString()))
			}
		}
		if valueStringWOSet && !valueStringWO.IsUnknown() {
			if _, err := strconv.ParseUint(valueStringWO.ValueString(), 10, 32); err != nil {
				resp.Diagnostics.AddAttributeError(path.Root("value_string_wo"), "Invalid REG_DWORD value",
					"value_string_wo for REG_DWORD must be a decimal integer in [0,4294967295] (CV-2).")
			}
		}
		forbidden("value_strings", valueStringsSet)
		forbidden("value_strings_wo", valueStringsWOSet)
		forbidden("value_binary", valueBinarySet)
		forbidden("value_binary_wo", valueBinaryWOSet)
	case "REG_QWORD":
		exactlyOneOf("value_string", "value_string_wo", valueStringSet, valueStringWOSet,
			"exactly one of value_string / value_string_wo is required for REG_QWORD (decimal uint64 in [0,18446744073709551615]) (CV-3).")
		if valueStringSet && !valueString.IsUnknown() {
			// #636: see REG_DWORD above — plain value_string must already
			// be in the canonical decimal form the read-back returns.
			if parsed, err := strconv.ParseUint(valueString.ValueString(), 10, 64); err != nil {
				// #636: see REG_DWORD above — a single leading '+' on an
				// otherwise valid in-range decimal names the canonical
				// form; all other failures keep the range error.
				raw := valueString.ValueString()
				signedCanonical := ""
				if strings.HasPrefix(raw, "+") && len(raw) > 1 && raw[1] >= '0' && raw[1] <= '9' {
					if signedParsed, serr := strconv.ParseUint(raw[1:], 10, 64); serr == nil {
						signedCanonical = strconv.FormatUint(signedParsed, 10)
					}
				}
				if signedCanonical != "" {
					resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_QWORD value",
						fmt.Sprintf("value_string for REG_QWORD must use the canonical decimal form %q (no sign and no leading zeros unless the value is exactly \"0\"); got %q (CV-3).", signedCanonical, raw))
				} else {
					resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_QWORD value",
						fmt.Sprintf("value_string for REG_QWORD must be a decimal integer in [0,18446744073709551615]; got %q (CV-3).", raw))
				}
			} else if canonical := strconv.FormatUint(parsed, 10); canonical != valueString.ValueString() {
				resp.Diagnostics.AddAttributeError(path.Root("value_string"), "Invalid REG_QWORD value",
					fmt.Sprintf("value_string for REG_QWORD must use the canonical decimal form %q (no sign and no leading zeros unless the value is exactly \"0\"); got %q (CV-3).", canonical, valueString.ValueString()))
			}
		}
		if valueStringWOSet && !valueStringWO.IsUnknown() {
			if _, err := strconv.ParseUint(valueStringWO.ValueString(), 10, 64); err != nil {
				resp.Diagnostics.AddAttributeError(path.Root("value_string_wo"), "Invalid REG_QWORD value",
					"value_string_wo for REG_QWORD must be a decimal integer in [0,18446744073709551615] (CV-3).")
			}
		}
		forbidden("value_strings", valueStringsSet)
		forbidden("value_strings_wo", valueStringsWOSet)
		forbidden("value_binary", valueBinarySet)
		forbidden("value_binary_wo", valueBinaryWOSet)
	case "REG_MULTI_SZ":
		exactlyOneOf("value_strings", "value_strings_wo", valueStringsSet, valueStringsWOSet,
			"exactly one of value_strings / value_strings_wo is required for REG_MULTI_SZ (use [] for empty) (CV-4).")
		forbidden("value_string", valueStringSet)
		forbidden("value_string_wo", valueStringWOSet)
		forbidden("value_binary", valueBinarySet)
		forbidden("value_binary_wo", valueBinaryWOSet)
	case "REG_BINARY":
		exactlyOneOf("value_binary", "value_binary_wo", valueBinarySet, valueBinaryWOSet,
			"exactly one of value_binary / value_binary_wo is required for REG_BINARY (CV-5).")
		forbidden("value_string", valueStringSet)
		forbidden("value_string_wo", valueStringWOSet)
		forbidden("value_strings", valueStringsSet)
		forbidden("value_strings_wo", valueStringsWOSet)
	case "REG_NONE":
		// REG_NONE carries no payload; an explicit zero-byte binary (plain
		// or write-only, never both) stays permitted, mirroring CV-6.
		if valueBinarySet && valueBinaryWOSet {
			resp.Diagnostics.AddAttributeError(path.Root("value_binary_wo"), "Conflicting attributes",
				"exactly one of value_binary / value_binary_wo may be set when type = \"REG_NONE\" (#634).")
		}
		forbidden("value_string", valueStringSet)
		forbidden("value_string_wo", valueStringWOSet)
		forbidden("value_strings", valueStringsSet)
		forbidden("value_strings_wo", valueStringsWOSet)
	}
}

// registryValueExpandEnvVarsValidator enforces CV-7: expand_environment_variables=true requires REG_EXPAND_SZ.
type registryValueExpandEnvVarsValidator struct{}

func (registryValueExpandEnvVarsValidator) Description(_ context.Context) string {
	return "expand_environment_variables = true is only valid when type = \"REG_EXPAND_SZ\" (CV-7)"
}
func (v registryValueExpandEnvVarsValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (registryValueExpandEnvVarsValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var expandEnvVars types.Bool
	var typeVal types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("expand_environment_variables"), &expandEnvVars)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("type"), &typeVal)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if expandEnvVars.IsNull() || expandEnvVars.IsUnknown() || !expandEnvVars.ValueBool() {
		return
	}
	if typeVal.IsNull() || typeVal.IsUnknown() {
		return
	}
	if typeVal.ValueString() != "REG_EXPAND_SZ" {
		resp.Diagnostics.AddAttributeError(path.Root("expand_environment_variables"), "Invalid attribute combination",
			fmt.Sprintf("expand_environment_variables = true is only valid when type = \"REG_EXPAND_SZ\"; got type = %q (CV-7).", typeVal.ValueString()))
	}
}

// windowsRegistryValueConfigValidators returns the resource-level ConfigValidators.
func windowsRegistryValueConfigValidators() []resource.ConfigValidator {
	return []resource.ConfigValidator{
		registryValueTypeDataValidator{},
		registryValueExpandEnvVarsValidator{},
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

// Configure stores the RegistryValueClient from provider configuration.
func (r *windowsRegistryValueResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewRegistryValueClient(c)
}

// ---------------------------------------------------------------------------
// CRUD + ImportState
// ---------------------------------------------------------------------------

// Create implements resource.Resource.
func (r *windowsRegistryValueResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsRegistryValueModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	// #634: WriteOnly values are null in the plan handed to
	// ApplyResourceChange, so they must come from req.Config (the
	// windows_environment_variable effectiveEnvVarValue precedent); the
	// plan value is still consulted as a fallback for callers that bypass
	// Config (unit tests driving Plan only).
	var config windowsRegistryValueModel
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, registryValueDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_registry_value Create", map[string]interface{}{
		"hive": plan.Hive.ValueString(),
		"path": plan.Path.ValueString(),
		"name": plan.Name.ValueString(),
		"type": plan.Type.ValueString(),
	})

	effective, isWO := effectiveRegistryValueModel(plan, config)
	input, err := rvModelToInput(&effective)
	if err != nil {
		resp.Diagnostics.AddError("Invalid registry value input", err.Error())
		return
	}

	rv, err := r.client.Set(ctx, input)
	if err != nil {
		addRVDiag(&resp.Diagnostics, "Create", err)
		return
	}
	if rv == nil {
		resp.Diagnostics.AddError("Unexpected empty response", "Set returned nil state after Create")
		return
	}

	plan.ID = types.StringValue(rvID(plan.Hive.ValueString(), plan.Path.ValueString(), plan.Name.ValueString()))
	if isWO {
		plan.ValueWOVersion = effective.ValueWOVersion
	} else {
		plan.ValueWOVersion = types.Int64Null()
	}
	applyRVState(&plan, rv, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read implements resource.Resource.
func (r *windowsRegistryValueResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsRegistryValueModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, registryValueDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_registry_value Read", map[string]interface{}{
		"hive": state.Hive.ValueString(),
		"path": state.Path.ValueString(),
		"name": state.Name.ValueString(),
	})

	rv, err := r.client.Read(ctx,
		state.Hive.ValueString(),
		state.Path.ValueString(),
		state.Name.ValueString(),
		state.ExpandEnvironmentVariables.ValueBool(),
	)
	if err != nil {
		addRVDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if rv == nil {
		// Value not found — remove from state (EC-4).
		resp.State.RemoveResource(ctx)
		return
	}

	applyRVState(&state, rv, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update implements resource.Resource.
// Only value_string / value_strings / value_binary (plain or _wo),
// value_wo_version and expand_environment_variables may change.
// type / hive / path / name are all ForceNew. A value_wo_version bump
// rotates the write-only secret in place here: Update re-Sets the host
// value from the configured _wo secret and state keeps every plain
// value attribute null (#634).
func (r *windowsRegistryValueResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsRegistryValueModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	// #634: see Create — write-only values come from config.
	var config windowsRegistryValueModel
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// Preserve id from state (UseStateForUnknown handles this, but be explicit).
	var state windowsRegistryValueModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID

	updateTimeout, diags := plan.Timeouts.Update(ctx, registryValueDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_registry_value Update", map[string]interface{}{
		"hive": plan.Hive.ValueString(),
		"path": plan.Path.ValueString(),
		"name": plan.Name.ValueString(),
		"type": plan.Type.ValueString(),
	})

	effective, isWO := effectiveRegistryValueModel(plan, config)
	input, err := rvModelToInput(&effective)
	if err != nil {
		resp.Diagnostics.AddError("Invalid registry value input", err.Error())
		return
	}

	rv, err := r.client.Set(ctx, input)
	if err != nil {
		addRVDiag(&resp.Diagnostics, "Update", err)
		return
	}
	if rv == nil {
		resp.Diagnostics.AddError("Unexpected empty response", "Set returned nil state after Update")
		return
	}

	if isWO {
		plan.ValueWOVersion = effective.ValueWOVersion
	} else {
		// Plain mode (including plain adoption after an import): clear
		// any recorded version so the next Read takes the plain branch.
		plan.ValueWOVersion = types.Int64Null()
	}
	applyRVState(&plan, rv, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete implements resource.Resource.
// Idempotent: missing value or key is a no-op (EC-12).
func (r *windowsRegistryValueResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsRegistryValueModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, registryValueDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_registry_value Delete", map[string]interface{}{
		"hive": state.Hive.ValueString(),
		"path": state.Path.ValueString(),
		"name": state.Name.ValueString(),
	})

	if err := r.client.Delete(ctx, state.Hive.ValueString(), state.Path.ValueString(), state.Name.ValueString()); err != nil {
		if winclient.IsRegistryValueError(err, winclient.RegistryValueErrorNotFound) {
			return // already gone
		}
		addRVDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ImportState implements resource.ResourceWithImportState.
//
// Import ID format: HIVE\PATH\NAME
// For the Default value (name=""), the ID ends with a trailing backslash: HIVE\PATH\
//
// After ImportState, Terraform will call Read to populate all computed attributes.
//
// #634 (windows_environment_variable #664 precedent): the observed value
// is NOT persisted in imported state (it may be a secret). State instead
// carries value_wo_version=0 — the state-only sentinel below the
// configured AtLeast(1) floor — and the Read gate (version non-null,
// including the 0 sentinel) keeps every plain value attribute null until
// the operator configures the plain value, or a _wo value with a version,
// which the first apply then reconciles in place via Update.
func (r *windowsRegistryValueResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	// Split on first backslash to extract hive.
	firstBS := strings.IndexByte(id, '\\')
	if firstBS < 0 {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("import ID %q must be of the form HIVE\\PATH\\NAME (e.g. HKLM\\SOFTWARE\\MyApp\\Version)", id))
		return
	}
	hive := id[:firstBS]
	rest := id[firstBS+1:]

	// Validate hive with the same case-sensitive rule as configuration
	// (hiveEnumValidator, EC-6a): a lowercase or mixed-case hive is
	// rejected rather than silently upper-cased, so import accepts
	// exactly the hives config accepts (#637).
	switch hive {
	case "HKLM", "HKCU", "HKCR", "HKU", "HKCC":
	default:
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("invalid hive in import ID %q: hive must be uppercase, e.g. \"HKCU\"; got %q. Must be one of HKLM, HKCU, HKCR, HKU, HKCC (EC-6a).", id, hive))
		return
	}

	// Split on last backslash to separate path from name.
	// Trailing backslash → name="" (Default value).
	lastBS := strings.LastIndexByte(rest, '\\')
	if lastBS < 0 {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("import ID %q has no path separator after hive; expected HIVE\\PATH\\NAME", id))
		return
	}
	regPath := rest[:lastBS]
	name := rest[lastBS+1:]

	if regPath == "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("path is empty in import ID %q", id))
		return
	}

	// Validate the path with the same rules as configuration (EC-6 plus
	// traversal rejection, #637): no hive prefix, no leading/trailing
	// backslash, no empty / whitespace-only / "." / ".." segments, no NUL
	// bytes. The trailing-backslash Default-value form is unaffected:
	// splitting on the last backslash leaves name == "" and regPath
	// without the trailing separator, which passes this check.
	if err := validateRegistryPathString(regPath); err != nil {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("invalid path in import ID %q: %s", id, err.Error()))
		return
	}

	// Same NUL rule as the name attribute's config validator.
	if strings.ContainsRune(name, '\x00') {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("invalid value name in import ID %q: value name must not contain NUL bytes", id))
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("hive"), hive)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), regPath)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), name)...)
	// Defaults for computed/optional fields so Read can populate them.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("expand_environment_variables"), false)...)
	// #634: never persist the observed (possibly secret) value via the
	// following Read. value_wo_version carries the state-only sentinel 0
	// (below the configured AtLeast(1) floor); the first apply — with the
	// plain value, or a _wo value plus a version >= 1 — always diffs and
	// reconciles the registry value in place.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("value_wo_version"), int64(0))...)
	resp.Diagnostics.AddWarning(
		"Imported registry value not stored in state",
		fmt.Sprintf(
			"The observed value of %q was NOT stored in state, so an imported secret is not persisted by this import. "+
				"Before the next apply, set the plain value attribute for its type, or set the matching _wo attribute together with `value_wo_version` (>= 1). "+
				"The first apply reconciles the value in place (no delete, blanking, or replacement).",
			id,
		),
	)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// rvTimeoutsOpts declares which per-operation timeouts the resource exposes.
// Create and Read/Update/Delete handlers resolve their operation timeout
// from the plan/state value and run under context.WithTimeout.
var rvTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// rvID builds the resource ID: HIVE\PATH\NAME (trailing \ when name="").
func rvID(hive, regPath, name string) string {
	return hive + "\\" + regPath + "\\" + name
}

// rvModelToInput converts a windowsRegistryValueModel to a RegistryValueInput.
func rvModelToInput(m *windowsRegistryValueModel) (winclient.RegistryValueInput, error) {
	input := winclient.RegistryValueInput{
		Hive:                       m.Hive.ValueString(),
		Path:                       m.Path.ValueString(),
		Name:                       m.Name.ValueString(),
		Kind:                       winclient.RegistryValueKind(m.Type.ValueString()),
		ExpandEnvironmentVariables: m.ExpandEnvironmentVariables.ValueBool(),
	}

	switch input.Kind {
	case winclient.RegistryValueKindString, winclient.RegistryValueKindExpandString,
		winclient.RegistryValueKindDWord, winclient.RegistryValueKindQWord:
		if !m.ValueString.IsNull() && !m.ValueString.IsUnknown() {
			s := m.ValueString.ValueString()
			input.ValueString = &s
		}

	case winclient.RegistryValueKindMultiString:
		if !m.ValueStrings.IsNull() && !m.ValueStrings.IsUnknown() {
			elems := m.ValueStrings.Elements()
			strs := make([]string, len(elems))
			for i, v := range elems {
				s, ok := v.(types.String)
				if !ok {
					return input, fmt.Errorf("expected value_strings element %d to be a string, got %T", i, v)
				}
				strs[i] = s.ValueString()
			}
			input.ValueStrings = strs
		} else {
			input.ValueStrings = []string{}
		}

	case winclient.RegistryValueKindBinary, winclient.RegistryValueKindNone:
		if !m.ValueBinary.IsNull() && !m.ValueBinary.IsUnknown() {
			s := m.ValueBinary.ValueString()
			input.ValueBinary = &s
		} else {
			empty := ""
			input.ValueBinary = &empty
		}
	}

	return input, nil
}

// rvIsWriteOnlyMode reports whether the model is in write-only mode: a
// recorded value_wo_version (a configured version >= 1, or the import
// sentinel 0) gates the state projection in applyRVState — the observed
// value must never be written back into state in that mode (#634,
// windows_environment_variable Read gate precedent). A null or unknown
// version (plain mode, including state written before #634) projects the
// observed value normally.
func rvIsWriteOnlyMode(m *windowsRegistryValueModel) bool {
	return !m.ValueWOVersion.IsNull() && !m.ValueWOVersion.IsUnknown()
}

// effectiveRegistryValueModel resolves the value to write on Create/Update
// (#634): each write-only companion (config first, then plan — the plan
// handed to ApplyResourceChange carries null for WriteOnly attributes, the
// windows_environment_variable effectiveEnvVarValue precedent) wins over
// its plain sibling in the returned copy, and isWO reports write-only
// mode, in which state must keep every plain value attribute null. The
// returned copy also carries the resolved value_wo_version (config first,
// then plan) so callers can record the rotation token in state; in plain
// mode callers clear it.
func effectiveRegistryValueModel(plan, config windowsRegistryValueModel) (windowsRegistryValueModel, bool) {
	effective := plan
	isWO := false
	for _, m := range []windowsRegistryValueModel{config, plan} {
		if !m.ValueStringWO.IsNull() && !m.ValueStringWO.IsUnknown() {
			effective.ValueString = m.ValueStringWO
			isWO = true
		}
		if !m.ValueStringsWO.IsNull() && !m.ValueStringsWO.IsUnknown() {
			effective.ValueStrings = m.ValueStringsWO
			isWO = true
		}
		if !m.ValueBinaryWO.IsNull() && !m.ValueBinaryWO.IsUnknown() {
			effective.ValueBinary = m.ValueBinaryWO
			isWO = true
		}
		if isWO && !m.ValueWOVersion.IsNull() && !m.ValueWOVersion.IsUnknown() {
			effective.ValueWOVersion = m.ValueWOVersion
		}
		if isWO {
			break
		}
	}
	return effective, isWO
}

// nullifyRVWriteOnly guarantees no write-only value ever reaches state.
func nullifyRVWriteOnly(m *windowsRegistryValueModel) {
	m.ValueStringWO = types.StringNull()
	m.ValueStringsWO = types.ListNull(types.StringType)
	m.ValueBinaryWO = types.StringNull()
}

// applyRVState updates the model fields that come from the live registry state.
// It does NOT touch id, hive, path, name, or expand_environment_variables.
//
// In write-only mode (rvIsWriteOnlyMode, #634) the observed type is still
// recorded but every plain value attribute — including the computed
// value_string_expanded, whose expanded form is the same secret — stays
// null, and the _wo attributes are nullified.
func applyRVState(m *windowsRegistryValueModel, rv *winclient.RegistryValueState, diags *diag.Diagnostics) {
	m.Type = types.StringValue(string(rv.Kind))
	nullifyRVWriteOnly(m)

	if rvIsWriteOnlyMode(m) {
		m.ValueString = types.StringNull()
		m.ValueStringExpanded = types.StringNull()
		m.ValueStrings = types.ListNull(types.StringType)
		m.ValueBinary = types.StringNull()
		return
	}

	// Whether value_binary was explicitly tracked (non-null) before the
	// reset below. Only REG_NONE consults this: a null plan/state value
	// must stay null (sensitive-attribute consistency), while an explicit
	// zero-byte value_binary round-trips as observed.
	wasBinaryNull := m.ValueBinary.IsNull()

	// Reset all value fields. value_string always receives the raw value
	// (#560); the expanded form lives in value_string_expanded and stays
	// null unless the winclient fetched it (expand flag on, string kind).
	m.ValueString = types.StringNull()
	m.ValueStringExpanded = types.StringNull()
	m.ValueStrings = types.ListNull(types.StringType)
	m.ValueBinary = types.StringNull()

	switch rv.Kind {
	case winclient.RegistryValueKindMultiString:
		strs := rv.ValueStrings
		if strs == nil {
			strs = []string{}
		}
		elems := make([]attr.Value, len(strs))
		for i, s := range strs {
			elems[i] = types.StringValue(s)
		}
		list, d := types.ListValue(types.StringType, elems)
		diags.Append(d...)
		if !d.HasError() {
			m.ValueStrings = list
		}

	case winclient.RegistryValueKindBinary:
		hex := ""
		if rv.ValueBinary != nil {
			hex = *rv.ValueBinary
		}
		m.ValueBinary = types.StringValue(hex)

	case winclient.RegistryValueKindNone:
		// REG_NONE carries no payload. A null plan/state value must stay
		// null: storing "" instead trips "inconsistent values for sensitive
		// attribute" after every apply (aggressive CLI campaign,
		// 2026-11-16). An explicit value_binary (zero bytes, permitted by
		// CV-6) round-trips as the observed hex string.
		if !wasBinaryNull {
			hex := ""
			if rv.ValueBinary != nil {
				hex = *rv.ValueBinary
			}
			m.ValueBinary = types.StringValue(hex)
		}

	default:
		if rv.ValueString != nil {
			m.ValueString = types.StringValue(*rv.ValueString)
		}
		if (rv.Kind == winclient.RegistryValueKindString || rv.Kind == winclient.RegistryValueKindExpandString) && rv.ExpandedValueString != nil {
			m.ValueStringExpanded = types.StringValue(*rv.ExpandedValueString)
		}
	}
}

// addRVDiag adds a Terraform diagnostic from a RegistryValueClient error.
func addRVDiag(diags *diag.Diagnostics, op string, err error) {
	var rve *winclient.RegistryValueError
	if errors.As(err, &rve) {
		switch rve.Kind {
		case winclient.RegistryValueErrorTypeConflict:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_registry_value", "type conflict"),
				rve.Message+" — use terraform import to adopt the existing value, then plan a ForceNew type change.",
			)
		case winclient.RegistryValueErrorPermission:
			diags.AddError(
				operationFailedTitleWithReason(op, "windows_registry_value", "permission denied"),
				rve.Message+" (Local Administrator on the target host is required for HKLM/HKCR/HKU/HKCC).",
			)
		case winclient.RegistryValueErrorInvalidInput:
			diags.AddError(operationFailedTitleWithReason(op, "windows_registry_value", "invalid input"), rve.Message)
		default:
			diags.AddError(operationFailedTitle(op, "windows_registry_value"), rve.Error())
		}
		return
	}
	diags.AddError(operationFailedTitle(op, "windows_registry_value"), err.Error())
}
