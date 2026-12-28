// Package provider: windows_language_pack resource implementation (skeleton).
//
// Installs a Windows language pack via Features on Demand capability or
// DISM .cab and configures system/user UI language, input methods, and
// regional format with reboot tracking.
//
// Spec alignment: windows_language_pack spec v1.
package provider

import (
	"context"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsLanguagePackResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsLanguagePackResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsLanguagePackResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsLanguagePackResource)(nil)
)

// NewWindowsLanguagePackResource is the constructor registered in provider.go.
func NewWindowsLanguagePackResource() resource.Resource {
	return &windowsLanguagePackResource{}
}

// windowsLanguagePackResource is the TPF resource type for windows_language_pack.
type windowsLanguagePackResource struct {
	client winclient.LanguagePackClient
}

// windowsLanguagePackModel is the Terraform state/plan model for the
// windows_language_pack resource. One instance manages a single BCP-47
// language tag.
type windowsLanguagePackModel struct {
	ID                    types.String   `tfsdk:"id"`
	Language              types.String   `tfsdk:"language"`
	Type                  types.String   `tfsdk:"type"`
	Source                types.String   `tfsdk:"source"`
	InstallViaCapability  types.Bool     `tfsdk:"install_via_capability"`
	SetAsSystemUILanguage types.Bool     `tfsdk:"set_as_system_ui_language"`
	SetAsUserUILanguage   types.Bool     `tfsdk:"set_as_user_ui_language"`
	User                  types.String   `tfsdk:"user"`
	InputMethod           types.String   `tfsdk:"input_method"`
	AddInputMethod        types.Bool     `tfsdk:"add_input_method"`
	RegionalFormat        types.String   `tfsdk:"regional_format"`
	InstallSpeech         types.Bool     `tfsdk:"install_speech"`
	InstallHandwriting    types.Bool     `tfsdk:"install_handwriting"`
	InstallOCR            types.Bool     `tfsdk:"install_ocr"`
	RemoveUnusedLanguages types.Bool     `tfsdk:"remove_unused_languages"`
	Installed             types.Bool     `tfsdk:"installed"`
	CapabilityName        types.String   `tfsdk:"capability_name"`
	SystemUILanguage      types.String   `tfsdk:"system_ui_language"`
	UserUILanguages       types.List     `tfsdk:"user_ui_languages"`
	InputMethods          types.List     `tfsdk:"input_methods"`
	SpeechInstalled       types.Bool     `tfsdk:"speech_installed"`
	HandwritingInstalled  types.Bool     `tfsdk:"handwriting_installed"`
	OCRInstalled          types.Bool     `tfsdk:"ocr_installed"`
	RebootRequired        types.Bool     `tfsdk:"reboot_required"`
	Timeouts              timeouts.Value `tfsdk:"timeouts"`
}

// languagePackTimeoutsOpts declares the per-operation timeouts the
// resource exposes (#568): every operation binds its remote calls,
// defaulting to languagePackDefaultTimeout (30m) when unset.
var languagePackTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// languagePackNullTimeouts returns a null timeouts value carrying the
// schema's attribute types (import-time state seeding; same pattern as
// partitionNullTimeouts).
func languagePackNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if languagePackTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if languagePackTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if languagePackTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if languagePackTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// Spec-derived validation patterns.
var (
	languagePackTagRegex   = regexp.MustCompile(`^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})+$`)
	languagePackCabRegex   = regexp.MustCompile(`^(?i)[a-z]:[\\/].+\.cab$`)
	languagePackUserRegex  = regexp.MustCompile(`^[^/\\":;|+=,?*<>]{1,20}$`)
	languagePackInputRegex = regexp.MustCompile(`^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})(-[A-Za-z0-9]+)*$`)
)

// Metadata sets the resource type name ("windows_language_pack").
func (r *windowsLanguagePackResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_language_pack"
}

// Schema returns the full TPF schema for windows_language_pack.
func (r *windowsLanguagePackResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Installs a Windows language pack via Features on Demand " +
			"capability or DISM `.cab` and configures system/user UI language, " +
			"input methods, and regional format with reboot tracking.\n\n" +
			"**Convergence post-check (`install_failed`, #652):** after install, the pack " +
			"(and any requested optional capabilities) are re-checked host-side; when they " +
			"are not installed the apply fails with the typed error kind `install_failed` " +
			"(phase `postcheck`) naming the missing capability, instead of recording the " +
			"request as applied. Retry the apply; if it persists, check " +
			"`C:\\Windows\\Logs\\DISM\\dism.log` and `C:\\Windows\\Logs\\CBS\\CBS.log` on the host.\n\n" +
			"Payload size is tool-managed and is not hard-capped by the provider " +
			"(unlike `windows_file` / `windows_legacy_package`, whose target-side " +
			"downloads are hard-capped). Before starting the install tool, the provider " +
			"pre-flights at least 1 GiB of free space on the target's system drive and " +
			"fails with `insufficient_disk_space` without starting the tool when that " +
			"headroom is unavailable; a payload larger than the free headroom can " +
			"still fill the volume mid-operation, bounded only by the operation timeout.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Terraform resource ID. The BCP-47 language tag (e.g. `fr-FR`).",
			},
			"language": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackTagRegex,
						"language must be a BCP-47 language tag (e.g. fr-FR, de-DE, ja-JP)."),
				},
				Description: "BCP-47 language tag of the pack to manage (e.g. fr-FR, de-DE, ja-JP). " +
					"**ForceNew:** changing `language` destroys the old pack and creates a new one.",
			},
			"type": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("LanguagePack", "LanguageInterfacePack", "FeatureOnDemand"),
				},
				Description: "Pack flavour. LanguagePack is a full LP; LanguageInterfacePack is a partial LIP; " +
					"FeatureOnDemand installs only the Basic FoD without DISM fallback. " +
					"**ForceNew:** changing `type` destroys the old pack and creates a new one.",
			},
			"source": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackCabRegex,
						"source must be a local .cab path on the target (e.g. D:\\LangPacks\\fr-FR.cab or D:/LangPacks/fr-FR.cab)."),
				},
				Description: "Local .cab path on the target used with DISM Add-WindowsPackage when " +
					"install_via_capability is false (e.g. D:\\LangPacks\\fr-FR.cab). Ignored for FoD installs. " +
					"**ForceNew:** changing `source` destroys the old pack and creates a new one.",
			},
			"install_via_capability": schema.BoolAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
				Description: "When true install Language.Basic~~~<tag> via Add-WindowsCapability " +
					"(preferred, Win10 1809+/Server 2019+). When false install source .cab via DISM " +
					"Add-WindowsPackage. **ForceNew:** changing this destroys the old pack and creates a new one.",
			},
			"set_as_system_ui_language": schema.BoolAttribute{
				Optional: true,
				Description: "When true call Set-WinSystemLocale for this language. Takes effect after reboot and sets reboot_required. " +
					"Global host setting: enable on at most one windows_language_pack instance (last-apply-wins when several instances set it).",
			},
			"set_as_user_ui_language": schema.BoolAttribute{
				Optional:    true,
				Description: "When true make this language the preferred user UI language via Set-WinUserLanguageList / Set-WinUILanguageOverride. No reboot.",
			},
			"user": schema.StringAttribute{
				Optional: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackUserRegex,
						"user must be 1-20 characters and must not contain /\\\":;|+=,?*<>."),
				},
				Description: "Target user for set_as_user_ui_language. Per-user targeting is not supported over SSH: leave `user` empty to use the SSH connection user. Any non-empty value is rejected at plan time.",
			},
			"input_method": schema.StringAttribute{
				Optional: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackInputRegex,
						"input_method must be an input method tag (e.g. zh-CN-Pinyin, ja-JP-MS-IME)."),
				},
				Description: "Input method / keyboard tag to ensure present (may differ from language, " +
					"e.g. zh-CN-Pinyin, ja-JP-MS-IME). Defaults to language when add_input_method is true and empty.",
			},
			"add_input_method": schema.BoolAttribute{
				Optional:    true,
				Description: "When true ensure the input_method is in the user's language list without removing other entries.",
			},
			"regional_format": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackTagRegex,
						"regional_format must be a BCP-47 culture tag."),
				},
				Description: "Desired regional format culture (date/time/number/currency) applied via Set-Culture. " +
					"When unset, reflects the live Get-Culture value. " +
					"Global host setting: set on at most one windows_language_pack instance (last-apply-wins when several instances set it).",
			},
			"install_speech": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.Speech~~~<tag> FoD for this language. Install-only: setting it back to false does not uninstall the capability.",
			},
			"install_handwriting": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.Handwriting~~~<tag> FoD for this language. Install-only: setting it back to false does not uninstall the capability.",
			},
			"install_ocr": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.OCR~~~<tag> FoD for this language. Install-only: setting it back to false does not uninstall the capability.",
			},
			"remove_unused_languages": schema.BoolAttribute{
				Optional: true,
				Description: "When true, remove other installed language capabilities outside this language during update. Never removes en-US or the active system UI language. " +
					"Mutually exclusive across instances: enable on at most one windows_language_pack instance (ideally none when using for_each/count), otherwise instances delete each other's packs.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the Basic capability (FoD) or DISM package for language is installed.",
			},
			"capability_name": schema.StringAttribute{
				Computed:    true,
				Description: "Synthesized FoD name Language.Basic~~~<tag>~0.0.1.0 used for install/read/remove.",
			},
			"system_ui_language": schema.StringAttribute{
				Computed:    true,
				Description: "Live system UI language from Get-WinSystemLocale.",
			},
			"user_ui_languages": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Live per-user preferred UI language tag list from Get-WinUserLanguageList.",
			},
			"input_methods": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Live installed input method tags.",
			},
			"speech_installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when Language.Speech~~~<tag> is installed.",
			},
			"handwriting_installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when Language.Handwriting~~~<tag> is installed.",
			},
			"ocr_installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when Language.OCR~~~<tag> is installed.",
			},
			"reboot_required": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the system UI language was changed and a reboot is pending. The provider never reboots automatically.",
			},
			"timeouts": timeoutsAttribute(ctx, languagePackTimeoutsOpts),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the LanguagePackClient.
func (r *windowsLanguagePackResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewLanguagePackClient(c)
}

// languagePackConfigValidator enforces cross-field rules at plan time so
// misconfigurations fail fast instead of surfacing as silent no-ops or
// deep apply failures:
//
//   - user must stay empty: per-user targeting is not supported over SSH
//     (the Win32 per-user APIs are unavailable in an SSH session and the
//     apply script rejects any non-empty user).
//   - input_method requires add_input_method=true: the apply script only
//     acts on the input method when add_input_method is set, so a lone
//     input_method would be silently ignored.
//   - type=FeatureOnDemand contradicts install_via_capability=false: a FoD
//     install never falls back to DISM, so the combination is rejected.
type languagePackConfigValidator struct{}

func (v languagePackConfigValidator) Description(_ context.Context) string {
	return "Validates the windows_language_pack user/input-method/type combination."
}

func (v languagePackConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v languagePackConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsLanguagePackModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Unknown values cannot be validated yet: defer to apply time.
	if cfg.User.IsUnknown() || cfg.InputMethod.IsUnknown() || cfg.AddInputMethod.IsUnknown() ||
		cfg.Type.IsUnknown() || cfg.InstallViaCapability.IsUnknown() {
		return
	}

	if !cfg.User.IsNull() && strings.TrimSpace(cfg.User.ValueString()) != "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("user"),
			"Unsupported per-user targeting",
			"user must be empty: per-user targeting is not supported over SSH; leave `user` empty to use the SSH connection user.",
		)
	}

	if !cfg.InputMethod.IsNull() && strings.TrimSpace(cfg.InputMethod.ValueString()) != "" {
		if cfg.AddInputMethod.IsNull() || !cfg.AddInputMethod.ValueBool() {
			resp.Diagnostics.AddAttributeError(
				path.Root("input_method"),
				"input_method requires add_input_method",
				"input_method is only applied when add_input_method is true; setting input_method alone is a silent no-op.",
			)
		}
	}

	if !cfg.Type.IsNull() && cfg.Type.ValueString() == "FeatureOnDemand" {
		if !cfg.InstallViaCapability.IsNull() && !cfg.InstallViaCapability.ValueBool() {
			resp.Diagnostics.AddAttributeError(
				path.Root("install_via_capability"),
				"Conflicting install flavour",
				"type \"FeatureOnDemand\" installs only the Basic FoD without DISM fallback and contradicts install_via_capability=false.",
			)
		}
	}
}

// ConfigValidators returns the resource-level cross-field validators.
func (r *windowsLanguagePackResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{languagePackConfigValidator{}}
}

// (CRUD handlers live in resource_windows_language_pack_crud.go.)
