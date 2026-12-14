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

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	_ resource.Resource                = (*windowsLanguagePackResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsLanguagePackResource)(nil)
	_ resource.ResourceWithImportState = (*windowsLanguagePackResource)(nil)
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
	ID                      types.String `tfsdk:"id"`
	Language                types.String `tfsdk:"language"`
	Type                    types.String `tfsdk:"type"`
	Source                  types.String `tfsdk:"source"`
	InstallViaCapability    types.Bool   `tfsdk:"install_via_capability"`
	SetAsSystemUILanguage   types.Bool   `tfsdk:"set_as_system_ui_language"`
	SetAsUserUILanguage     types.Bool   `tfsdk:"set_as_user_ui_language"`
	User                    types.String `tfsdk:"user"`
	InputMethod             types.String `tfsdk:"input_method"`
	AddInputMethod          types.Bool   `tfsdk:"add_input_method"`
	RegionalFormat          types.String `tfsdk:"regional_format"`
	InstallSpeech           types.Bool   `tfsdk:"install_speech"`
	InstallHandwriting      types.Bool   `tfsdk:"install_handwriting"`
	InstallOCR              types.Bool   `tfsdk:"install_ocr"`
	RemoveUnusedLanguages   types.Bool   `tfsdk:"remove_unused_languages"`
	Installed               types.Bool   `tfsdk:"installed"`
	CapabilityName          types.String `tfsdk:"capability_name"`
	SystemUILanguage        types.String `tfsdk:"system_ui_language"`
	UserUILanguages         types.List   `tfsdk:"user_ui_languages"`
	InputMethods            types.List   `tfsdk:"input_methods"`
	SpeechInstalled         types.Bool   `tfsdk:"speech_installed"`
	HandwritingInstalled    types.Bool   `tfsdk:"handwriting_installed"`
	OCRInstalled            types.Bool   `tfsdk:"ocr_installed"`
	RebootRequired          types.Bool   `tfsdk:"reboot_required"`
}

// Spec-derived validation patterns.
var (
	languagePackTagRegex = regexp.MustCompile(`^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})+$`)
	languagePackCabRegex  = regexp.MustCompile(`^(?i)[a-z]:\\.+\.cab$`)
	languagePackUserRegex = regexp.MustCompile(`^[^/\\":;|+=,?*<>]{1,20}$`)
	languagePackInputRegex = regexp.MustCompile(`^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})(-[A-Za-z0-9]+)*$`)
)

// Metadata sets the resource type name ("windows_language_pack").
func (r *windowsLanguagePackResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_language_pack"
}

// Schema returns the full TPF schema for windows_language_pack.
func (r *windowsLanguagePackResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Installs a Windows language pack via Features on Demand " +
			"capability or DISM `.cab` and configures system/user UI language, " +
			"input methods, and regional format with reboot tracking.",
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
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackCabRegex,
						"source must be a local .cab path on the target (e.g. D:\\LangPacks\\fr-FR.cab)."),
				},
				Description: "Local .cab path on the target used with DISM Add-WindowsPackage when " +
					"install_via_capability is false (e.g. D:\\LangPacks\\fr-FR.cab). Ignored for FoD installs.",
			},
			"install_via_capability": schema.BoolAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
				Description: "When true install Language.Basic~~~~<tag> via Add-WindowsCapability " +
					"(preferred, Win10 1809+/Server 2019+). When false install source .cab via DISM " +
					"Add-WindowsPackage. **ForceNew:** changing this destroys the old pack and creates a new one.",
			},
			"set_as_system_ui_language": schema.BoolAttribute{
				Optional:    true,
				Description: "When true call Set-WinSystemLocale for this language. Takes effect after reboot and sets reboot_required.",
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
				Description: "Target user for set_as_user_ui_language. Defaults to the SSH connection user when empty.",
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
					"When unset, reflects the live Get-Culture value.",
			},
			"install_speech": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.Speech~~~~<tag> FoD for this language.",
			},
			"install_handwriting": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.Handwriting~~~~<tag> FoD for this language.",
			},
			"install_ocr": schema.BoolAttribute{
				Optional:    true,
				Description: "Install Language.OCR~~~~<tag> FoD for this language.",
			},
			"remove_unused_languages": schema.BoolAttribute{
				Optional:    true,
				Description: "When true, remove other installed language capabilities outside this language during update. Never removes en-US or the active system UI language.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the Basic capability (FoD) or DISM package for language is installed.",
			},
			"capability_name": schema.StringAttribute{
				Computed:    true,
				Description: "Synthesized FoD name Language.Basic~~~~<tag>~0.0.1.0 used for install/read/remove.",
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
				Description: "True when Language.Speech~~~~<tag> is installed.",
			},
			"handwriting_installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when Language.Handwriting~~~~<tag> is installed.",
			},
			"ocr_installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when Language.OCR~~~~<tag> is installed.",
			},
			"reboot_required": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the system UI language was changed and a reboot is pending. The provider never reboots automatically.",
			},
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

// Create installs the language pack. Skeleton: not implemented.
func (r *windowsLanguagePackResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_language_pack Create is not implemented")
}

// Read refreshes Terraform state. Skeleton: not implemented.
func (r *windowsLanguagePackResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_language_pack Read is not implemented")
}

// Update applies settings-only changes. Skeleton: not implemented.
func (r *windowsLanguagePackResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_language_pack Update is not implemented")
}

// Delete removes the language pack. Skeleton: not implemented.
func (r *windowsLanguagePackResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_language_pack Delete is not implemented")
}

// ImportState imports a language pack by its BCP-47 tag. Skeleton: not implemented.
func (r *windowsLanguagePackResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_language_pack ImportState is not implemented")
}
