// Package provider: windows_language_pack data source implementation (skeleton).
//
// Reads the installed language pack state plus live UI/input/culture
// settings for one BCP-47 language tag, without managing its lifecycle.
//
// Spec alignment: windows_language_pack spec v1 (2026).
package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsLanguagePackDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsLanguagePackDataSource)(nil)
)

// NewWindowsLanguagePackDataSource is the constructor registered in provider.go.
func NewWindowsLanguagePackDataSource() datasource.DataSource {
	return &windowsLanguagePackDataSource{}
}

// windowsLanguagePackDataSource is the TPF data source type for windows_language_pack.
type windowsLanguagePackDataSource struct {
	client winclient.LanguagePackClient
}

// windowsLanguagePackDataSourceModel is the Terraform state/config model for
// the windows_language_pack data source. One instance reads a single BCP-47
// language tag.
type windowsLanguagePackDataSourceModel struct {
	ID                    types.String `tfsdk:"id"`
	Language              types.String `tfsdk:"language"`
	Type                  types.String `tfsdk:"type"`
	Source                types.String `tfsdk:"source"`
	InstallViaCapability  types.Bool   `tfsdk:"install_via_capability"`
	SetAsSystemUILanguage types.Bool   `tfsdk:"set_as_system_ui_language"`
	SetAsUserUILanguage   types.Bool   `tfsdk:"set_as_user_ui_language"`
	User                  types.String `tfsdk:"user"`
	InputMethod           types.String `tfsdk:"input_method"`
	AddInputMethod        types.Bool   `tfsdk:"add_input_method"`
	RegionalFormat        types.String `tfsdk:"regional_format"`
	InstallSpeech         types.Bool   `tfsdk:"install_speech"`
	InstallHandwriting    types.Bool   `tfsdk:"install_handwriting"`
	InstallOCR            types.Bool   `tfsdk:"install_ocr"`
	Installed             types.Bool   `tfsdk:"installed"`
	CapabilityName        types.String `tfsdk:"capability_name"`
	SystemUILanguage      types.String `tfsdk:"system_ui_language"`
	UserUILanguages       types.List   `tfsdk:"user_ui_languages"`
	InputMethods          types.List   `tfsdk:"input_methods"`
	SpeechInstalled       types.Bool   `tfsdk:"speech_installed"`
	HandwritingInstalled  types.Bool   `tfsdk:"handwriting_installed"`
	OCRInstalled          types.Bool   `tfsdk:"ocr_installed"`
	RebootRequired        types.Bool   `tfsdk:"reboot_required"`
}

// languagePackDSTagRegex validates the BCP-47 lookup key at plan time.
var languagePackDSTagRegex = regexp.MustCompile(`^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})+$`)

// Metadata sets the data source type name ("windows_language_pack").
func (d *windowsLanguagePackDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_language_pack"
}

// Schema returns the TPF schema for the windows_language_pack data source.
func (d *windowsLanguagePackDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the installed language pack state plus live UI/input/culture " +
			"settings for one BCP-47 language tag, without managing its lifecycle.",
		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Data source identifier; equal to the language tag.",
			},
			"language": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(languagePackDSTagRegex,
						"language must be a BCP-47 language tag (e.g. fr-FR, de-DE, ja-JP)."),
				},
				MarkdownDescription: "BCP-47 language tag of the pack to look up (e.g. fr-FR, de-DE, ja-JP).",
			},
			"type": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Pack flavour mirrored from configuration or observed state (LanguagePack, LanguageInterfacePack, FeatureOnDemand).",
			},
			"source": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "DISM .cab source path on the target when installed via Add-WindowsPackage; empty for FoD installs.",
			},
			"install_via_capability": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when the pack was installed via Add-WindowsCapability (Language.Basic~~~<tag>); false for DISM .cab installs.",
			},
			"set_as_system_ui_language": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether this language is the configured system UI language target.",
			},
			"set_as_user_ui_language": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether this language is the configured preferred user UI language target.",
			},
			"user": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Target user for the user UI language lookup. Empty means the SSH connection user.",
			},
			"input_method": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Configured input method / keyboard tag (may differ from language, e.g. zh-CN-Pinyin, ja-JP-MS-IME).",
			},
			"add_input_method": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether the input_method is ensured present in the user's language list.",
			},
			"regional_format": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Live regional format culture (date/time/number/currency) from Get-Culture.",
			},
			"install_speech": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether Language.Speech~~~<tag> FoD is desired/installed for this language.",
			},
			"install_handwriting": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether Language.Handwriting~~~<tag> FoD is desired/installed for this language.",
			},
			"install_ocr": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether Language.OCR~~~<tag> FoD is desired/installed for this language.",
			},
			"installed": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when the Basic capability (FoD) or DISM package for language is installed.",
			},
			"capability_name": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Synthesized FoD name Language.Basic~~~<tag>~0.0.1.0 used for the lookup.",
			},
			"system_ui_language": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Live system UI language from Get-WinSystemLocale.",
			},
			"user_ui_languages": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Live per-user preferred UI language tag list from Get-WinUserLanguageList.",
			},
			"input_methods": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Live installed input method tags.",
			},
			"speech_installed": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when Language.Speech~~~<tag> is installed.",
			},
			"handwriting_installed": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when Language.Handwriting~~~<tag> is installed.",
			},
			"ocr_installed": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when Language.OCR~~~<tag> is installed.",
			},
			"reboot_required": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "True when the system UI language was changed and a reboot is pending. The provider never reboots automatically.",
			},
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the LanguagePackClient (reused from the twin resource).
func (d *windowsLanguagePackDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewLanguagePackClient(c)
}

// Read fetches the language pack state from the remote Windows host.
//
// A missing pack is a hard error: unlike the resource drift path (which
// removes from state on (nil, nil)), a data source must never state-clear,
// so (nil, nil) and not_found both surface a not_found diagnostic.
func (d *windowsLanguagePackDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data windowsLanguagePackDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, languagePackDefaultTimeout)
	defer cancel()

	language := data.Language.ValueString()

	tflog.Debug(ctx, "windows_language_pack data source Read", map[string]interface{}{
		"language": language,
	})

	st, err := d.client.Read(ctx, language)
	if err != nil {
		if winclient.IsLanguagePackError(err, winclient.LanguagePackErrorNotFound) {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_language_pack %q", language),
				fmt.Sprintf("Language pack %q is not installed on the target host. Verify the BCP-47 tag, or use a windows_language_pack resource to install it.", language),
			)
			return
		}
		addLanguagePackDiag(&resp.Diagnostics, "data source Read", err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_language_pack %q", language),
			fmt.Sprintf("Language pack %q is not installed on the target host. Verify the BCP-47 tag, or use a windows_language_pack resource to install it.", language),
		)
		return
	}

	userUILangs := st.UserUILanguages
	if userUILangs == nil {
		userUILangs = []string{}
	}
	inputMethods := st.InputMethods
	if inputMethods == nil {
		inputMethods = []string{}
	}
	userLangs, diags := types.ListValueFrom(ctx, types.StringType, userUILangs)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	imTips, diags := types.ListValueFrom(ctx, types.StringType, inputMethods)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.ID = types.StringValue(language)
	data.Language = types.StringValue(st.Language)
	data.Type = types.StringValue(st.Type)
	data.Source = types.StringValue(st.Source)
	data.InstallViaCapability = types.BoolValue(st.InstallViaCapability)
	data.SetAsSystemUILanguage = types.BoolValue(st.SetAsSystemUILanguage)
	data.SetAsUserUILanguage = types.BoolValue(st.SetAsUserUILanguage)
	data.User = types.StringValue(st.User)
	data.InputMethod = types.StringValue(st.InputMethod)
	data.AddInputMethod = types.BoolValue(st.AddInputMethod)
	data.RegionalFormat = types.StringValue(st.RegionalFormat)
	data.InstallSpeech = types.BoolValue(st.InstallSpeech)
	data.InstallHandwriting = types.BoolValue(st.InstallHandwriting)
	data.InstallOCR = types.BoolValue(st.InstallOCR)
	data.Installed = types.BoolValue(st.Installed)
	data.CapabilityName = types.StringValue(st.CapabilityName)
	data.SystemUILanguage = types.StringValue(st.SystemUILanguage)
	data.UserUILanguages = userLangs
	data.InputMethods = imTips
	data.SpeechInstalled = types.BoolValue(st.SpeechInstalled)
	data.HandwritingInstalled = types.BoolValue(st.HandwritingInstalled)
	data.OCRInstalled = types.BoolValue(st.OCRInstalled)
	data.RebootRequired = types.BoolValue(st.RebootRequired)

	tflog.Debug(ctx, "windows_language_pack data source Read end", map[string]interface{}{
		"language":  data.Language.ValueString(),
		"id":        data.ID.ValueString(),
		"installed": data.Installed.ValueBool(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
