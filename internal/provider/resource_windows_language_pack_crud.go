// Package provider: windows_language_pack resource implementation.
//
// Installs a Windows language pack via Features on Demand capability or
// DISM .cab and configures system/user UI language, input methods, and
// regional format with reboot tracking.
//
// Spec alignment: windows_language_pack spec v1.
package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// languagePackDefaultTimeout is the fallback per-operation timeout when
// the user does not provide a `timeouts {}` block (#568). Language
// installs (FoD payload download, DISM .cab) can take 10+ minutes, so
// the default matches windows_feature (30m).
const languagePackDefaultTimeout = 30 * time.Minute

// addLanguagePackDiag appends a diagnostic from a LanguagePackClient error.
func addLanguagePackDiag(diags *diag.Diagnostics, op string, err error) {
	var lpe *winclient.LanguagePackError
	if errors.As(err, &lpe) {
		switch lpe.Kind {
		case winclient.LanguagePackErrorInsufficientPrivileges:
			diags.AddError(
				fmt.Sprintf("Permission denied during %s", op),
				fmt.Sprintf("%s. Ensure the SSH credentials map to a member of Local Administrators on the target.", lpe.Message),
			)
		case winclient.LanguagePackErrorInvalidLanguageTag:
			diags.AddError(
				fmt.Sprintf("Invalid language tag during %s", op),
				lpe.Message,
			)
		case winclient.LanguagePackErrorSourceNotFound, winclient.LanguagePackErrorSourceInvalid:
			diags.AddError(
				fmt.Sprintf("DISM source problem during %s", op),
				lpe.Message,
			)
		case winclient.LanguagePackErrorCapabilityNotAvailable:
			diags.AddError(
				fmt.Sprintf("Capability payload unavailable during %s", op),
				fmt.Sprintf("%s. The host needs Windows Update / WSUS / FoD ISO access, or use install_via_capability=false with a source .cab.", lpe.Message),
			)
		case winclient.LanguagePackErrorRemoveFailed:
			diags.AddError(
				fmt.Sprintf("Language pack removal refused during %s", op),
				fmt.Sprintf("%s. The provider refuses to remove en-US or the active system UI language: change the system UI language first, then retry.", lpe.Message),
			)
		default:
			diags.AddError(
				fmt.Sprintf("Error during windows_language_pack %s", op),
				lpe.Message,
			)
		}
		return
	}
	diags.AddError(
		fmt.Sprintf("Error during windows_language_pack %s", op),
		err.Error(),
	)
}

// languagePackInputFromPlan builds the winclient input from the Terraform
// plan/state model, applying v1 defaults: type defaults to "LanguagePack",
// install_via_capability defaults to true (FoD preferred) when unset, all
// other bools default to false and strings to "".
func languagePackInputFromPlan(plan windowsLanguagePackModel) winclient.LanguagePackInput {
	packType := "LanguagePack"
	if !plan.Type.IsNull() && !plan.Type.IsUnknown() && plan.Type.ValueString() != "" {
		packType = plan.Type.ValueString()
	}
	viaCap := true
	if !plan.InstallViaCapability.IsNull() && !plan.InstallViaCapability.IsUnknown() {
		viaCap = plan.InstallViaCapability.ValueBool()
	}
	boolVal := func(v types.Bool) bool {
		if v.IsNull() || v.IsUnknown() {
			return false
		}
		return v.ValueBool()
	}
	strVal := func(v types.String) string {
		if v.IsNull() || v.IsUnknown() {
			return ""
		}
		return v.ValueString()
	}
	return winclient.LanguagePackInput{
		Language:              plan.Language.ValueString(),
		Type:                  packType,
		Source:                strVal(plan.Source),
		InstallViaCapability:  viaCap,
		SetAsSystemUILanguage: boolVal(plan.SetAsSystemUILanguage),
		SetAsUserUILanguage:   boolVal(plan.SetAsUserUILanguage),
		User:                  strVal(plan.User),
		InputMethod:           strVal(plan.InputMethod),
		AddInputMethod:        boolVal(plan.AddInputMethod),
		RegionalFormat:        strVal(plan.RegionalFormat),
		InstallSpeech:         boolVal(plan.InstallSpeech),
		InstallHandwriting:    boolVal(plan.InstallHandwriting),
		InstallOCR:            boolVal(plan.InstallOCR),
		RemoveUnusedLanguages: boolVal(plan.RemoveUnusedLanguages),
	}
}

// languagePackModelFromState maps a winclient state onto the Terraform model,
// preserving configured (non-computed) attributes from the plan and filling
// computed attributes from the observed state. Optional non-Computed
// attributes (type, install_via_capability) stay exactly as planned: a null
// plan value must remain null post-apply, otherwise Terraform core reports
// "inconsistent result after apply". Resolved defaults are only used as
// client input via languagePackInputFromPlan, never echoed back into state.
func languagePackModelFromState(plan windowsLanguagePackModel, st *winclient.LanguagePackState) (windowsLanguagePackModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	model := plan
	model.ID = types.StringValue(st.Language)
	model.Language = types.StringValue(st.Language)
	// regional_format is Optional+Computed: reflect the live value.
	if st.RegionalFormat != "" {
		model.RegionalFormat = types.StringValue(st.RegionalFormat)
	} else if plan.RegionalFormat.IsNull() || plan.RegionalFormat.IsUnknown() {
		model.RegionalFormat = types.StringNull()
	}
	model.Installed = types.BoolValue(st.Installed)
	model.CapabilityName = types.StringValue(st.CapabilityName)
	model.SystemUILanguage = types.StringValue(st.SystemUILanguage)
	userLangs, d := types.ListValueFrom(context.Background(), types.StringType, st.UserUILanguages)
	diags.Append(d...)
	if !diags.HasError() {
		model.UserUILanguages = userLangs
	}
	imTips, d := types.ListValueFrom(context.Background(), types.StringType, st.InputMethods)
	diags.Append(d...)
	if !diags.HasError() {
		model.InputMethods = imTips
	}
	model.SpeechInstalled = types.BoolValue(st.SpeechInstalled)
	model.HandwritingInstalled = types.BoolValue(st.HandwritingInstalled)
	model.OCRInstalled = types.BoolValue(st.OCRInstalled)
	model.RebootRequired = types.BoolValue(st.RebootRequired)
	return model, diags
}

// refreshLanguagePackComputed updates only the computed attributes of an
// existing state model from a fresh read, preserving every configured value.
// regional_format (Optional+Computed) follows the live value when set.
func refreshLanguagePackComputed(state *windowsLanguagePackModel, st *winclient.LanguagePackState) diag.Diagnostics {
	var diags diag.Diagnostics
	state.Installed = types.BoolValue(st.Installed)
	state.CapabilityName = types.StringValue(st.CapabilityName)
	state.SystemUILanguage = types.StringValue(st.SystemUILanguage)
	userLangs, d := types.ListValueFrom(context.Background(), types.StringType, st.UserUILanguages)
	diags.Append(d...)
	if !diags.HasError() {
		state.UserUILanguages = userLangs
	}
	imTips, d := types.ListValueFrom(context.Background(), types.StringType, st.InputMethods)
	diags.Append(d...)
	if !diags.HasError() {
		state.InputMethods = imTips
	}
	state.SpeechInstalled = types.BoolValue(st.SpeechInstalled)
	state.HandwritingInstalled = types.BoolValue(st.HandwritingInstalled)
	state.OCRInstalled = types.BoolValue(st.OCRInstalled)
	state.RebootRequired = types.BoolValue(st.RebootRequired)
	if st.RegionalFormat != "" {
		state.RegionalFormat = types.StringValue(st.RegionalFormat)
	}
	return diags
}

// Create installs the language pack and applies UI/input/regional settings.
func (r *windowsLanguagePackResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsLanguagePackModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, languagePackDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	input := languagePackInputFromPlan(plan)

	// Plan-time guard: DISM installs need a source path.
	if !input.InstallViaCapability && input.Source == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("source"),
			"Missing DISM source",
			"install_via_capability=false requires source to be set to a local .cab path on the target (e.g. D:\\LangPacks\\fr-FR.cab).",
		)
		return
	}

	tflog.Debug(ctx, "windows_language_pack Create", map[string]interface{}{
		"language": input.Language,
	})

	st, err := r.client.Create(ctx, input)
	if err != nil {
		addLanguagePackDiag(&resp.Diagnostics, "Create", err)
		return
	}

	model, d := languagePackModelFromState(plan, st)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Read refreshes Terraform state from the live language pack.
//
// A (nil, nil) client result means the pack is not installed (drift) and
// the resource is removed from state.
func (r *windowsLanguagePackResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsLanguagePackModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, languagePackDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	language := state.Language.ValueString()
	if language == "" {
		language = state.ID.ValueString()
	}
	if language == "" {
		resp.Diagnostics.AddError(
			"Missing language tag",
			"State carries no language tag and no resource ID. Run 'terraform state rm' on this resource and re-import.",
		)
		return
	}

	tflog.Debug(ctx, "windows_language_pack Read", map[string]interface{}{
		"language": language,
	})

	st, err := r.client.Read(ctx, language)
	if err != nil {
		addLanguagePackDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if st == nil {
		// Pack deleted out-of-band; drop from state.
		resp.State.RemoveResource(ctx)
		return
	}

	resp.Diagnostics.Append(refreshLanguagePackComputed(&state, st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update applies settings-only changes in place. language, type and
// install_via_capability are ForceNew and never reach this handler.
func (r *windowsLanguagePackResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsLanguagePackModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, languagePackDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	input := languagePackInputFromPlan(plan)

	if !input.InstallViaCapability && input.Source == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("source"),
			"Missing DISM source",
			"install_via_capability=false requires source to be set to a local .cab path on the target (e.g. D:\\LangPacks\\fr-FR.cab).",
		)
		return
	}

	tflog.Debug(ctx, "windows_language_pack Update", map[string]interface{}{
		"language": input.Language,
	})

	st, err := r.client.Update(ctx, input)
	if err != nil {
		var lpe *winclient.LanguagePackError
		if errors.As(err, &lpe) && lpe.Kind == winclient.LanguagePackErrorNotInstalled {
			// Pack vanished out-of-band between plan and apply: recreate path
			// is handled by replacement; surface a clear error.
			resp.Diagnostics.AddError(
				"Language pack not installed",
				fmt.Sprintf("Language pack %q is not installed on the target; remove it from state (terraform state rm) and re-apply to recreate it.", input.Language),
			)
			return
		}
		addLanguagePackDiag(&resp.Diagnostics, "Update", err)
		return
	}

	model, d := languagePackModelFromState(plan, st)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Delete removes the language pack. Idempotent: a missing pack is success.
// System/user UI language and regional format are left as-is by the client.
func (r *windowsLanguagePackResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsLanguagePackModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, languagePackDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	language := state.Language.ValueString()
	if language == "" {
		language = state.ID.ValueString()
	}
	if language == "" {
		// Malformed state; nothing to delete.
		return
	}

	tflog.Debug(ctx, "windows_language_pack Delete", map[string]interface{}{
		"language": language,
	})

	if err := r.client.Delete(ctx, language); err != nil {
		addLanguagePackDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ImportState imports a language pack by its BCP-47 tag (e.g. fr-FR).
func (r *windowsLanguagePackResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !languagePackTagRegex.MatchString(id) {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Import ID must be a BCP-47 language tag (e.g. fr-FR), got %q.", id),
		)
		return
	}

	tflog.Debug(ctx, "windows_language_pack ImportState", map[string]interface{}{
		"language": id,
	})

	ctx, cancel := context.WithTimeout(ctx, languagePackDefaultTimeout)
	defer cancel()

	st, err := r.client.Read(ctx, id)
	if err != nil {
		addLanguagePackDiag(&resp.Diagnostics, "ImportState", err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: language pack not found",
			fmt.Sprintf("Language pack %q is not installed on the target host. Verify the tag, or use config+apply to create it.", id),
		)
		return
	}

	userLangs, d := types.ListValueFrom(ctx, types.StringType, st.UserUILanguages)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	imTips, d := types.ListValueFrom(ctx, types.StringType, st.InputMethods)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	regional := types.StringNull()
	if st.RegionalFormat != "" {
		regional = types.StringValue(st.RegionalFormat)
	}

	model := windowsLanguagePackModel{
		ID:                    types.StringValue(id),
		Language:              types.StringValue(id),
		Type:                  types.StringNull(),
		Source:                types.StringNull(),
		InstallViaCapability:  types.BoolNull(),
		SetAsSystemUILanguage: types.BoolNull(),
		SetAsUserUILanguage:   types.BoolNull(),
		User:                  types.StringNull(),
		InputMethod:           types.StringNull(),
		AddInputMethod:        types.BoolNull(),
		RegionalFormat:        regional,
		InstallSpeech:         types.BoolNull(),
		InstallHandwriting:    types.BoolNull(),
		InstallOCR:            types.BoolNull(),
		RemoveUnusedLanguages: types.BoolNull(),
		Installed:             types.BoolValue(st.Installed),
		CapabilityName:        types.StringValue(st.CapabilityName),
		SystemUILanguage:      types.StringValue(st.SystemUILanguage),
		UserUILanguages:       userLangs,
		InputMethods:          imTips,
		SpeechInstalled:       types.BoolValue(st.SpeechInstalled),
		HandwritingInstalled:  types.BoolValue(st.HandwritingInstalled),
		OCRInstalled:          types.BoolValue(st.OCRInstalled),
		RebootRequired:        types.BoolValue(st.RebootRequired),
		Timeouts:              languagePackNullTimeouts(),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}
