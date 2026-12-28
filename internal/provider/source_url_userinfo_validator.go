// Package provider — shared plan-time validator for source_url attributes.
//
// A URL with userinfo (https://user:password@host/...) embeds credentials
// in a value that is stored in state, shown in plans and echoed into logs
// and error messages. Both windows_file and windows_legacy_package reject
// userinfo at plan time (#617) and direct the operator to a credentialed
// header instead (windows_file's source_url_headers; legacy_package has
// no header attribute, so its detail simply requires removal).
package provider

import (
	"context"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// sourceURLNoUserinfoValidator rejects a source_url containing userinfo.
// The diagnostic never echoes the configured value: it carries the
// credentials it exists to keep out of plans, state and logs.
// Null and unknown values are skipped (the scheme/format checks are left
// to the sibling RegexMatches validator, and an unparseable value is left
// to it as well rather than double-reporting).
type sourceURLNoUserinfoValidator struct {
	// detail is the remediation guidance shown in the diagnostic; it
	// differs per resource because only windows_file has a headers
	// attribute to redirect credentials to.
	detail string
}

// Description returns a plain-text description.
func (v sourceURLNoUserinfoValidator) Description(_ context.Context) string {
	return "must not contain userinfo (credentials in the URL)"
}

// MarkdownDescription returns a Markdown description.
func (v sourceURLNoUserinfoValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects values whose URL contains userinfo.
func (v sourceURLNoUserinfoValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	u, err := url.Parse(req.ConfigValue.ValueString())
	if err != nil || u.User == nil {
		return
	}
	detail := v.detail
	if detail == "" {
		detail = "source_url must not contain userinfo (credentials in URL): credentials in the URL are stored in state and appear in plans and error messages. Remove the userinfo from the URL."
	}
	resp.Diagnostics.AddAttributeError(
		req.Path,
		"source_url must not contain userinfo",
		detail,
	)
}
