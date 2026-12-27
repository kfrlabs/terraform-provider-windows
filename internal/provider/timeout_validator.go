// Package provider — plan-time validator for the timeout attribute.
//
// The timeout bounds only the SSH connection establishment (TCP dial plus
// handshake) and is expressed as a Go duration string (e.g. "30s", "2m").
// A non-positive or unparsable value could never dial successfully, so it
// fails fast at plan time instead (issue #350).
package provider

import (
	"context"
	"fmt"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// timeoutsAttribute returns the framework-timeouts attribute with the
// provider's positivity validator (timeoutDurationValidator, the same
// one guarding the provider-level `timeout` attribute) appended to
// every nested per-operation attribute (#568). The upstream
// framework-timeouts validator only checks that each value parses as a
// Go duration, so "-5m" and "0s" would otherwise plan cleanly and only
// expire the operation context at apply time. Every resource and data
// source timeouts block MUST be built through this helper —
// TestTimeoutsValidatorCoverage enforces it so a new resource cannot
// regress silently.
func timeoutsAttribute(ctx context.Context, opts timeouts.Opts) schema.Attribute {
	attrValue := timeouts.Attributes(ctx, opts)
	nested, ok := attrValue.(schema.SingleNestedAttribute)
	if !ok {
		// Loud failure over silent degradation (#568 review): a
		// concrete-type change in a framework-timeouts bump must not
		// ship unvalidated timeouts. Schema-build time is the right
		// place to surface it (tests and provider start both hit it).
		panic(fmt.Sprintf("timeoutsAttribute: unexpected timeouts attribute type %T (want resource/schema.SingleNestedAttribute)", attrValue))
	}
	for name, sub := range nested.Attributes {
		sa, ok := sub.(schema.StringAttribute)
		if !ok {
			panic(fmt.Sprintf("timeoutsAttribute: timeouts.%s is %T (want resource/schema.StringAttribute)", name, sub))
		}
		sa.Validators = append(sa.Validators, timeoutDurationValidator{})
		nested.Attributes[name] = sa
	}
	return nested
}

// dsTimeoutsAttribute is the data-source twin of timeoutsAttribute
// (#568): same positivity-validator appending over the data-source
// framework-timeouts attribute (read-only, no opts).
func dsTimeoutsAttribute(ctx context.Context) schema.Attribute {
	attrValue := dstimeouts.Attributes(ctx)
	// NOTE: the data-source timeouts attribute is a
	// datasource/schema.SingleNestedAttribute — asserting the
	// resource/schema type here silently no-ops (caught by
	// TestTimeoutsValidatorCoverage, #568).
	nested, ok := attrValue.(dsschema.SingleNestedAttribute)
	if !ok {
		panic(fmt.Sprintf("dsTimeoutsAttribute: unexpected timeouts attribute type %T (want datasource/schema.SingleNestedAttribute)", attrValue))
	}
	for name, sub := range nested.Attributes {
		sa, ok := sub.(dsschema.StringAttribute)
		if !ok {
			panic(fmt.Sprintf("dsTimeoutsAttribute: timeouts.%s is %T (want datasource/schema.StringAttribute)", name, sub))
		}
		sa.Validators = append(sa.Validators, timeoutDurationValidator{})
		nested.Attributes[name] = sa
	}
	return nested
}

// timeoutDurationValidator accepts any positive Go duration string with no
// upper bound. Null and unknown values are skipped: null falls back to
// WINDOWS_TIMEOUT (then New's 30s default), and unknown values are rechecked
// once known.
type timeoutDurationValidator struct{}

// Description returns a plain-text description.
func (timeoutDurationValidator) Description(_ context.Context) string {
	return "must be a positive Go duration string (e.g. 30s, 2m)"
}

// MarkdownDescription returns a Markdown description.
func (v timeoutDurationValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects values that are not positive Go durations. Null
// and unknown values are skipped.
func (timeoutDurationValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	s := req.ConfigValue.ValueString()
	d, err := time.ParseDuration(s)
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid timeout",
			fmt.Sprintf("Could not parse duration %q: %s. Use a Go duration string such as 30s or 2m.", s, err),
		)
		return
	}
	if d <= 0 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid timeout",
			fmt.Sprintf("Timeout must be a positive duration, got %q.", s),
		)
	}
}
