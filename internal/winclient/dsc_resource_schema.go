// Package winclient — DSCResourceClient is the concrete
// WindowsDSCResourceClient backed by PowerShell over SSH (issue #293).
//
// The implementation drives any DSC resource through Invoke-DscResource
// (Test/Set/Get). Every operation starts with a scoped preflight script
// (Get-DscLocalConfigurationManager plus Get-DscResource -Name with a
// resolved module object, never unfiltered) whose output is parsed and
// re-gated Go-side. Property values are coerced and validated pure-Go
// before any Invoke-DscResource call.
//
// Security invariants:
//   - Only module_name and resource_name are interpolated into PowerShell
//     script bodies, and only through psQuote (single-quoted PowerShell
//     literal with embedded single-quotes doubled).
//   - Property values travel on stdin as a JSON document (first line) and
//     credentials on a second stdin line, rebuilt server-side into
//     PSCredential objects. Passwords never reach the script body, error
//     messages or Context maps.
//   - Get output is redacted Go-side (RedactDSCState) before it leaves this
//     package.
//
// Reused helpers from the same package:
//   - psQuote       - safe PS string literal (psquote.go)
//   - runEnvelope   - shared JSON envelope pipeline (envelope.go)
package winclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Preflight types and pure-Go property schema/coercion. Split from dsc_resource.go (issue #349, no changes).
// ---------------------------------------------------------------------------
// Preflight (LCM + schema)
// ---------------------------------------------------------------------------

// dscPreflightProp mirrors one property entry of the preflight JSON payload.
type dscPreflightProp struct {
	Name         string   `json:"name"`
	PropertyType string   `json:"property_type"`
	Values       []string `json:"values"`
	IsMandatory  bool     `json:"is_mandatory"`
	IsKey        bool     `json:"is_key"`
}

// dscPreflightData mirrors the JSON payload emitted by dscPreflightBody.
type dscPreflightData struct {
	RefreshMode   string             `json:"refresh_mode"`
	LCMState      string             `json:"lcm_state"`
	ModuleName    string             `json:"module_name"`
	ModuleVersion string             `json:"module_version"`
	ResourceName  string             `json:"resource_name"`
	Properties    []dscPreflightProp `json:"properties"`
}

// ---------------------------------------------------------------------------
// Pure-Go coercion, validation, ID hash, stdin composition, redaction
// ---------------------------------------------------------------------------

// equalFoldDSC compares two DSC names case-insensitively. DSC property,
// module and resource names are case-insensitive on the host.
func equalFoldDSC(a, b string) bool {
	return strings.EqualFold(a, b)
}

// normalizeDSCType strips PowerShell type-literal brackets and lower-cases
// the name: "[string]" becomes "string", "[PSCredential]" becomes
// "pscredential", "UInt32" becomes "uint32". Array spellings ("string[]")
// keep their "[]" suffix.
func normalizeDSCType(t string) string {
	t = strings.TrimSpace(t)
	t = strings.TrimPrefix(t, "[")
	t = strings.TrimSuffix(t, "]")
	return strings.ToLower(strings.TrimSpace(t))
}

// dscIsIntegerType reports whether the normalised schema type is coerced as
// an integer.
func dscIsIntegerType(pt string) bool {
	switch pt {
	case "uint16", "uint32", "uint64", "sint16", "sint32", "sint64",
		"int", "int16", "int32", "int64", "byte", "sbyte":
		return true
	default:
		return false
	}
}

// dscIsArrayType reports whether the normalised schema type is an array
// ("string[]", "uint32[]", ...).
func dscIsArrayType(pt string) bool {
	return strings.HasSuffix(pt, "[]")
}

// dscArrayBase strips the "[]" suffix from an array type name.
func dscArrayBase(pt string) string {
	return strings.TrimSuffix(pt, "[]")
}

// dscIsScalar reports whether v is a JSON scalar (string, bool or number).
func dscIsScalar(v any) bool {
	switch v.(type) {
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return true
	default:
		return false
	}
}

// dscToInt64 converts a JSON number to int64. Floats must be integral;
// unsigned and narrow types are range-checked by the caller via dscIntMax.
func dscToInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case float32:
		f := float64(n)
		if f != float64(int64(f)) {
			return 0, false
		}
		return int64(f), true
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

// dscIntMax returns the maximum value for a normalised integer schema type.
func dscIntMax(pt string) int64 {
	switch pt {
	case "byte", "uint8":
		return 255
	case "uint16":
		return 65535
	case "uint32":
		return 4294967295
	case "int8", "sbyte":
		return 127
	case "int16", "sint16":
		return 32767
	case "int32", "sint32":
		return 2147483647
	default:
		return 9223372036854775807
	}
}

// dscIntMin returns the minimum value for a normalised integer schema type.
func dscIntMin(pt string) int64 {
	switch pt {
	case "byte", "uint8", "uint16", "uint32", "uint64":
		return 0
	case "int8", "sbyte":
		return -128
	case "int16", "sint16":
		return -32768
	case "int32", "sint32":
		return -2147483648
	default:
		return -9223372036854775808
	}
}

// DSCWOValues carries every write-only secret channel keyed by DSC
// property name (issue #689): exactly one channel may supply a given
// property. The provider builds it from DSCEnsureInput (see
// dscWOValuesFromInput); tests may build it directly.
type DSCWOValues struct {
	// Strings is the properties_wo channel (exact string properties).
	Strings map[string]string
	// StringLists is the properties_wo_list channel (exact string[]
	// properties).
	StringLists map[string][]string
	// Ints is the properties_wo_int channel (integer scalar properties).
	Ints map[string]int64
	// IntLists is the properties_wo_int_list channel (integer[]
	// properties).
	IntLists map[string][]int64
	// Bools is the properties_wo_bool channel (bool properties).
	Bools map[string]bool
	// BoolLists is the properties_wo_bool_list channel (bool[]
	// properties).
	BoolLists map[string][]bool
	// Objects is the properties_wo_object channel (embedded-instance
	// properties, or lists of embedded instances for embedded-array
	// schema types).
	Objects map[string]any
}

// dscWOChannel is one typed write-only channel: the Terraform attribute
// name (for diagnostics), the normalised values keyed by property name,
// the exact schema-type acceptance test, and the type-mismatch guidance
// sentence. Generalising by value shape (issue #689) keeps every channel
// behind this one structure so duplicate-source, unknown-property and
// credential-target guards cannot drift between channels.
type dscWOChannel struct {
	attr    string
	values  map[string]any
	accepts func(pt string) bool
	hint    string
	// failMsg, when set, is the fmt template (%q property, %s channel
	// attribute) used to replace any coercion error for a value from
	// this channel so secret values never echo. Empty selects the
	// default template.
	failMsg string
}

// dscIsEmbeddedType reports whether the normalised schema type denotes
// an embedded instance (or an array of them): anything that is not a
// known scalar, scalar-array or PSCredential type.
func dscIsEmbeddedType(pt string) bool {
	base := pt
	if dscIsArrayType(pt) {
		base = dscArrayBase(pt)
	}
	switch base {
	case "", "string", "bool", "boolean", "pscredential":
		return false
	}
	return !dscIsIntegerType(base)
}

// dscWOAttrForType returns the write-only channel attribute that can
// supply a secret value for the normalised schema type pt (issue #689),
// or "" when no channel matches (PSCredential properties are supplied
// through credential_properties_wo and never reach this table).
func dscWOAttrForType(pt string) string {
	switch {
	case pt == "string":
		return "properties_wo"
	case pt == "string[]":
		return "properties_wo_list"
	case dscIsIntegerType(pt):
		return "properties_wo_int"
	case dscIsArrayType(pt) && dscIsIntegerType(dscArrayBase(pt)):
		return "properties_wo_int_list"
	case pt == "bool" || pt == "boolean":
		return "properties_wo_bool"
	case dscIsArrayType(pt) && (dscArrayBase(pt) == "bool" || dscArrayBase(pt) == "boolean"):
		return "properties_wo_bool_list"
	case dscIsEmbeddedType(pt):
		return "properties_wo_object"
	default:
		return ""
	}
}

// dscWOChannelsFromValues expands DSCWOValues into the ordered channel
// list shared by coercion. Channel order is part of the diagnostics
// contract: the scalar string channel precedes the string-list channel
// so the cross-channel duplicate message keeps its pinned wording.
func dscWOChannelsFromValues(wo DSCWOValues) []dscWOChannel {
	var channels []dscWOChannel
	if len(wo.Strings) > 0 {
		values := make(map[string]any, len(wo.Strings))
		for name, v := range wo.Strings {
			values[name] = v
		}
		channels = append(channels, dscWOChannel{
			attr:    "properties_wo",
			values:  values,
			accepts: func(pt string) bool { return pt == "string" },
			hint:    "only exact string properties accept properties_wo values. string[] properties accept properties_wo_list values instead; other non-string secret properties use the typed properties_wo_int / properties_wo_bool / properties_wo_object channels (the provider warns about secret-sounding plain property names).",
		})
	}
	if len(wo.StringLists) > 0 {
		values := make(map[string]any, len(wo.StringLists))
		for name, elems := range wo.StringLists {
			anyElems := make([]any, len(elems))
			for j, e := range elems {
				anyElems[j] = e
			}
			values[name] = anyElems
		}
		channels = append(channels, dscWOChannel{
			attr:    "properties_wo_list",
			values:  values,
			accepts: func(pt string) bool { return pt == "string[]" },
			hint:    "only exact string[] properties accept properties_wo_list values. Exact string properties accept properties_wo values instead; other secret properties use the typed properties_wo_int_list / properties_wo_bool_list / properties_wo_object channels (the provider warns about secret-sounding plain property names).",
			// Pinned wording (issue #660): list elements must never
			// reach an error message.
			failMsg: "DSC property %q takes an array of strings: one or more properties_wo_list elements failed validation.",
		})
	}
	if len(wo.Ints) > 0 {
		values := make(map[string]any, len(wo.Ints))
		for name, v := range wo.Ints {
			values[name] = v
		}
		channels = append(channels, dscWOChannel{
			attr:    "properties_wo_int",
			values:  values,
			accepts: dscIsIntegerType,
			hint:    "only integer-typed properties accept properties_wo_int values. Integer-array properties accept properties_wo_int_list values instead; other secret properties use the typed properties_wo* channels (the provider warns about secret-sounding plain property names).",
		})
	}
	if len(wo.IntLists) > 0 {
		values := make(map[string]any, len(wo.IntLists))
		for name, elems := range wo.IntLists {
			anyElems := make([]any, len(elems))
			for j, e := range elems {
				anyElems[j] = e
			}
			values[name] = anyElems
		}
		channels = append(channels, dscWOChannel{
			attr:   "properties_wo_int_list",
			values: values,
			accepts: func(pt string) bool {
				return dscIsArrayType(pt) && dscIsIntegerType(dscArrayBase(pt))
			},
			hint: "only integer[]-typed properties accept properties_wo_int_list values. Exact integer properties accept properties_wo_int values instead; other secret properties use the typed properties_wo* channels (the provider warns about secret-sounding plain property names).",
		})
	}
	if len(wo.Bools) > 0 {
		values := make(map[string]any, len(wo.Bools))
		for name, v := range wo.Bools {
			values[name] = v
		}
		channels = append(channels, dscWOChannel{
			attr:    "properties_wo_bool",
			values:  values,
			accepts: func(pt string) bool { return pt == "bool" || pt == "boolean" },
			hint:    "only bool-typed properties accept properties_wo_bool values. Bool-array properties accept properties_wo_bool_list values instead; other secret properties use the typed properties_wo* channels (the provider warns about secret-sounding plain property names).",
		})
	}
	if len(wo.BoolLists) > 0 {
		values := make(map[string]any, len(wo.BoolLists))
		for name, elems := range wo.BoolLists {
			anyElems := make([]any, len(elems))
			for j, e := range elems {
				anyElems[j] = e
			}
			values[name] = anyElems
		}
		channels = append(channels, dscWOChannel{
			attr:   "properties_wo_bool_list",
			values: values,
			accepts: func(pt string) bool {
				base := dscArrayBase(pt)
				return dscIsArrayType(pt) && (base == "bool" || base == "boolean")
			},
			hint: "only bool[]-typed properties accept properties_wo_bool_list values. Exact bool properties accept properties_wo_bool values instead; other secret properties use the typed properties_wo* channels (the provider warns about secret-sounding plain property names).",
		})
	}
	if len(wo.Objects) > 0 {
		channels = append(channels, dscWOChannel{
			attr:    "properties_wo_object",
			values:  wo.Objects,
			accepts: dscIsEmbeddedType,
			hint:    "only embedded-instance properties accept properties_wo_object values. Scalar and scalar-array secret properties use the typed properties_wo / properties_wo_list / properties_wo_int / properties_wo_int_list / properties_wo_bool / properties_wo_bool_list channels instead.",
		})
	}
	return channels
}

// CoerceDSCProperties validates props against schema and returns the coerced
// property document sent to the host. It is the original two-channel entry
// point (string + string[] write-only secrets); CoerceDSCPropertiesWO is
// the full-shape entry point (issue #689). See CoerceDSCPropertiesWO for
// the complete rule set.
func CoerceDSCProperties(schema *DSCResourceSchema, props map[string]any, creds map[string]DSCredential, woStrings map[string]string, woLists map[string][]string) (map[string]any, error) {
	return CoerceDSCPropertiesWO(schema, props, creds, DSCWOValues{Strings: woStrings, StringLists: woLists})
}

// CoerceDSCPropertiesWO validates props against schema and returns the
// coerced property document sent to the host. Output keys use the schema
// canonical casing; null-valued inputs are dropped (treated as unset).
//
// Rules:
//   - Unknown property names are invalid_property.
//   - PSCredential-typed properties must arrive through creds (the
//     credential_properties_wo map keyed by property name), never inline:
//     an inline value is invalid_property with guidance.
//   - Secret properties may arrive through exactly one write-only channel
//     keyed by property name, matched to the exact schema type by value
//     shape (issue #689): strings through properties_wo (exact "string"),
//     string lists through properties_wo_list (exact "string[]"),
//     integers through properties_wo_int (integer scalars), integer
//     lists through properties_wo_int_list (integer arrays), booleans
//     through properties_wo_bool ("bool"/"boolean"), boolean lists
//     through properties_wo_bool_list (bool arrays), and embedded
//     instances (including arrays of embedded instances) through
//     properties_wo_object. The value is merged into the coerced document
//     (and so travels on the stdin properties line like every other
//     property value, never in a script body). A PSCredential target, a
//     type-mismatched target, an unknown name, a name also present in
//     props, or a name present in two write-only channels is
//     invalid_property with guidance. Coercion failures for write-only
//     values are replaced with a generic invalid_value naming only the
//     property and channel: write-only values never echo in errors.
//     Sole exception: embedded structural errors on the
//     properties_wo_object channel that carry the value-free marker
//     (newDSCValueFreeError — property/key names and fixed type words
//     only) are preserved verbatim with their context.
//   - Mandatory schema properties (IsMandatory) with no value — neither in
//     props nor, for credentials, in creds, nor through the write-only
//     channel matching their type — are missing_property, with guidance
//     naming that channel.
//   - Values are coerced by normalised schema type (string, bool, integer
//     with range checks, string[]/integer[]/bool[] arrays, embedded
//     instances as one-level maps, arrays of embedded instances as lists
//     of one-level maps). Mismatches are invalid_value.
//   - Non-empty ValueMap lists constrain the value (case-insensitive) and
//     canonicalise string values to the schema entry; violations are
//     invalid_value.
func CoerceDSCPropertiesWO(schema *DSCResourceSchema, props map[string]any, creds map[string]DSCredential, wo DSCWOValues) (map[string]any, error) {
	return coerceDSCPropertiesCore(schema, props, creds, dscWOChannelsFromValues(wo))
}

// coerceDSCPropertiesCore is the shared coercion core behind
// CoerceDSCProperties and CoerceDSCPropertiesWO.
func coerceDSCPropertiesCore(schema *DSCResourceSchema, props map[string]any, creds map[string]DSCredential, channels []dscWOChannel) (map[string]any, error) {
	ctx := map[string]string{"module": schema.ModuleName, "resource": schema.ResourceName}

	// Index the supplied properties case-insensitively.
	lowered := make(map[string]string, len(props))
	for name := range props {
		lowered[strings.ToLower(name)] = name
	}
	loweredCreds := make(map[string]string, len(creds))
	for name := range creds {
		loweredCreds[strings.ToLower(name)] = name
	}

	// Unknown properties fail before anything else, so a typo can never
	// silently ride along to the host.
	supplied := make([]string, 0, len(props))
	for name := range props {
		supplied = append(supplied, name)
	}
	sort.Strings(supplied)
	for _, name := range supplied {
		sp := schema.Property(name)
		if sp == nil {
			return nil, NewDSCResourceError(
				DSCResourceErrorInvalidProperty,
				fmt.Sprintf("DSC resource %q (module %q) has no property %q.",
					schema.ResourceName, schema.ModuleName, name),
				nil,
				extendDSCContext(ctx, map[string]string{"property": name}),
			)
		}
		if sp.IsCredential() {
			// A credential passed inline is a distinct, guided error:
			// the value belongs in credential_properties_wo.
			return nil, NewDSCResourceError(
				DSCResourceErrorInvalidProperty,
				fmt.Sprintf("DSC property %q takes a PSCredential: pass it through credential_properties_wo[%q], never inline in properties.",
					sp.Name, sp.Name),
				nil,
				extendDSCContext(ctx, map[string]string{"property": sp.Name}),
			)
		}
	}
	for name := range creds {
		if schema.Property(name) == nil {
			return nil, NewDSCResourceError(
				DSCResourceErrorInvalidProperty,
				fmt.Sprintf("credential_properties_wo[%q] names no property of DSC resource %q (module %q).",
					name, schema.ResourceName, schema.ModuleName),
				nil,
				extendDSCContext(ctx, map[string]string{"property": name}),
			)
		}
		if !schema.Property(name).IsCredential() {
			return nil, NewDSCResourceError(
				DSCResourceErrorInvalidProperty,
				fmt.Sprintf("credential_properties_wo[%q] targets DSC property %q, which is not a PSCredential: pass plain values through properties instead.",
					name, schema.Property(name).Name),
				nil,
				extendDSCContext(ctx, map[string]string{"property": name}),
			)
		}
	}

	// Write-only channels (issue #689): each name must exist, target the
	// exact schema type its channel accepts (never a PSCredential), and
	// have exactly one source — not plain properties and not another
	// write-only channel. Error messages name properties, types and
	// channels only — write-only values are never echoed.
	type woEntry struct {
		ch    dscWOChannel
		value any
	}
	woByLower := make(map[string]woEntry)
	woChannelByLower := make(map[string]string)
	// Cross-channel duplicate pre-check (pinned diagnostic wording):
	// a property supplied through two write-only channels is rejected
	// before any per-channel type check, so the diagnostic names the
	// actual conflict even when one channel also mismatches the type.
	for _, ch := range channels {
		names := make([]string, 0, len(ch.values))
		for name := range ch.values {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			lower := strings.ToLower(name)
			if first, dup := woChannelByLower[lower]; dup {
				sp := schema.Property(name)
				canonical := name
				if sp != nil {
					canonical = sp.Name
				}
				return nil, NewDSCResourceError(
					DSCResourceErrorInvalidProperty,
					fmt.Sprintf("DSC property %q is supplied in both %s and %s: supply it through exactly one write-only channel.",
						canonical, first, ch.attr),
					nil,
					extendDSCContext(ctx, map[string]string{"property": canonical}),
				)
			}
			woChannelByLower[lower] = ch.attr
		}
	}
	for _, ch := range channels {
		names := make([]string, 0, len(ch.values))
		for name := range ch.values {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			sp := schema.Property(name)
			if sp == nil {
				return nil, NewDSCResourceError(
					DSCResourceErrorInvalidProperty,
					fmt.Sprintf("%s[%q] names no property of DSC resource %q (module %q).",
						ch.attr, name, schema.ResourceName, schema.ModuleName),
					nil,
					extendDSCContext(ctx, map[string]string{"property": name}),
				)
			}
			if sp.IsCredential() {
				return nil, NewDSCResourceError(
					DSCResourceErrorInvalidProperty,
					fmt.Sprintf("%s[%q] targets DSC property %q, which is a PSCredential: pass it through credential_properties_wo[%q] instead.",
						ch.attr, name, sp.Name, sp.Name),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name}),
				)
			}
			if !ch.accepts(sp.PropertyType) {
				return nil, NewDSCResourceError(
					DSCResourceErrorInvalidProperty,
					fmt.Sprintf("%s[%q] targets DSC property %q of type %q: %s",
						ch.attr, name, sp.Name, sp.PropertyType, ch.hint),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name}),
				)
			}
			if _, dup := lowered[strings.ToLower(sp.Name)]; dup {
				return nil, NewDSCResourceError(
					DSCResourceErrorInvalidProperty,
					fmt.Sprintf("DSC property %q is supplied in both properties and %s: remove it from properties so the secret has a single source.",
						sp.Name, ch.attr),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name}),
				)
			}
			woByLower[strings.ToLower(sp.Name)] = woEntry{ch: ch, value: ch.values[name]}
		}
	}

	out := make(map[string]any, len(props))
	for i := range schema.Properties {
		sp := &schema.Properties[i]
		if sp.IsCredential() {
			_, ok := loweredCreds[strings.ToLower(sp.Name)]
			if sp.Mandatory && !ok {
				return nil, NewDSCResourceError(
					DSCResourceErrorMissingProperty,
					fmt.Sprintf("DSC property %q is mandatory: pass it through credential_properties_wo[%q].",
						sp.Name, sp.Name),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name, "property_type": sp.PropertyType}),
				)
			}
			continue
		}
		rawName, ok := lowered[strings.ToLower(sp.Name)]
		if !ok {
			// A write-only secret satisfies the property (and any
			// mandatory requirement) without appearing in plain
			// properties. Coercion errors are replaced with a generic
			// message: the shared ValueMap branch echoes the offending
			// scalar, and write-only values must never reach an error.
			// Sole exception (issue #689 F02): embedded STRUCTURAL
			// errors from the properties_wo_object channel that carry
			// the value-free marker (newDSCValueFreeError — property
			// name, nested key names and fixed type words only, never
			// values) are preserved verbatim with their context, so
			// the "one nesting level" remedy survives like it does on
			// the plain path. Scalar channels are unchanged: their
			// errors are never marked and always take the generic
			// replacement below.
			if entry, wok := woByLower[strings.ToLower(sp.Name)]; wok {
				coerced, err := coerceDSCValue(sp, entry.value, ctx)
				if err != nil {
					if entry.ch.attr == "properties_wo_object" && dscIsValueFreeError(err) {
						return nil, err
					}
					msg := fmt.Sprintf("DSC property %q supplied through %s failed validation.", sp.Name, entry.ch.attr)
					if entry.ch.failMsg != "" {
						msg = fmt.Sprintf(entry.ch.failMsg, sp.Name, entry.ch.attr)
					}
					return nil, NewDSCResourceError(
						DSCResourceErrorInvalidValue,
						msg,
						nil,
						extendDSCContext(ctx, map[string]string{"property": sp.Name}),
					)
				}
				out[sp.Name] = coerced
				continue
			}
			if sp.Mandatory {
				// Per-type guidance (issues #660/#689): every secret
				// shape has a write-only channel; the guidance names
				// the channel matching the schema type. The
				// property_type context key lets the provider branch
				// its destroy diagnostic without parsing the message.
				guidance := fmt.Sprintf("set properties[%q].", sp.Name)
				if attr := dscWOAttrForType(sp.PropertyType); attr != "" {
					guidance = fmt.Sprintf("set properties[%q], or %s[%q] with properties_wo_version for secret values.", sp.Name, attr, sp.Name)
				}
				return nil, NewDSCResourceError(
					DSCResourceErrorMissingProperty,
					fmt.Sprintf("DSC property %q is mandatory: %s", sp.Name, guidance),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name, "property_type": sp.PropertyType}),
				)
			}
			continue
		}
		v := props[rawName]
		if v == nil {
			if sp.Mandatory {
				return nil, NewDSCResourceError(
					DSCResourceErrorMissingProperty,
					fmt.Sprintf("DSC property %q is mandatory: set properties[%q] to a non-null value.",
						sp.Name, sp.Name),
					nil,
					extendDSCContext(ctx, map[string]string{"property": sp.Name, "property_type": sp.PropertyType}),
				)
			}
			continue
		}
		coerced, err := coerceDSCValue(sp, v, ctx)
		if err != nil {
			return nil, err
		}
		out[sp.Name] = coerced
	}
	return out, nil
}

// newDSCValueFreeError builds an invalid_value error that is provably
// free of user-supplied VALUES and marks it as such (see
// ResourceError.valueFree). ONLY call this for messages built
// exclusively from: the schema property name (sp.Name), nested KEY
// names (map keys of an embedded instance — identifiers chosen by the
// operator, never the values stored under them), fixed structural
// words, and dscTypeName output (a fixed vocabulary: null, string,
// bool, number, array, object, value). Never interpolate a value,
// a %v/%q rendering of one, or anything derived from one. The
// write-only branch preserves marked errors verbatim; every unmarked
// error keeps the generic no-echo replacement.
func newDSCValueFreeError(message string, ctx map[string]string) *DSCResourceError {
	err := NewDSCResourceError(DSCResourceErrorInvalidValue, message, nil, ctx)
	err.valueFree = true
	return err
}

// dscIsValueFreeError reports whether err carries the value-free
// marker (see newDSCValueFreeError).
func dscIsValueFreeError(err error) bool {
	var de *DSCResourceError
	return errors.As(err, &de) && de.valueFree
}

// coerceDSCValue coerces one property value to its schema type.
func coerceDSCValue(sp *DSCPropertySchema, v any, ctx map[string]string) (any, error) {
	pt := sp.PropertyType
	if dscIsArrayType(pt) {
		items, ok := v.([]any)
		if !ok {
			// Value-free: property name, schema type and the fixed
			// dscTypeName vocabulary only.
			return nil, newDSCValueFreeError(
				fmt.Sprintf("DSC property %q takes an array of %s: got %s.",
					sp.Name, dscArrayBase(pt), dscTypeName(v)),
				extendDSCContext(ctx, map[string]string{"property": sp.Name}),
			)
		}
		base := dscArrayBase(pt)
		if dscIsEmbeddedType(base) {
			// Array of embedded instances (issue #689): each element is
			// a one-level map validated exactly like a scalar embedded
			// instance.
			coerced := make([]any, 0, len(items))
			for _, item := range items {
				m, ok := item.(map[string]any)
				if !ok {
					// Value-free: property name and fixed type word only.
					return nil, newDSCValueFreeError(
						fmt.Sprintf("DSC property %q takes an array of embedded instances (objects with scalar values): got %s.",
							sp.Name, dscTypeName(item)),
						extendDSCContext(ctx, map[string]string{"property": sp.Name}),
					)
				}
				c, err := coerceDSCEmbeddedMap(m, sp, ctx)
				if err != nil {
					return nil, err
				}
				coerced = append(coerced, c)
			}
			return coerced, nil
		}
		elem := &DSCPropertySchema{Name: sp.Name, PropertyType: base, Values: sp.Values}
		coerced := make([]any, 0, len(items))
		for _, item := range items {
			c, err := coerceDSCScalar(elem, item, ctx)
			if err != nil {
				return nil, err
			}
			coerced = append(coerced, c)
		}
		return coerced, nil
	}
	if dscIsIntegerType(pt) || pt == "string" || pt == "bool" || pt == "boolean" {
		return coerceDSCScalar(sp, v, ctx)
	}
	// Embedded instance: a one-level map. Nested maps inside are rejected
	// (nested-1-level support); deeper structures must be flattened by the
	// operator.
	m, ok := v.(map[string]any)
	if !ok {
		// Value-free: property name and fixed type word only.
		return nil, newDSCValueFreeError(
			fmt.Sprintf("DSC property %q takes an embedded instance (object with scalar values): got %s.",
				sp.Name, dscTypeName(v)),
			extendDSCContext(ctx, map[string]string{"property": sp.Name}),
		)
	}
	return coerceDSCEmbeddedMap(m, sp, ctx)
}

// coerceDSCEmbeddedMap validates and copies one embedded-instance map:
// values must be scalars or arrays of scalars (one nesting level);
// null-valued entries are dropped. Nested non-empty maps and arrays of
// maps are rejected with the property path in the diagnostic (key names
// only, never values). Every rejection here is built by
// newDSCValueFreeError: the messages interpolate only sp.Name, the
// nested KEY name k and dscTypeName output (fixed type vocabulary) —
// audited site by site below, no value is ever rendered — so the
// write-only branch may preserve them verbatim (issue #689 F02).
func coerceDSCEmbeddedMap(m map[string]any, sp *DSCPropertySchema, ctx map[string]string) (map[string]any, error) {
	nested := make(map[string]any, len(m))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		nv := m[k]
		if nv == nil {
			continue
		}
		if sub, ok := nv.(map[string]any); ok && len(sub) > 0 {
			return nil, newDSCValueFreeError(
				fmt.Sprintf("DSC property %q supports one nesting level: nested object %q must hold only scalar or array values.",
					sp.Name, k),
				extendDSCContext(ctx, map[string]string{"property": sp.Name + "." + k}),
			)
		}
		if items, ok := nv.([]any); ok {
			for _, item := range items {
				if _, isMap := item.(map[string]any); isMap {
					return nil, newDSCValueFreeError(
						fmt.Sprintf("DSC property %q supports one nesting level: nested array %q must hold only scalar values.",
							sp.Name, k),
						extendDSCContext(ctx, map[string]string{"property": sp.Name + "." + k}),
					)
				}
				if !dscIsScalar(item) {
					return nil, newDSCValueFreeError(
						fmt.Sprintf("DSC property %q supports one nesting level: nested array %q must hold only scalar values, got %s.",
							sp.Name, k, dscTypeName(item)),
						extendDSCContext(ctx, map[string]string{"property": sp.Name + "." + k}),
					)
				}
			}
		} else if !dscIsScalar(nv) {
			return nil, newDSCValueFreeError(
				fmt.Sprintf("DSC property %q supports one nesting level: nested value %q must be a scalar or an array, got %s.",
					sp.Name, k, dscTypeName(nv)),
				extendDSCContext(ctx, map[string]string{"property": sp.Name + "." + k}),
			)
		}
		nested[k] = nv
	}
	return nested, nil
}

// coerceDSCScalar coerces one scalar value to a string, bool or integer
// schema type and enforces the ValueMap allow-list.
func coerceDSCScalar(sp *DSCPropertySchema, v any, ctx map[string]string) (any, error) {
	pt := sp.PropertyType
	var coerced any
	switch {
	case pt == "string":
		s, ok := v.(string)
		if !ok {
			return nil, dscInvalidValue(sp, "a string", v, ctx)
		}
		coerced = s
	case pt == "bool" || pt == "boolean":
		b, ok := v.(bool)
		if !ok {
			return nil, dscInvalidValue(sp, "a boolean", v, ctx)
		}
		coerced = b
	case dscIsIntegerType(pt):
		n, ok := dscToInt64(v)
		if !ok || n < dscIntMin(pt) || n > dscIntMax(pt) {
			return nil, dscInvalidValue(sp, fmt.Sprintf("an integer in [%d, %d]", dscIntMin(pt), dscIntMax(pt)), v, ctx)
		}
		coerced = n
	default:
		return nil, NewDSCResourceError(
			DSCResourceErrorUnknown,
			fmt.Sprintf("DSC property %q has an unrecognised schema type %q: cannot coerce the value.",
				sp.Name, sp.PropertyType),
			nil,
			extendDSCContext(ctx, map[string]string{"property": sp.Name}),
		)
	}
	if len(sp.Values) > 0 {
		s := fmt.Sprintf("%v", coerced)
		matched := false
		canonical := ""
		for _, allowed := range sp.Values {
			if strings.EqualFold(s, allowed) {
				matched = true
				canonical = allowed
				break
			}
		}
		if !matched {
			return nil, NewDSCResourceError(
				DSCResourceErrorInvalidValue,
				fmt.Sprintf("DSC property %q value %q is not in the ValueMap (%s).",
					sp.Name, s, strings.Join(sp.Values, ", ")),
				nil,
				extendDSCContext(ctx, map[string]string{"property": sp.Name}),
			)
		}
		// Canonicalise string values to the schema Values entry so
		// case variants ("Present" vs "present") hash to the same
		// Terraform ID. Non-string scalars keep their typed value.
		if pt == "string" {
			return canonical, nil
		}
	}
	return coerced, nil
}

// dscInvalidValue builds an invalid_value error for a scalar coercion
// failure. The offending value itself is never echoed (it may be long, and
// only its type is diagnostic).
func dscInvalidValue(sp *DSCPropertySchema, want string, v any, ctx map[string]string) *DSCResourceError {
	return NewDSCResourceError(
		DSCResourceErrorInvalidValue,
		fmt.Sprintf("DSC property %q takes %s: got %s.", sp.Name, want, dscTypeName(v)),
		nil,
		extendDSCContext(ctx, map[string]string{"property": sp.Name}),
	)
}

// dscTypeName names the Go-dynamic type of a property value for diagnostics.
func dscTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "bool"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return "number"
	case float32, float64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "value"
	}
}

// extendDSCContext returns a copy of ctx with extra entries overlaid. The
// caller's map is never mutated.
func extendDSCContext(ctx map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(ctx)+len(extra))
	for k, v := range ctx {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Terraform ID hash
// ---------------------------------------------------------------------------

// DSCKeyProperties selects the properties feeding the Terraform ID hash:
// the Key-marked properties present in props, else the mandatory properties
// present in props, else every supplied property. Matching is
// case-insensitive; returned keys use the schema canonical casing when
// known. Credential values never feed the ID, and neither do write-only
// secret values (woNames — the union of the properties_wo and
// properties_wo_list names, issues #567/#660): those properties are
// excluded from key selection entirely, exactly like PSCredential
// properties, so rotating a secret never changes the ID. Accepted
// consequence (credential precedent): a write-only property that is the
// resource's sole Key property contributes nothing to the hash, so two
// instances differing only there collide on ID — secret values must never
// hash into the ID/state, so properties_wo must not be used as the sole
// identity key (documented in the properties_wo schema description).
func DSCKeyProperties(schema *DSCResourceSchema, props map[string]any, woNames []string) map[string]any {
	lowered := make(map[string]string, len(props))
	for name := range props {
		lowered[strings.ToLower(name)] = name
	}
	woSet := make(map[string]bool, len(woNames))
	for _, n := range woNames {
		woSet[strings.ToLower(n)] = true
	}
	collect := func(names []string) map[string]any {
		out := make(map[string]any, len(names))
		for _, n := range names {
			if raw, ok := lowered[strings.ToLower(n)]; ok {
				if props[raw] != nil {
					out[n] = props[raw]
				}
			}
		}
		return out
	}
	var keys, mandatory []string
	for i := range schema.Properties {
		sp := &schema.Properties[i]
		if sp.IsCredential() || woSet[strings.ToLower(sp.Name)] {
			continue
		}
		if sp.IsKey {
			keys = append(keys, sp.Name)
		}
		if sp.Mandatory {
			mandatory = append(mandatory, sp.Name)
		}
	}
	if out := collect(keys); len(keys) > 0 && len(out) > 0 {
		return out
	}
	if out := collect(mandatory); len(mandatory) > 0 && len(out) > 0 {
		return out
	}
	// Fall back to every supplied property, sorted for determinism.
	names := make([]string, 0, len(props))
	for name, v := range props {
		if v == nil {
			continue
		}
		if woSet[strings.ToLower(name)] {
			continue
		}
		if sp := schema.Property(name); sp != nil && sp.IsCredential() {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]any, len(names))
	for _, n := range names {
		out[n] = props[n]
	}
	return out
}

// BuildDSCResourceID returns the Terraform ID
// "<module>|<resource>|<sha256 hex of the canonical key-properties JSON>".
// encoding/json marshals maps with sorted keys at every level, so the hash
// is deterministic for equal key sets.
func BuildDSCResourceID(module, resource string, keyProps map[string]any) string {
	canon, err := json.Marshal(keyProps)
	if err != nil {
		canon = []byte("{}")
	}
	sum := sha256.Sum256(canon)
	return module + "|" + resource + "|" + hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Stdin composition
// ---------------------------------------------------------------------------

// ComposeDSCStdin builds the two-line stdin payload for the invoke script:
// the coerced properties JSON document, then the credentials JSON document
// ({property: {username, password}}). Usernames and passwords must not
// contain carriage return or line feed characters: the script consumes each
// line with ReadLine(), so anything from the first line break on would be
// silently truncated. An empty propertiesJSON becomes "{}".
func ComposeDSCStdin(propertiesJSON string, creds map[string]DSCredential) (string, error) {
	if strings.TrimSpace(propertiesJSON) == "" {
		propertiesJSON = "{}"
	}
	credDoc := make(map[string]map[string]string, len(creds))
	names := make([]string, 0, len(creds))
	for name := range creds {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := creds[name]
		if strings.ContainsAny(c.Username, "\r\n") {
			return "", NewDSCResourceError(
				DSCResourceErrorInvalidValue,
				fmt.Sprintf("credential_properties_wo[%q].username must not contain carriage return or line feed characters: secrets are read with ReadLine().",
					name),
				nil,
				map[string]string{"property": name},
			)
		}
		if strings.ContainsAny(c.Password, "\r\n") {
			return "", NewDSCResourceError(
				DSCResourceErrorInvalidValue,
				fmt.Sprintf("credential_properties_wo[%q].password must not contain carriage return or line feed characters: secrets are read with ReadLine().",
					name),
				nil,
				map[string]string{"property": name},
			)
		}
		if c.Username == "" {
			return "", NewDSCResourceError(
				DSCResourceErrorInvalidValue,
				fmt.Sprintf("credential_properties_wo[%q].username must not be empty.", name),
				nil,
				map[string]string{"property": name},
			)
		}
		credDoc[name] = map[string]string{"username": c.Username, "password": c.Password}
	}
	credJSON, err := json.Marshal(credDoc)
	if err != nil {
		return "", NewDSCResourceError(
			DSCResourceErrorUnknown,
			"failed to encode the DSC credentials document",
			err,
			nil,
		)
	}
	return propertiesJSON + "\n" + string(credJSON) + "\n", nil
}

// ---------------------------------------------------------------------------
// Get redaction
// ---------------------------------------------------------------------------

// True-secret (PSCredential/write-only) values are fully dropped from
// current_state_json, heuristic-only hits are placeholder-redacted
// (issue #638, see dscRedactedPlaceholder), and null-valued keys are
// dropped, so secret values never reach Terraform state.

// isDSCCredentialLike reports whether a nested Get-output object looks like
// a serialised PSCredential ({UserName, Password} in any casing).
func isDSCCredentialLike(m map[string]any) bool {
	var hasUser, hasPass bool
	for k := range m {
		lk := strings.ToLower(k)
		if lk == "username" {
			hasUser = true
		}
		if lk == "password" {
			hasPass = true
		}
	}
	return hasUser && hasPass
}

// DSCSecretLikeName reports whether a DSC property name contains a
// secret-sounding substring (DSCSecretNameSubstrings — issues #567/#660).
// This is the single shared matcher: it lower-cases the name and strips
// underscores before the substring test, so spellings such as "ApiKey",
// "api_key" and "API_Key" all match. The provider's plan-time warning
// validator calls this helper instead of reimplementing the loop, keeping
// the plan warning and the heuristic redaction in lockstep.
func DSCSecretLikeName(name string) bool {
	normalised := strings.ReplaceAll(strings.ToLower(name), "_", "")
	for _, sub := range DSCSecretNameSubstrings {
		if strings.Contains(normalised, sub) {
			return true
		}
	}
	return false
}

// DSCSecretPathsInValue returns the sorted, de-duplicated dotted paths
// of every secret-sounding key (DSCSecretLikeName) found at any depth of
// a decoded DSC properties document: top-level property names, keys
// inside embedded-instance maps, and keys inside maps nested in arrays
// (issue #689). Keys with nil values are skipped (coercion drops them).
// Only key paths are returned — never values — so callers may surface
// the result in diagnostics. The destroy path refuses any document with
// non-empty paths (there is no write-only destroy channel); the
// provider's plan validators warn (properties) or refuse
// (destroy_properties) from the same scan.
func DSCSecretPathsInValue(v any) []string {
	found := make(map[string]bool)
	dscSecretPathsWalk(v, "", found)
	if len(found) == 0 {
		return nil
	}
	paths := make([]string, 0, len(found))
	for path := range found {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// dscSecretPathsWalk is the recursive worker for DSCSecretPathsInValue.
func dscSecretPathsWalk(v any, prefix string, found map[string]bool) {
	switch node := v.(type) {
	case map[string]any:
		for k, nv := range node {
			if nv == nil {
				continue
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			if DSCSecretLikeName(k) {
				found[path] = true
			}
			dscSecretPathsWalk(nv, path, found)
		}
	case []any:
		for _, e := range node {
			dscSecretPathsWalk(e, prefix, found)
		}
	}
}

// dscRedactedPlaceholder returns the deterministic, non-reversible
// placeholder that replaces a heuristic-redacted value (issue #638):
// `<redacted:sha256:<hex>>`, the SHA-256 of the value's canonical JSON
// encoding (encoding/json sorts map keys, so equal documents hash
// identically). The hash input is the value alone — the property name is
// deliberately not mixed in, so identical values hash identically across
// properties; the placeholder therefore reveals equality of values, never
// the value itself (for a high-entropy value). The same value always
// yields the same placeholder and a different value a different one, so a
// changed host value changes current_state_json (drift signal) without
// leaking the value. There is no pre-existing `<redacted...>` format in
// this repository, so this format is defined here. Values that fail JSON
// marshalling (impossible for decoded Get output, defensive only) fall
// back to their %v rendering as the hash input — the placeholder still
// never contains the value.
func dscRedactedPlaceholder(v any) string {
	canon, err := json.Marshal(v)
	if err != nil {
		canon = []byte(fmt.Sprintf("%v", v))
	}
	sum := sha256.Sum256(canon)
	return "<redacted:sha256:" + hex.EncodeToString(sum[:]) + ">"
}

// redactDSCValue recursively redacts a Get-output value: credential-like
// maps are dropped (reported as not kept), map entries whose key is in
// dropNames (lower-cased write-only secret names, issue #567) are dropped
// fully — no placeholder (true-secret contract, issue #638) — at every
// level, map entries whose key is secret-sounding by the name-only
// heuristic alone (nested entries carry no schema type, so the heuristic
// applies to them regardless of JSON type) are replaced by a
// dscRedactedPlaceholder of the entry value at every level, except that a
// credential-like map value is dropped fully even under a secret-sounding
// key, null map values are omitted at every level, null array elements
// are skipped, and nested maps and arrays are walked to any depth. A
// write-only or PSCredential parent never reaches this function (see
// RedactDSCState), so entries nested under such a parent are fully
// deleted along with the parent.
func redactDSCValue(v any, dropNames map[string]bool) (any, bool) {
	if v == nil {
		return nil, false
	}
	if m, ok := v.(map[string]any); ok {
		if isDSCCredentialLike(m) {
			return nil, false
		}
		out := make(map[string]any, len(m))
		for k, nv := range m {
			if nv == nil {
				continue
			}
			if dropNames[strings.ToLower(k)] {
				// Exact write-only name (true secret): fully dropped,
				// no placeholder/hash (issue #638 contract).
				continue
			}
			if DSCSecretLikeName(k) {
				// Heuristic-only hit: placeholder-redact any JSON type
				// so value changes still surface as drift, except a
				// credential-like map, which stays fully dropped.
				if m, ok := nv.(map[string]any); ok && isDSCCredentialLike(m) {
					continue
				}
				out[k] = dscRedactedPlaceholder(nv)
				continue
			}
			if rv, ok := redactDSCValue(nv, dropNames); ok {
				out[k] = rv
			}
		}
		return out, true
	}
	if arr, ok := v.([]any); ok {
		out := make([]any, 0, len(arr))
		for _, e := range arr {
			if e == nil {
				continue
			}
			if rv, ok := redactDSCValue(e, dropNames); ok {
				out = append(out, rv)
			}
		}
		return out, true
	}
	return v, true
}

// RedactDSCState returns a copy of the Invoke-DscResource -Method Get output
// safe to persist. Three rules (issues #567/#689/#638): (1) true secrets —
// PSCredential-typed values (including nested credential-like maps) —
// are fully dropped, with no value and no placeholder/hash; (2) true
// secrets — write-only secret values of any shape named in woNames
// (case-insensitive exact key match, top level and inside nested
// embedded maps alike) — are fully dropped the same way, and a
// write-only/PSCredential parent is never recursed into, so everything
// nested under it is fully deleted at every depth; (3) heuristic, always
// on: a property whose name is secret-sounding (DSCSecretLikeName) but
// which is neither write-only nor PSCredential-typed is placeholder-
// redacted (dscRedactedPlaceholder) instead of deleted when it is a
// top-level exact-string property or a nested entry of any JSON type, so
// a changed host value changes current_state_json (drift signal) without
// leaking the value — this covers plain-configured values, the
// windows_dsc_resource data source (which carries no write-only names),
// and refreshes before any post-#567 apply recorded names. Top-level
// secret-sounding properties of every other schema type (string[], bool,
// integer, integer[]/bool[], embedded instances and arrays thereof)
// remain fully dropped per issue #689, so a plain integer or embedded
// secret can never persist through Get output at that level; nested
// embedded entries carry no schema type, so there the name-only
// heuristic placeholder-redacts at every depth (credential-like maps
// excepted, rule 1). Null-valued keys are omitted. Keys keep the schema
// canonical casing when known, otherwise the host casing.
func RedactDSCState(schema *DSCResourceSchema, state map[string]any, woNames []string) map[string]any {
	dropNames := make(map[string]bool, len(woNames))
	for _, n := range woNames {
		dropNames[strings.ToLower(n)] = true
	}
	out := make(map[string]any, len(state))
	for k, v := range state {
		if v == nil {
			continue
		}
		sp := schema.Property(k)
		if sp == nil {
			// Drop anything the schema does not declare: Invoke-DscResource
			// serialises the live CimInstance with envelope metadata
			// (CimClass, CimInstanceProperties, CimSystemProperties with
			// ServerName, ConfigurationName, ...). Keeping it would persist
			// host-specific noise in current_state_json and churn the
			// state on every read.
			continue
		}
		if sp.IsCredential() {
			continue
		}
		if dropNames[strings.ToLower(sp.Name)] {
			// Write-only string secret (issue #567): never persist the
			// value the host echoes back in Get output.
			continue
		}
		if DSCSecretLikeName(sp.Name) {
			// Always-on heuristic (issues #567/#660/#689/#638): this
			// property is neither PSCredential-typed nor named
			// write-only (both handled above, fully dropped with no
			// placeholder). A top-level exact-string property is
			// placeholder-redacted so a changed value still surfaces
			// in current_state_json; every other schema type stays
			// fully dropped per issue #689 (data source path,
			// plain-configured secrets, pre-first-apply refreshes).
			if sp.PropertyType == "string" {
				out[sp.Name] = dscRedactedPlaceholder(v)
			}
			continue
		}
		name := sp.Name
		if m, ok := v.(map[string]any); ok {
			if rv, keep := redactDSCValue(m, dropNames); keep {
				if rm, ok := rv.(map[string]any); ok {
					out[name] = rm
				} else {
					out[name] = rv
				}
			}
			continue
		}
		if arr, ok := v.([]any); ok {
			if rv, keep := redactDSCValue(arr, dropNames); keep {
				out[name] = rv
			}
			continue
		}
		out[name] = v
	}
	return out
}
