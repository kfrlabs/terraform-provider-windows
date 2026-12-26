// Package provider — schema-wide timeouts coverage guard (#568).
//
// Every resource and data source must expose a `timeouts {}` block,
// and every nested per-operation attribute of every timeouts block
// must carry timeoutDurationValidator so non-positive
// durations ("0s", "-5m") are rejected at plan time instead of
// expiring misleadingly at apply. New resources/data sources built
// through timeoutsAttribute/dsTimeoutsAttribute satisfy this by
// construction; this test catches any regression to a bare
// framework-timeouts attribute (or a missing block) at unit-test time.
package provider

import (
	"context"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// assertTimeoutsValidators inspects a timeouts attribute through
// reflection: resource and data-source schemas use distinct
// SingleNestedAttribute/StringAttribute types
// (resource/schema vs datasource/schema), so a direct type assertion
// cannot cover both loops.
func assertTimeoutsValidators(t *testing.T, typeName string, attr schema.Attribute) {
	t.Helper()
	nestedType := reflect.TypeOf(attr)
	if nestedType == nil || nestedType.Kind() != reflect.Struct || nestedType.Name() != "SingleNestedAttribute" {
		t.Errorf("%s: timeouts attribute is %T, want a SingleNestedAttribute", typeName, attr)
		return
	}
	attrsField := reflect.ValueOf(attr).FieldByName("Attributes")
	if !attrsField.IsValid() || attrsField.Kind() != reflect.Map || attrsField.Len() == 0 {
		t.Errorf("%s: timeouts block declares no operations", typeName)
		return
	}
	wantValidator := reflect.TypeOf(timeoutDurationValidator{})
	iter := attrsField.MapRange()
	for iter.Next() {
		op := iter.Key().String()
		sub := iter.Value()
		// Unwrap the schema.Attribute interface value.
		for sub.Kind() == reflect.Interface {
			sub = sub.Elem()
		}
		if !sub.IsValid() || sub.Kind() != reflect.Struct || sub.Type().Name() != "StringAttribute" {
			t.Errorf("%s: timeouts.%s is %T, want a StringAttribute", typeName, op, iter.Value().Interface())
			continue
		}
		validators := sub.FieldByName("Validators")
		found := false
		if validators.IsValid() {
			for i := 0; i < validators.Len(); i++ {
				if reflect.TypeOf(validators.Index(i).Interface()) == wantValidator {
					found = true
					break
				}
			}
		}
		if !found {
			t.Errorf("%s: timeouts.%s must carry timeoutDurationValidator (build the block via timeoutsAttribute/dsTimeoutsAttribute)", typeName, op)
		}
	}
}

func TestTimeoutsValidatorCoverage(t *testing.T) {
	ctx := context.Background()
	p := &windowsProvider{}

	for _, factory := range p.Resources(ctx) {
		r := factory()
		mresp := &resource.MetadataResponse{}
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "windows"}, mresp)
		sresp := &resource.SchemaResponse{}
		r.Schema(ctx, resource.SchemaRequest{}, sresp)
		if sresp.Diagnostics.HasError() {
			t.Fatalf("%s: schema diagnostics: %v", mresp.TypeName, sresp.Diagnostics)
		}
		attr, ok := sresp.Schema.Attributes["timeouts"]
		if !ok {
			t.Errorf("%s: resource must expose a timeouts block (#568)", mresp.TypeName)
			continue
		}
		assertTimeoutsValidators(t, mresp.TypeName, attr)
	}

	for _, factory := range p.DataSources(ctx) {
		d := factory()
		mresp := &datasource.MetadataResponse{}
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "windows"}, mresp)
		sresp := &datasource.SchemaResponse{}
		d.Schema(ctx, datasource.SchemaRequest{}, sresp)
		if sresp.Diagnostics.HasError() {
			t.Fatalf("%s: schema diagnostics: %v", mresp.TypeName, sresp.Diagnostics)
		}
		attr, ok := sresp.Schema.Attributes["timeouts"]
		if !ok {
			// All registered data sources expose a timeouts block
			// today (#568 review); a missing block is a regression of
			// the language_pack omission class, not an option.
			t.Errorf("%s: data source must expose a timeouts block (#568)", mresp.TypeName)
			continue
		}
		assertTimeoutsValidators(t, mresp.TypeName, attr)
	}
}
