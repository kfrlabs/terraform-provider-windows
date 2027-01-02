package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// allowedSubcategories is the small, fixed Registry taxonomy (#767). The
// mapping itself lives in templates/resources.md.tmpl and
// templates/data-sources.md.tmpl; this test only guards the generated
// result so a new page cannot silently ship with an empty or improvised
// subcategory.
var allowedSubcategories = map[string]bool{
	"Active Directory": true,
	"IIS":              true,
	"Storage":          true,
	"Networking":       true,
	"Security":         true,
	"System":           true,
}

var subcategoryLine = regexp.MustCompile(`^subcategory:\s*"(.*)"\s*$`)

// readSubcategories returns the frontmatter subcategory of every Markdown
// page directly under dir, keyed by page name without extension.
func readSubcategories(t *testing.T, dir string) map[string]string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	subs := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".md")
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}

		found := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if m := subcategoryLine.FindStringSubmatch(line); m != nil {
				found = m[1]
				break
			}
		}
		switch {
		case found == "":
			t.Errorf("%s/%s: missing or empty subcategory (map the name to a category in templates/resources.md.tmpl and templates/data-sources.md.tmpl, then run make docs)", dir, entry.Name())
		case !allowedSubcategories[found]:
			t.Errorf("%s/%s: subcategory %q is not in the allowed taxonomy %v", dir, entry.Name(), found, allowedSubcategoryNames())
		}
		subs[name] = found
	}
	if len(subs) == 0 {
		t.Fatalf("%s: no documentation pages found", dir)
	}
	return subs
}

func allowedSubcategoryNames() []string {
	names := make([]string, 0, len(allowedSubcategories))
	for name := range allowedSubcategories {
		names = append(names, name)
	}
	return names
}

// TestDocsSubcategories guards #767: every generated resource and data
// source page carries a non-empty subcategory from the fixed taxonomy,
// and a resource and its twin data source always share the same one.
func TestDocsSubcategories(t *testing.T) {
	resources := readSubcategories(t, filepath.Join("docs", "resources"))
	dataSources := readSubcategories(t, filepath.Join("docs", "data-sources"))

	for name, sub := range resources {
		twin, ok := dataSources[name]
		if !ok {
			continue // no twin data source for this resource
		}
		if twin != sub {
			t.Errorf("%s: resource subcategory %q differs from its data source twin %q", name, sub, twin)
		}
	}
}
