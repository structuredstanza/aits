package yamlutil

import (
	"reflect"
	"testing"
)

func TestYAMLUtilHelpers(t *testing.T) {
	if got := CountLeadingSpaces("\t  foo"); got != 4 {
		t.Fatalf("CountLeadingSpaces = %d, want 4", got)
	}
	if got := StripYAMLComment(`key: "a # b" # trailing`); got != `key: "a # b" ` {
		t.Fatalf("StripYAMLComment = %q", got)
	}
	if k, v, ok := SplitYAMLKV(`url: "https://acme.local:8443"`); !ok || k != "url" || v != `"https://acme.local:8443"` {
		t.Fatalf("SplitYAMLKV = (%q, %q, %v)", k, v, ok)
	}
	if got := UnquoteYAML(`'it''s ok'`); got != "it's ok" {
		t.Fatalf("UnquoteYAML = %q", got)
	}
	items, err := ParseInlineList(`[80, "443", 'a,b']`)
	if err != nil || !reflect.DeepEqual(items, []string{"80", "443", "a,b"}) {
		t.Fatalf("ParseInlineList = (%v, %v)", items, err)
	}
	if b, err := ParseBool("yes"); err != nil || !b {
		t.Fatalf("ParseBool(yes) = (%v, %v)", b, err)
	}
	if _, err := ParseBool("maybe"); err == nil {
		t.Fatal("expected error for invalid bool")
	}
}
