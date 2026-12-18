package cascadia

import (
	"testing"

	"github.com/PhilAnderson1/MilterGuard/internal/fork/xnethtml"
)

func TestAttributeSelectorCompatibility(t *testing.T) {
	tests := []struct {
		selector, key, value, namespace string
		want                            bool
	}{
		{`[x^=""]`, "x", "text", "", false},
		{`[x$=""]`, "x", "text", "", false},
		{`[x*=""]`, "x", "text", "", false},
		{`[x~=""]`, "x", " text", "", false},
		{`[x=""]`, "x", "", "", true},
		{`[x^=" "]`, "x", "  ", "", true},
		{`[x$=" "]`, "x", "  ", "", true},
		{`[x*=" "]`, "x", "  ", "", true},
		{`[align="center"]`, "align", "CENTER", "", true},
		{`[align="center" s]`, "align", "CENTER", "", false},
		{`[align="center" S]`, "align", "center", "", true},
		{`[align="center"]`, "align", "CENTER", "svg", false},
		{`[align="center" i]`, "align", "CENTER", "svg", true},
		{`[type*="aAb"]`, "type", "AAAb", "", true},
		{`[type*="aAb"]`, "type", "AAAb", "svg", false},
		{`[type*="aAb"]`, "type", "xaAb", "svg", true},
		{`[type*="aAb" s]`, "type", "AAAb", "", false},
		{`[data-value="abc"]`, "data-value", "ABC", "", false},
		{`[type="é" i]`, "type", "É", "", false},
		{`[x="\0 a"]`, "x", "\ufffda", "", true},
		{`[x="\000000"]`, "x", "\ufffd", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.selector+"/"+tt.namespace+"/"+tt.value, func(t *testing.T) {
			selector, err := ParseCSSGroupWithMemory(tt.selector, nil)
			if err != nil {
				t.Fatal(err)
			}
			n := &html.Node{Type: html.ElementNode, Namespace: tt.namespace, Attr: []html.Attribute{{Key: tt.key, Val: tt.value}}}
			if got := MatchWithStop(selector, n, func() {}); got != tt.want {
				t.Errorf("match = %t, want %t", got, tt.want)
			}
		})
	}
}
