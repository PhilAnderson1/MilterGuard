package attachment

import (
	"strings"
	"testing"
)

func TestRejectOLEObjects(t *testing.T) {
	object := `{\rtf1{\object\objemb{\*\objdata 01}}}`
	rels := func(kind, target string) string {
		return `<Relationships><Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/` + kind + `" Target="` + target + `"/></Relationships>`
	}
	packageWith := func(relationship, content string) []byte {
		return excelTestZIP(t, map[string]string{
			"word/document.xml": "", "word/_rels/document.xml.rels": relationship, "word/import.bin": content,
		})
	}
	for _, tc := range []struct {
		name     string
		data     []byte
		want     string
		disabled bool
	}{
		{name: "standalone RTF", data: []byte(object), want: "RTF OLE object"},
		{name: "escaped literal", data: []byte(`{\rtf1{\\object}}`)},
		{name: "binary literal", data: []byte(`{\rtf1\bin9 {\object}}`)},
		{name: "Word relationship", data: packageWith(rels("oleObject", "import.bin"), ""), want: "Office OLE object"},
		{name: "plain RTF import", data: packageWith(rels("aFChunk", "import.bin"), `{\rtf1 hello}`)},
		{name: "renamed large RTF import", data: packageWith(rels("aFChunk", "import.bin"), object+strings.Repeat(" ", 2<<20)), want: "RTF OLE object"},
		{name: "disabled", data: packageWith(rels("aFChunk", "import.bin"), object), disabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testScanner()
			s.options.InspectArchives = false
			s.options.RejectOLEObjects = !tc.disabled
			finding, err := s.Scan("application/octet-stream", "", `attachment; filename="renamed.dat"`, tc.data)
			if err != nil || tc.want == "" && finding != nil || tc.want != "" && (finding == nil || finding.Detection != tc.want) {
				t.Fatalf("finding = %#v, error = %v, want %q", finding, err, tc.want)
			}
		})
	}
}
