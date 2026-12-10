package attachment

import (
	"encoding/binary"
	"testing"
)

func TestOfficeVBAFormats(t *testing.T) {
	word := func(project bool) []byte { return testOfficeOLE("WordDocument", "Macros", project) }
	for _, tc := range []struct {
		name, want string
		data       []byte
	}{
		{"legacy Word", "Word VBA project", word(true)},
		{"clean legacy Word", "", word(false)},
		{"legacy PowerPoint", "PowerPoint VBA project", powerpointTestOLE(true)},
		{"clean legacy PowerPoint", "", powerpointTestOLE(false)},
		{"Word ZIP", "Word VBA project", excelTestZIP(t, map[string]string{"word/document.xml": "", "word/vbaProject.bin": ""})},
		{"PowerPoint ZIP", "PowerPoint VBA project", excelTestZIP(t, map[string]string{
			"ppt/presentation.xml": "", "ppt/macros/project.bin": "",
			"ppt/_rels/presentation.xml.rels": `<Relationships><Relationship Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="macros/project.bin"/></Relationships>`,
		})},
		{"clean PowerPoint ZIP", "", excelTestZIP(t, map[string]string{"ppt/presentation.xml": ""})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testScanner()
			s.options.InspectArchives = false
			s.options.DetectOfficeVBA = true
			finding, err := s.Scan("application/octet-stream", "", `attachment; filename="renamed.dat"`, tc.data)
			if err != nil || tc.want == "" && finding != nil || tc.want != "" && (finding == nil || finding.Detection != tc.want) {
				t.Fatalf("finding %v, error %v, want %q", finding, err, tc.want)
			}
		})
	}
}

func powerpointTestOLE(macros bool) []byte {
	data := append(testOfficeOLE("PowerPoint Document", "", false), make([]byte, 4096)...)
	u16, u32 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32
	for i := 3; i < 10; i++ {
		u32(data[512+i*4:], uint32(i+1))
	}
	u32(data[512+10*4:], oleEnd)
	u32(data[1024+128+116:], 3)
	u32(data[1024+128+120:], 4096)
	stream := data[2048:]
	record := func(offset int, kind, version uint16, length uint32) {
		u16(stream[offset:], version)
		u16(stream[offset+2:], kind)
		u32(stream[offset+4:], length)
	}
	record(0, 0x03e8, 15, 36)
	record(8, 0x07d0, 15, 28)
	record(16, 0x03ff, 15, 20)
	record(24, 0x0400, 2, 12)
	if macros {
		u32(stream[32:], 1) // persist ID
		u32(stream[36:], 1) // fHasMacros
	}
	u32(stream[40:], 2)
	record(44, 0x1011, 0, 4096-44-8)
	return data
}
