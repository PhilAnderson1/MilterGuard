package attachment

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func excelTestZIP(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for name, content := range parts {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func excelTestOLE(workbook, project bool) []byte {
	name := "UnrelatedStream"
	if workbook {
		name = "Workbook"
	}
	return testOfficeOLE(name, "_VBA_PROJECT_CUR", project)
}

func testOfficeOLE(name, projectStorage string, project bool) []byte {
	data := make([]byte, 2048)
	u16, u32 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32
	copy(data, oleSignature)
	u16(data[26:], 3)
	u16(data[28:], 0xfffe)
	u16(data[30:], 9)
	u16(data[32:], 6)
	u32(data[44:], 1)
	u32(data[48:], 1)
	u32(data[68:], oleEnd)
	for i := 76; i < 1024; i += 4 {
		u32(data[i:], oleFree)
	}
	u32(data[76:], 0)
	u32(data[512:], 0xfffffffd)
	u32(data[516:], 2)
	u32(data[520:], oleEnd)
	entry := func(id int, name string, kind byte, right, child uint32) {
		b := data[1024+id*128:]
		for i, ch := range name {
			u16(b[i*2:], uint16(ch))
		}
		u16(b[64:], uint16(len(name)*2+2))
		b[66] = kind
		u32(b[68:], oleFree)
		u32(b[72:], right)
		u32(b[76:], child)
	}
	entry(0, "Root Entry", 5, oleFree, 1)
	entry(1, name, 2, oleFree, oleFree)
	if project {
		entry(1, name, 2, 2, oleFree)
		entry(2, projectStorage, 1, oleFree, 3)
		entry(3, "VBA", 1, oleFree, 4)
		entry(4, "dir", 2, 5, oleFree)
		entry(5, "_VBA_PROJECT", 2, oleFree, oleFree)
	}
	return data
}

func TestExcelVBAInspection(t *testing.T) {
	legacy := excelTestOLE(true, true)
	modern := excelTestZIP(t, map[string]string{"xl/workbook.bin": "", "xl/vbaProject.bin": ""})
	linked := excelTestZIP(t, map[string]string{
		"xl/workbook.xml": "", "custom/project.bin": "",
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="../custom/project.bin"/></Relationships>`,
	})
	cycle := excelTestOLE(true, false)
	binary.LittleEndian.PutUint32(cycle[520:], 1)
	for _, tc := range []struct {
		name                                     string
		data                                     []byte
		detection, scanError, archives, disabled bool
	}{
		{name: "legacy blank VBA", data: legacy, detection: true},
		{name: "clean legacy", data: excelTestOLE(true, false)},
		{name: "unrelated OLE VBA streams", data: excelTestOLE(false, true)},
		{name: "binary workbook", data: modern, detection: true},
		{name: "linked VBA part", data: linked, detection: true},
		{name: "clean modern", data: excelTestZIP(t, map[string]string{"xl/workbook.xml": ""})},
		{name: "ordinary ZIP", data: excelTestZIP(t, map[string]string{"test.txt": ""})},
		{name: "OLE sector cycle", data: cycle, scanError: true},
		{name: "nested workbook", data: excelTestZIP(t, map[string]string{"inner.dat": string(legacy)}), archives: true, detection: true},
		{name: "disabled legacy", data: legacy, disabled: true},
		{name: "disabled modern", data: modern, disabled: true, archives: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testScanner()
			s.options.DetectOfficeVBA = !tc.disabled
			s.options.InspectArchives = tc.archives
			finding, err := s.Scan("application/octet-stream", "", `attachment; filename="renamed.dat"`, tc.data)
			var scanErr *ScanError
			if (finding != nil) != tc.detection || errors.As(err, &scanErr) != tc.scanError || err != nil && !tc.scanError {
				t.Fatalf("finding = %#v, error = %v", finding, err)
			}
			if finding != nil && finding.Detection != "Excel VBA project" {
				t.Fatalf("unexpected finding %#v", finding)
			}
		})
	}
}
