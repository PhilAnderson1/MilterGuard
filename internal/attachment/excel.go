package attachment

import (
	"archive/zip"
	"encoding/xml"
	"errors"
	"path"
	"strings"
)

func excelZIPName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".xlam":
		return true
	}
	return false
}

func (s *Scanner) inspectExcelZIP(location, filename string, reader *zip.Reader, state *scanState) (*Finding, error) {
	files := make(map[string]*zip.File)
	duplicate := false
	for _, entry := range reader.File {
		if err := state.check(location); err != nil {
			return nil, err
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name)
		if files[name] != nil {
			duplicate = true
		}
		files[name] = entry
	}
	workbook := "xl/workbook.xml"
	if files[workbook] == nil {
		workbook = "xl/workbook.bin"
	}
	if files[workbook] == nil {
		if excelZIPName(filename) || files["xl/vbaproject.bin"] != nil {
			return nil, &ScanError{Path: location, Err: errors.New("Excel workbook part missing or unsupported")}
		}
		return nil, nil
	}
	if duplicate || files["xl/workbook.xml"] != nil && files["xl/workbook.bin"] != nil {
		return nil, &ScanError{Path: location, Err: errors.New("ambiguous Excel package parts")}
	}
	if files[workbook].Flags&1 != 0 {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Excel workbook")}
	}
	project := files["xl/vbaproject.bin"]
	if rels := files["xl/_rels/"+path.Base(workbook)+".rels"]; rels != nil {
		var relationships struct {
			XMLName xml.Name `xml:"Relationships"`
			Items   []struct {
				Type   string `xml:"Type,attr"`
				Target string `xml:"Target,attr"`
				Mode   string `xml:"TargetMode,attr"`
			} `xml:"Relationship"`
		}
		if rels.Flags&1 != 0 {
			return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Excel relationships")}
		}
		if rels.UncompressedSize64 > 1<<20 {
			return nil, &ScanError{Path: location, Err: errors.New("Excel relationships exceed size limit")}
		}
		if err := s.checkArchiveFileSize(rels.UncompressedSize64, state); err != nil {
			return nil, &ScanError{Path: location, Err: err}
		}
		stream, err := rels.Open()
		if err != nil {
			return nil, &ScanError{Path: location, Err: err}
		}
		data, err := s.readArchiveEntry(stream, state)
		_ = stream.Close()
		if err == nil {
			err = xml.Unmarshal(data, &relationships)
		}
		if err != nil {
			return nil, &ScanError{Path: location, Err: err}
		}
		for _, rel := range relationships.Items {
			if rel.Type != "http://schemas.microsoft.com/office/2006/relationships/vbaProject" {
				continue
			}
			target := path.Join("xl", rel.Target)
			if strings.HasPrefix(rel.Target, "/") {
				target = path.Clean(strings.TrimPrefix(rel.Target, "/"))
			}
			entry := files[strings.ToLower(target)]
			if rel.Mode != "" && rel.Mode != "Internal" || entry == nil || project != nil && project != entry {
				return nil, &ScanError{Path: location, Err: errors.New("invalid Excel VBA project relationship")}
			}
			project = entry
		}
	}
	if project == nil {
		return nil, nil
	}
	if project.Flags&1 != 0 {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Excel VBA part")}
	}
	return &Finding{Path: joinLocation(location, project.Name), Detection: "Excel VBA project"}, nil
}
