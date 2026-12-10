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

func legacyOfficeName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".xls", ".xlt", ".xla", ".doc", ".dot", ".ppt", ".pot", ".pps", ".ppa":
		return true
	}
	return false
}

func (s *Scanner) inspectOfficeVBAZIP(location, filename string, reader *zip.Reader, state *scanState) (*Finding, error) {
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
	var mainPart, application string
	for _, candidate := range []struct{ part, app string }{
		{"xl/workbook.xml", "Excel"}, {"xl/workbook.bin", "Excel"},
		{"word/document.xml", "Word"}, {"ppt/presentation.xml", "PowerPoint"},
	} {
		if files[candidate.part] != nil {
			if mainPart != "" {
				return nil, &ScanError{Path: location, Err: errors.New("ambiguous Office package main parts")}
			}
			mainPart, application = candidate.part, candidate.app
		}
	}
	if mainPart == "" {
		if officeZIPName(filename) || files["xl/vbaproject.bin"] != nil || files["word/vbaproject.bin"] != nil || files["ppt/vbaproject.bin"] != nil {
			return nil, &ScanError{Path: location, Err: errors.New("Office main part missing or unsupported")}
		}
		return nil, nil
	}
	if duplicate {
		return nil, &ScanError{Path: location, Err: errors.New("ambiguous Office package parts")}
	}
	if files[mainPart].Flags&1 != 0 {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Office main part")}
	}
	dir := path.Dir(mainPart)
	project := files[dir+"/vbaproject.bin"]
	if rels := files[dir+"/_rels/"+path.Base(mainPart)+".rels"]; rels != nil {
		var relationships struct {
			XMLName xml.Name `xml:"Relationships"`
			Items   []struct {
				Type   string `xml:"Type,attr"`
				Target string `xml:"Target,attr"`
				Mode   string `xml:"TargetMode,attr"`
			} `xml:"Relationship"`
		}
		if rels.Flags&1 != 0 {
			return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Office relationships")}
		}
		if rels.UncompressedSize64 > 1<<20 {
			return nil, &ScanError{Path: location, Err: errors.New("Office relationships exceed size limit")}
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
			entry := files[officeRelationshipTarget(rels.Name, rel.Target)]
			if rel.Mode != "" && rel.Mode != "Internal" || entry == nil || project != nil && project != entry {
				return nil, &ScanError{Path: location, Err: errors.New("invalid Office VBA project relationship")}
			}
			project = entry
		}
	}
	if project == nil {
		return nil, nil
	}
	if project.Flags&1 != 0 {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Office VBA part")}
	}
	return &Finding{Path: joinLocation(location, project.Name), Detection: application + " VBA project"}, nil
}
