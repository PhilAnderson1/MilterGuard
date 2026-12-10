package attachment

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const officeRelationshipPrefix = "http://schemas.openxmlformats.org/officedocument/2006/relationships/"

func officeZIPName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".docx", ".docm", ".dotx", ".dotm", ".pptx", ".pptm", ".ppsx", ".ppsm", ".potx", ".potm":
		return true
	}
	return excelZIPName(name)
}

func (s *Scanner) namedOfficeZIP(name string) bool {
	return (s.options.DetectOfficeVBA || s.options.RejectOLEObjects) && officeZIPName(name)
}

func (s *Scanner) officeZIPCandidate(name string, data []byte) bool {
	return s.namedOfficeZIP(name) || (s.options.DetectOfficeVBA || s.options.RejectOLEObjects) &&
		hasPrefix(data, []byte("PK\x03\x04"))
}

func hasRTFHeader(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \r\n\t"), []byte(`{\rtf`))
}

func isOfficeMainPart(name string) bool {
	switch name {
	case "word/document.xml", "xl/workbook.xml", "xl/workbook.bin", "ppt/presentation.xml":
		return true
	}
	return false
}

func rtfLetter(ch byte) bool {
	return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
}

// Match an object destination at the start of a group. Consume control
// symbols and skip \bin data so escaped or binary text cannot match.
func inspectRTFOLE(location string, src io.Reader, ctx context.Context) (*Finding, error) {
	r := bufio.NewReader(contextReader{ctx: ctx, reader: src})
	groupStart := false
	for {
		ch, err := r.ReadByte()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, &ScanError{Path: location, Err: err}
		}
		switch ch {
		case '{':
			groupStart = true
		case '\r', '\n':
		case '\\':
			next, _ := r.Peek(1)
			if len(next) == 0 || !rtfLetter(next[0]) {
				symbol, err := r.ReadByte()
				if err != nil {
					return nil, &ScanError{Path: location, Err: err}
				}
				groupStart = groupStart && symbol == '*'
				continue
			}
			var token [32]byte
			n := 0
			for len(next) > 0 && rtfLetter(next[0]) {
				if n < len(token) {
					token[n] = next[0]
					n++
				}
				_, _ = r.Discard(1)
				next, _ = r.Peek(1)
			}
			word := string(token[:n])
			if groupStart && word == "object" {
				return &Finding{Path: location, Detection: "RTF OLE object"}, nil
			}
			groupStart = false
			if word == "bin" {
				var digits [19]byte
				count := 0
				for len(next) > 0 && next[0] >= '0' && next[0] <= '9' && count < len(digits) {
					digits[count] = next[0]
					count++
					_, _ = r.Discard(1)
					next, _ = r.Peek(1)
				}
				length, err := strconv.ParseInt(string(digits[:count]), 10, 64)
				if err != nil || len(next) > 0 && next[0] >= '0' && next[0] <= '9' {
					return nil, &ScanError{Path: location, Err: errors.New("invalid RTF binary length")}
				}
				if len(next) > 0 && next[0] == ' ' {
					_, _ = r.Discard(1)
				}
				if _, err := io.CopyN(io.Discard, r, length); err != nil {
					return nil, &ScanError{Path: location, Err: err}
				}
			}
		default:
			groupStart = false
		}
	}
}

func (s *Scanner) inspectOfficeOLE(location, filename string, archive *zip.Reader, state *scanState) (*Finding, error) {
	files := make(map[string]*zip.File)
	var relationships []*zip.File
	var duplicate, office bool
	for _, entry := range archive.File {
		if err := state.check(location); err != nil {
			return nil, err
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name)
		duplicate = duplicate || files[name] != nil
		files[name] = entry
		office = office || isOfficeMainPart(name)
		if strings.HasSuffix(name, ".rels") && (strings.Contains(name, "/_rels/") || name == "_rels/.rels") {
			relationships = append(relationships, entry)
		}
	}
	if !office && !officeZIPName(filename) {
		return nil, nil
	}
	if duplicate || !office {
		return nil, &ScanError{Path: location, Err: errors.New("ambiguous or unsupported Office package")}
	}
	var imports []*zip.File
	seen := make(map[*zip.File]bool)
	for _, entry := range archive.File {
		name := strings.ToLower(entry.Name)
		if !entry.FileInfo().IsDir() && strings.HasPrefix(name, "word/") && strings.HasSuffix(name, ".rtf") {
			imports = append(imports, entry)
			seen[entry] = true
		}
	}
	for _, entry := range relationships {
		var rels struct {
			XMLName xml.Name `xml:"Relationships"`
			Items   []struct {
				Type   string `xml:"Type,attr"`
				Target string `xml:"Target,attr"`
				Mode   string `xml:"TargetMode,attr"`
			} `xml:"Relationship"`
		}
		entryLocation := joinLocation(location, entry.Name)
		if entry.Flags&1 != 0 {
			return nil, &ScanError{Path: entryLocation, Encrypted: true, Err: errors.New("encrypted Office relationships")}
		}
		if entry.UncompressedSize64 > 1<<20 {
			return nil, &ScanError{Path: entryLocation, Err: errors.New("Office relationships exceed size limit")}
		}
		stream, err := entry.Open()
		if err != nil {
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		data, err := s.readArchiveEntry(io.LimitReader(stream, (1<<20)+1), state)
		_ = stream.Close()
		if err == nil && len(data) > 1<<20 {
			err = errors.New("Office relationships exceed size limit")
		}
		if err == nil {
			err = xml.Unmarshal(data, &rels)
		}
		if err != nil {
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		for _, rel := range rels.Items {
			switch strings.ToLower(rel.Type) {
			case officeRelationshipPrefix + "oleobject", "http://purl.oclc.org/ooxml/officedocument/relationships/oleobject":
				return &Finding{Path: entryLocation, Detection: "Office OLE object"}, nil
			case officeRelationshipPrefix + "afchunk", "http://purl.oclc.org/ooxml/officedocument/relationships/afchunk":
				if !strings.EqualFold(rel.Mode, "external") {
					target := files[officeRelationshipTarget(entry.Name, rel.Target)]
					if target == nil {
						return nil, &ScanError{Path: entryLocation, Err: errors.New("invalid Office import target")}
					}
					if !seen[target] {
						imports = append(imports, target)
						seen[target] = true
					}
				}
			}
		}
	}
	for _, entry := range imports {
		if finding, err := s.inspectImportedRTF(location, entry, state); finding != nil || err != nil {
			return finding, err
		}
	}
	return nil, nil
}

func officeRelationshipTarget(rels, target string) string {
	u, err := url.Parse(target)
	if err != nil || u.IsAbs() || u.Host != "" || u.Path == "" || strings.Contains(u.Path, "\\") {
		return ""
	}
	if strings.HasPrefix(u.Path, "/") {
		return strings.ToLower(path.Clean(strings.TrimPrefix(u.Path, "/")))
	}
	return strings.ToLower(path.Join(path.Dir(path.Dir(rels)), u.Path))
}

func (s *Scanner) inspectImportedRTF(location string, entry *zip.File, state *scanState) (*Finding, error) {
	location = joinLocation(location, entry.Name)
	if entry.Flags&1 != 0 {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Office import")}
	}
	stream, err := entry.Open()
	if err != nil {
		return nil, &ScanError{Path: location, Err: err}
	}
	defer stream.Close()
	return s.scanRTFStream(location, stream, state)
}

func (s *Scanner) scanRTFStream(location string, stream io.Reader, state *scanState) (*Finding, error) {
	remaining := min(s.options.MaxAttachmentBytes, s.options.MaxArchiveUncompressedBytes-state.archiveBytes)
	if remaining <= 0 {
		return nil, &ScanError{Path: location, Err: errors.New("Office import inspection limit exceeded")}
	}
	bounded := &io.LimitedReader{R: contextReader{ctx: state.ctx, reader: stream}, N: remaining}
	defer func() { state.archiveBytes += remaining - bounded.N }()
	r := bufio.NewReader(bounded)
	prefix, err := r.Peek(16)
	if !hasRTFHeader(prefix) {
		if err != nil && err != io.EOF {
			return nil, &ScanError{Path: location, Err: err}
		}
		return nil, nil
	}
	finding, err := inspectRTFOLE(location, r, state.ctx)
	if finding == nil && bounded.N == 0 {
		return nil, &ScanError{Path: location, Err: errors.New("RTF import inspection limit exceeded")}
	}
	return finding, err
}
