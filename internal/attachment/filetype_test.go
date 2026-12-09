package attachment

import (
	"encoding/base64"
	"testing"
)

func TestAttachmentTypeMismatch(t *testing.T) {
	tests := []struct {
		name, filename, contentType string
		data                        []byte
		want                        string
	}{
		{"HTML disguised as PDF", "Resume.PDF", "application/pdf", []byte("\xef\xbb\xbf \n<!DOCTYPE html><script>example()</script>"), "attachment named .pdf contains HTML data"},
		{"mislabelled attached email", "Resume.pdf", "message/rfc822", []byte("<html>example</html>"), "attachment named .pdf contains HTML data"},
		{"ZIP disguised as PDF", "Resume.pdf", "application/pdf", []byte("PK\x03\x04"), "attachment named .pdf contains ZIP data"},
		{"ZIP Word document", "Resume.docx", "application/zip", []byte("PK\x03\x04"), ""},
		{"encrypted Word document", "Resume.docx", "application/octet-stream", []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), ""},
		{"PDF disguised as Word", "Resume.docx", "application/octet-stream", []byte("%PDF-1.7"), "attachment named .docx contains PDF data"},
		{"JPEG alias", "Photo.JPEG", "application/octet-stream", []byte("\xff\xd8\xff"), ""},
		{"different RIFF subtype", "Image.webp", "application/octet-stream", []byte("RIFF\x00\x00\x00\x00WAVE"), "attachment named .webp contains WAV data"},
		{"gzip TAR alias", "Backup.tgz", "application/octet-stream", []byte("\x1f\x8b\x08"), ""},
		{"different archive signature", "Backup.rar", "application/octet-stream", []byte("7z\xbc\xaf\x27\x1c"), "attachment named .rar contains 7z data"},
		{"unknown content", "Resume.pdf", "application/pdf", []byte("ambiguous"), ""},
		{"unknown extension", "Resume.bin", "application/octet-stream", []byte("<html>example</html>"), ""},
	}
	scanner := New(Options{RejectTypeMismatch: true, MaxAttachmentBytes: 1024})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding, err := scanner.Scan(tt.contentType, "base64", "attachment; filename="+tt.filename,
				[]byte(base64.StdEncoding.EncodeToString(tt.data)))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				if finding != nil {
					t.Fatalf("unexpected finding: %+v", finding)
				}
			} else if finding == nil || !finding.TypeMismatch || finding.Detection != tt.want {
				t.Fatalf("finding = %+v, want mismatch %q", finding, tt.want)
			}
		})
	}
}

func TestAttachmentTypeMismatchInsideArchiveAndOptOut(t *testing.T) {
	options := testScanner().options
	options.RejectTypeMismatch = true
	data := makeZIP(t, map[string][]byte{"resume.pdf": []byte("<!doctype html><html></html>")})
	scanner := New(options)
	finding, err := scanner.Scan("application/zip", "", "attachment; filename=docs.zip", data)
	if err != nil || finding == nil || !finding.TypeMismatch || finding.Path != "docs.zip/resume.pdf" {
		t.Fatalf("archive scan = %+v, %v", finding, err)
	}
	options.RejectTypeMismatch = false
	scanner = New(options)
	finding, err = scanner.Scan("application/zip", "", "attachment; filename=docs.zip", data)
	if err != nil || finding != nil {
		t.Fatalf("archive scan with mismatch disabled = %+v, %v", finding, err)
	}
}
