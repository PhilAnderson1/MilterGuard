package attachment

import (
	"bytes"
	"encoding/binary"
	"path"
	"strings"
)

// Each extension accepts the signatures of its compatible outer formats.
var allowedFileTypes = map[string][]string{
	".pdf": {"PDF"},
	".png": {"PNG"},
	".jpg": {"JPEG"}, ".jpeg": {"JPEG"}, ".jpe": {"JPEG"},
	".gif":  {"GIF"},
	".webp": {"WebP"},
	".tif":  {"TIFF"}, ".tiff": {"TIFF"},
	".bmp": {"BMP"}, ".ico": {"ICO"},
	".wav": {"WAV"}, ".avi": {"AVI"},
	".html": {"HTML"}, ".htm": {"HTML"},
	".zip": {"ZIP"}, ".epub": {"ZIP"},
	".docx": {"ZIP", "OLE"}, ".xlsx": {"ZIP", "OLE"}, ".pptx": {"ZIP", "OLE"},
	".docm": {"ZIP", "OLE"}, ".xlsm": {"ZIP", "OLE"}, ".pptm": {"ZIP", "OLE"},
	".tar": {"TAR"},
	".gz":  {"gzip"}, ".gzip": {"gzip"}, ".tgz": {"gzip"},
	".bz2": {"bzip2"}, ".bzip2": {"bzip2"}, ".tbz": {"bzip2"}, ".tbz2": {"bzip2"},
	".7z": {"7z"}, ".rar": {"RAR"},
	".exe": {"Windows PE"}, ".dll": {"Windows PE"}, ".elf": {"ELF"},
}

func typeMismatch(filename string, data []byte) string {
	extension := path.Ext(strings.ToLower(strings.TrimRight(normalizeName(filename), ". ")))
	allowed := allowedFileTypes[extension]
	if len(allowed) == 0 {
		return ""
	}
	detected := detectFileType(data)
	if detected == "" {
		return ""
	}
	for _, fileType := range allowed {
		if detected == fileType {
			return ""
		}
	}
	return "attachment named " + extension + " contains " + detected + " data"
}

func detectFileType(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "PDF"
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return "PNG"
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return "JPEG"
	case bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")):
		return "GIF"
	case bytes.HasPrefix(data, []byte("II\x2a\x00")), bytes.HasPrefix(data, []byte("MM\x00\x2a")),
		bytes.HasPrefix(data, []byte("II\x2b\x00\x08\x00\x00\x00")), bytes.HasPrefix(data, []byte("MM\x00\x2b\x00\x08\x00\x00")):
		return "TIFF"
	case len(data) >= 14 && bytes.HasPrefix(data, []byte("BM")) && binary.LittleEndian.Uint32(data[6:10]) == 0:
		return "BMP"
	case len(data) >= 6 && bytes.HasPrefix(data, []byte("\x00\x00\x01\x00")) && binary.LittleEndian.Uint16(data[4:6]) != 0:
		return "ICO"
	case len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")):
		switch string(data[8:12]) {
		case "WEBP":
			return "WebP"
		case "WAVE":
			return "WAV"
		case "AVI ":
			return "AVI"
		}
	case bytes.HasPrefix(data, []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")):
		return "OLE"
	case bytes.HasPrefix(data, []byte("7z\xbc\xaf\x27\x1c")):
		return "7z"
	case bytes.HasPrefix(data, []byte("Rar!\x1a\x07\x00")), bytes.HasPrefix(data, []byte("Rar!\x1a\x07\x01\x00")):
		return "RAR"
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		return "ELF"
	case len(data) >= 64 && bytes.HasPrefix(data, []byte("MZ")):
		offset := uint64(binary.LittleEndian.Uint32(data[60:64]))
		if offset >= 64 && offset+4 <= uint64(len(data)) && string(data[offset:offset+4]) == "PE\x00\x00" {
			return "Windows PE"
		}
	}
	switch archiveFormat("", "", data) {
	case "zip":
		return "ZIP"
	case "tar":
		return "TAR"
	case "gzip":
		return "gzip"
	case "bzip2":
		return "bzip2"
	}
	prefix := bytes.TrimLeft(bytes.TrimPrefix(data[:min(len(data), 512)], []byte("\xef\xbb\xbf")), " \t\r\n\f")
	for _, marker := range []string{"<!doctype html", "<html"} {
		if len(prefix) > len(marker) && bytes.EqualFold(prefix[:len(marker)], []byte(marker)) &&
			strings.IndexByte(" \t\r\n\f>", prefix[len(marker)]) >= 0 {
			return "HTML"
		}
	}
	return ""
}
