package attachment

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PhilAnderson1/MilterGuard/internal/fork/xnethtml/charset"
	"golang.org/x/text/unicode/norm"
)

// maxMIMEDepth bounds the number of MIME entities on a path, including the
// top-level entity at depth zero.
const maxMIMEDepth = 16

type Options struct {
	BlockedExtensions           []string
	InspectSignatures           bool
	DetectOfficeVBA             bool
	RejectOLEObjects            bool
	RejectTypeMismatch          bool
	InspectArchives             bool
	MaxAttachmentBytes          int64
	MaxArchiveDepth             int
	MaxArchiveFiles             int
	MaxArchiveUncompressedBytes int64
}

type Finding struct {
	Path         string
	Detection    string
	TypeMismatch bool
}

type ScanError struct {
	Path      string
	Encrypted bool
	Malformed bool
	Err       error
}

func (e *ScanError) Error() string {
	if e.Path == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("%s: %v", e.Path, e.Err)
}

func (e *ScanError) Unwrap() error { return e.Err }

type Scanner struct {
	options Options
	blocked map[string]struct{}
}

type scanState struct {
	archiveFiles     int
	archiveBytes     int64
	zipMetadataBytes int
	ctx              context.Context
}

// New constructs a scanner from normalized attachment policy limits.
func New(options Options) *Scanner {
	blocked := make(map[string]struct{}, len(options.BlockedExtensions))
	for _, extension := range options.BlockedExtensions {
		extension = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(extension)), ".")
		if extension != "" {
			blocked[extension] = struct{}{}
		}
	}
	return &Scanner{options: options, blocked: blocked}
}

// Scan inspects one MIME body using a background context.
func (s *Scanner) Scan(contentType, transferEncoding, contentDisposition string, body []byte) (*Finding, error) {
	return s.ScanContext(context.Background(), contentType, transferEncoding, contentDisposition, body)
}

// ScanContext inspects one MIME body and recursively examines supported
// archives within configured limits while observing context cancellation.
func (s *Scanner) ScanContext(ctx context.Context, contentType, transferEncoding, contentDisposition string, body []byte) (*Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.scanMIME(contentType, transferEncoding, contentDisposition, body, "message", 0, &scanState{ctx: ctx})
}

func (state *scanState) check(location string) error {
	if state.ctx == nil {
		return nil
	}
	select {
	case <-state.ctx.Done():
		return &ScanError{Path: cleanLocation(location), Err: state.ctx.Err()}
	default:
		return nil
	}
}

func (s *Scanner) scanMIME(contentType, transferEncoding, contentDisposition string, data []byte, location string, mimeDepth int, state *scanState) (*Finding, error) {
	if err := state.check(location); err != nil {
		return nil, err
	}
	if mimeDepth >= maxMIMEDepth {
		return nil, &ScanError{Path: location, Err: errors.New("MIME nesting limit exceeded")}
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if strings.TrimSpace(contentType) == "" {
		mediaType = "text/plain"
		params = nil
	} else if err != nil {
		return nil, &ScanError{Path: location, Malformed: true, Err: fmt.Errorf("invalid Content-Type: %w", err)}
	} else if mediaType == "" {
		return nil, &ScanError{Path: location, Malformed: true, Err: errors.New("empty Content-Type")}
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return nil, &ScanError{Path: location, Malformed: true, Err: errors.New("multipart content has no boundary")}
		}
		reader := multipart.NewReader(bytes.NewReader(data), boundary)
		var firstError error
		for index := 1; ; index++ {
			if err := state.check(location); err != nil {
				return nil, err
			}
			part, partErr := reader.NextPart()
			if partErr == io.EOF {
				return nil, firstError
			}
			if partErr != nil {
				if firstError != nil {
					return nil, firstError
				}
				return nil, &ScanError{Path: location, Malformed: true, Err: fmt.Errorf("cannot read MIME part: %w", partErr)}
			}
			// The complete message has already been bounded by milter.max_message_size.
			// Keep encoded multipart data intact here so base64 overhead does not count
			// against the decoded attachment limit.
			partData, readErr := io.ReadAll(contextReader{ctx: state.ctx, reader: part})
			partLocation := fmt.Sprintf("%s/part-%d", location, index)
			partContentType := part.Header.Get("Content-Type")
			if mediaType == "multipart/digest" && strings.TrimSpace(partContentType) == "" {
				partContentType = "message/rfc822"
			}
			if filename, _ := attachmentFilename(part.Header.Get("Content-Disposition"), partContentType); filename != "" {
				partLocation = joinLocation(location, filename)
			}
			finding, scanErr := s.scanMIME(partContentType, part.Header.Get("Content-Transfer-Encoding"), part.Header.Get("Content-Disposition"), partData, partLocation, mimeDepth+1, state)
			if finding != nil {
				return finding, nil
			}
			if scanErr != nil && firstError == nil {
				firstError = scanErr
			}
			if readErr != nil && firstError == nil {
				firstError = &ScanError{Path: partLocation, Err: readErr}
			}
		}
	}

	filename, filenameErr := attachmentFilename(contentDisposition, contentType)
	if filenameErr != nil {
		return nil, &ScanError{Path: cleanLocation(location), Malformed: true, Err: filenameErr}
	}
	if filename != "" {
		location = replaceLocationBase(location, filename)
		if extension := s.blockedExtension(filename); extension != "" {
			return &Finding{Path: cleanLocation(location), Detection: "blocked extension ." + extension}, nil
		}
	}
	decoded, err := decodeTransferStrict(state.ctx, transferEncoding, data, s.options.MaxAttachmentBytes)
	if err != nil {
		if finding := s.checkFileContent(location, filename, decoded); finding != nil {
			return finding, nil
		}
		if mediaType == "message/rfc822" || strings.HasSuffix(strings.ToLower(filename), ".eml") {
			if finding, nestedErr := s.scanRFC822(decoded, location, mimeDepth, state); finding != nil || nestedErr != nil {
				return finding, nestedErr
			}
		}
		if s.options.InspectArchives && archiveFormat(filename, mediaType, decoded) != "" ||
			s.options.RejectOLEObjects && (hasRTFHeader(decoded) || s.officeZIPCandidate(filename, decoded)) {
			if finding, _ := s.scanFile(location, filename, mediaType, decoded, 0, state); finding != nil {
				return finding, nil
			}
		}
		return nil, &ScanError{Path: location, Err: err}
	}
	if filename == "" && (mediaType == "text/plain" || mediaType == "text/html") {
		// A nested MIME entity without any Content-Type defaults to text/plain,
		// but it may still contain an executable or archive. Scan that nested
		// part as a file before applying the shortcut for visible text. A part
		// that declares a text type can likewise conceal binary executable or
		// archive data, but ordinary inline text (including encoded code samples)
		// remains exempt. An explicit attachment is always scanned normally.
		if mimeDepth > 0 && strings.TrimSpace(contentType) == "" {
			return s.scanFile(location, "", mediaType, decoded, 0, state)
		}
		if explicitAttachment(contentDisposition) || mimeDepth > 0 && s.disguisedBinaryContent(decoded) {
			return s.scanFile(location, "", mediaType, decoded, 0, state)
		}
		return nil, nil
	}
	if mediaType == "message/rfc822" || strings.HasSuffix(strings.ToLower(filename), ".eml") {
		if finding := s.checkTypeMismatch(location, filename, decoded); finding != nil {
			return finding, nil
		}
		return s.scanRFC822(decoded, location, mimeDepth, state)
	}
	return s.scanFile(location, filename, mediaType, decoded, 0, state)
}

func (s *Scanner) scanRFC822(data []byte, location string, mimeDepth int, state *scanState) (*Finding, error) {
	if err := state.check(location); err != nil {
		return nil, err
	}
	if mimeDepth >= maxMIMEDepth {
		return nil, &ScanError{Path: location, Err: errors.New("attached-message nesting limit exceeded")}
	}
	attached, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, &ScanError{Path: location, Malformed: true, Err: fmt.Errorf("invalid attached email: %w", err)}
	}
	body, err := io.ReadAll(contextReader{ctx: state.ctx, reader: attached.Body})
	if err != nil {
		return nil, &ScanError{Path: location, Err: fmt.Errorf("cannot read attached email: %w", err)}
	}
	return s.scanMIME(
		attached.Header.Get("Content-Type"),
		attached.Header.Get("Content-Transfer-Encoding"),
		attached.Header.Get("Content-Disposition"),
		body,
		location,
		mimeDepth+1,
		state,
	)
}

func (s *Scanner) scanFile(location, filename, mediaType string, data []byte, archiveDepth int, state *scanState) (*Finding, error) {
	if err := state.check(location); err != nil {
		return nil, err
	}
	if extension := s.blockedExtension(filename); extension != "" {
		return &Finding{Path: cleanLocation(location), Detection: "blocked extension ." + extension}, nil
	}
	if finding := s.checkFileContent(location, filename, data); finding != nil {
		return finding, nil
	}
	if s.options.RejectOLEObjects && hasRTFHeader(data) {
		return inspectRTFOLE(location, bytes.NewReader(data), state.ctx)
	}
	if s.options.DetectOfficeVBA && bytes.HasPrefix(data, []byte(oleSignature)) {
		return inspectOfficeVBAOLE(location, filename, data, state)
	}
	if s.options.DetectOfficeVBA && legacyOfficeName(filename) &&
		!hasPrefix(data, []byte("PK\x03\x04")) {
		return nil, &ScanError{Path: cleanLocation(location), Err: errors.New("unsupported legacy Office document structure")}
	}
	if !s.options.InspectArchives {
		if s.officeZIPCandidate(filename, data) {
			return s.scanZIPFile(location, filename, data, archiveDepth, state, false)
		}
		return nil, nil
	}
	format := archiveFormat(filename, mediaType, data)
	if format == "" && s.officeZIPCandidate(filename, data) {
		format = "zip"
	}
	if format == "" {
		return nil, nil
	}
	if archiveDepth >= s.options.MaxArchiveDepth {
		return nil, &ScanError{Path: cleanLocation(location), Err: errors.New("archive nesting limit exceeded")}
	}
	switch format {
	case "zip":
		return s.scanZIP(location, data, archiveDepth+1, state)
	case "tar":
		return s.scanTAR(location, bytes.NewReader(data), archiveDepth+1, state)
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, &ScanError{Path: cleanLocation(location), Err: fmt.Errorf("invalid gzip archive: %w", err)}
		}
		storedName := strings.TrimSpace(reader.Name)
		if err := s.beginArchiveFile(0, state); err != nil {
			_ = reader.Close()
			return nil, &ScanError{Path: cleanLocation(location), Err: err}
		}
		decompressed, err := s.readArchiveEntry(reader, state)
		_ = reader.Close()
		if err != nil {
			return nil, &ScanError{Path: cleanLocation(location), Err: err}
		}
		innerName := ""
		if storedName != "" {
			innerName = normalizeName(storedName)
		} else {
			innerName = stripCompressionExtension(filename, ".gz", ".gzip")
		}
		return s.scanFile(joinLocation(location, innerName), innerName, "application/octet-stream", decompressed, archiveDepth+1, state)
	case "bzip2":
		if err := s.beginArchiveFile(0, state); err != nil {
			return nil, &ScanError{Path: cleanLocation(location), Err: err}
		}
		decompressed, err := s.readArchiveEntry(bzip2.NewReader(bytes.NewReader(data)), state)
		if err != nil {
			return nil, &ScanError{Path: cleanLocation(location), Err: err}
		}
		innerName := stripCompressionExtension(filename, ".bz2", ".bzip2")
		return s.scanFile(joinLocation(location, innerName), innerName, "application/octet-stream", decompressed, archiveDepth+1, state)
	default:
		return nil, nil
	}
}

func (s *Scanner) scanZIP(location string, data []byte, archiveDepth int, state *scanState) (*Finding, error) {
	return s.scanZIPFile(location, location, data, archiveDepth, state, true)
}

func (s *Scanner) scanZIPFile(location, filename string, data []byte, archiveDepth int, state *scanState, traverse bool) (*Finding, error) {
	if err := state.check(location); err != nil {
		return nil, err
	}
	err := s.admitZIPDirectory(data, state)
	if err != nil && !errors.Is(err, zip.ErrFormat) {
		return nil, &ScanError{Path: cleanLocation(location), Err: err}
	}
	var reader *zip.Reader
	if err == nil {
		reader, err = zip.NewReader(zipContextReaderAt{state: state, data: bytes.NewReader(data)}, int64(len(data)))
	}
	if err != nil {
		if cancelled := state.check(location); cancelled != nil {
			return nil, cancelled
		}
		if !traverse && !s.namedOfficeZIP(filename) {
			return nil, nil
		}
		if traverse || s.options.RejectOLEObjects {
			if finding, partialErr := s.scanPartialZIP(location, data, archiveDepth, state); finding != nil || partialErr != nil {
				return finding, partialErr
			}
		}
		return nil, &ScanError{Path: cleanLocation(location), Err: fmt.Errorf("invalid ZIP archive: %w", err)}
	}
	if s.options.DetectOfficeVBA {
		if finding, err := s.inspectOfficeVBAZIP(location, filename, reader, state); finding != nil || err != nil {
			return finding, err
		}
	}
	if s.options.RejectOLEObjects {
		if finding, err := s.inspectOfficeOLE(location, filename, reader, state); finding != nil || err != nil {
			return finding, err
		}
	}
	if !traverse {
		return nil, nil
	}
	for _, file := range reader.File {
		if err := state.check(location); err != nil {
			return nil, err
		}
		if file.FileInfo().IsDir() {
			continue
		}
		entryLocation := joinLocation(location, file.Name)
		if file.Flags&1 != 0 {
			return nil, &ScanError{Path: entryLocation, Encrypted: true, Err: errors.New("encrypted archive entry cannot be inspected")}
		}
		if extension := s.blockedExtension(file.Name); extension != "" {
			return &Finding{Path: entryLocation, Detection: "blocked extension ." + extension}, nil
		}
		if err := s.checkArchiveFileSize(file.UncompressedSize64, state); err != nil {
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		entry, err := file.Open()
		if err != nil {
			return nil, &ScanError{Path: entryLocation, Err: fmt.Errorf("cannot open ZIP entry: %w", err)}
		}
		entryData, err := s.readArchiveEntry(entry, state)
		_ = entry.Close()
		if err != nil {
			if finding := s.checkFileContent(entryLocation, file.Name, entryData); finding != nil {
				return finding, nil
			}
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		finding, scanErr := s.scanFile(entryLocation, file.Name, "application/octet-stream", entryData, archiveDepth, state)
		if finding != nil || scanErr != nil {
			return finding, scanErr
		}
	}
	return nil, nil
}

func (s *Scanner) scanPartialZIP(location string, data []byte, archiveDepth int, state *scanState) (*Finding, error) {
	if err := state.check(location); err != nil {
		return nil, err
	}
	const localHeaderBytes = 30
	if len(data) < localHeaderBytes || binary.LittleEndian.Uint32(data[:4]) != 0x04034b50 {
		return nil, nil
	}
	offset := 0
	office := false
	for offset+localHeaderBytes <= len(data) && binary.LittleEndian.Uint32(data[offset:offset+4]) == 0x04034b50 {
		if err := state.check(location); err != nil {
			return nil, err
		}
		flags := binary.LittleEndian.Uint16(data[offset+6 : offset+8])
		method := binary.LittleEndian.Uint16(data[offset+8 : offset+10])
		compressedSize := uint64(binary.LittleEndian.Uint32(data[offset+18 : offset+22]))
		uncompressedSize := uint64(binary.LittleEndian.Uint32(data[offset+22 : offset+26]))
		nameLength := int(binary.LittleEndian.Uint16(data[offset+26 : offset+28]))
		extraLength := int(binary.LittleEndian.Uint16(data[offset+28 : offset+30]))
		dataStart := offset + localHeaderBytes + nameLength + extraLength
		if nameLength < 0 || extraLength < 0 || dataStart < offset || dataStart > len(data) {
			return nil, &ScanError{Path: cleanLocation(location), Err: errors.New("invalid partial ZIP entry header")}
		}
		name := string(data[offset+localHeaderBytes : offset+localHeaderBytes+nameLength])
		entryLocation := joinLocation(location, name)
		if s.options.RejectOLEObjects {
			if strings.HasSuffix(name, "/") && flags&9 == 0 && compressedSize == 0 && uncompressedSize == 0 {
				if err := s.beginArchiveFile(0, state); err != nil {
					return nil, &ScanError{Path: entryLocation, Err: err}
				}
				offset = dataStart
				continue
			}
			office = office || isOfficeMainPart(strings.ToLower(name))
			if office && flags&1 == 0 && strings.EqualFold(path.Ext(name), ".rtf") {
				end := len(data)
				if compressedSize > 0 && compressedSize <= uint64(end-dataStart) {
					end = dataStart + int(compressedSize)
				}
				var stream io.ReadCloser
				switch method {
				case zip.Store:
					stream = io.NopCloser(bytes.NewReader(data[dataStart:end]))
				case zip.Deflate:
					stream = flate.NewReader(bytes.NewReader(data[dataStart:end]))
				}
				if stream != nil {
					finding, err := s.scanRTFStream(entryLocation, stream, state)
					_ = stream.Close()
					if finding != nil || err != nil {
						return finding, err
					}
				}
			}
		}
		if flags&1 != 0 {
			return nil, &ScanError{Path: entryLocation, Encrypted: true, Err: errors.New("encrypted archive entry cannot be inspected")}
		}
		if extension := s.blockedExtension(name); extension != "" {
			return &Finding{Path: entryLocation, Detection: "blocked extension ." + extension}, nil
		}
		if err := s.beginArchiveFile(uncompressedSize, state); err != nil {
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		availableEnd := len(data)
		if compressedSize > 0 && compressedSize <= uint64(len(data)-dataStart) {
			availableEnd = dataStart + int(compressedSize)
		}
		compressed := data[dataStart:availableEnd]
		var entryReader io.ReadCloser
		switch method {
		case zip.Store:
			entryReader = io.NopCloser(bytes.NewReader(compressed))
		case zip.Deflate:
			entryReader = flate.NewReader(bytes.NewReader(compressed))
		default:
			return nil, &ScanError{Path: entryLocation, Err: fmt.Errorf("unsupported ZIP compression method %d", method)}
		}
		entryData, readErr := s.readArchiveEntry(entryReader, state)
		_ = entryReader.Close()
		if finding := s.checkFileContent(entryLocation, name, entryData); finding != nil {
			return finding, nil
		}
		if s.options.InspectArchives && archiveFormat(name, "application/octet-stream", entryData) != "" {
			if finding, _ := s.scanFile(entryLocation, name, "application/octet-stream", entryData, archiveDepth, state); finding != nil {
				return finding, nil
			}
		}
		if readErr != nil || compressedSize == 0 || compressedSize > uint64(len(data)-dataStart) || flags&8 != 0 {
			if readErr != nil {
				return nil, &ScanError{Path: entryLocation, Err: readErr}
			}
			return nil, &ScanError{Path: entryLocation, Err: errors.New("incomplete ZIP entry")}
		}
		offset = dataStart + int(compressedSize)
	}
	return nil, &ScanError{Path: cleanLocation(location), Err: errors.New("incomplete ZIP archive")}
}

func (s *Scanner) scanTAR(location string, reader io.Reader, archiveDepth int, state *scanState) (*Finding, error) {
	tarReader := tar.NewReader(reader)
	for {
		if err := state.check(location); err != nil {
			return nil, err
		}
		header, err := tarReader.Next()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, &ScanError{Path: cleanLocation(location), Err: fmt.Errorf("invalid TAR archive: %w", err)}
		}
		if !header.FileInfo().Mode().IsRegular() {
			continue
		}
		entryLocation := joinLocation(location, header.Name)
		if header.Size < 0 {
			return nil, &ScanError{Path: entryLocation, Err: errors.New("invalid negative archive entry size")}
		}
		if err := s.beginArchiveFile(uint64(header.Size), state); err != nil {
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		if extension := s.blockedExtension(header.Name); extension != "" {
			return &Finding{Path: entryLocation, Detection: "blocked extension ." + extension}, nil
		}
		entryData, err := s.readArchiveEntry(tarReader, state)
		if err != nil {
			if finding := s.checkFileContent(entryLocation, header.Name, entryData); finding != nil {
				return finding, nil
			}
			return nil, &ScanError{Path: entryLocation, Err: err}
		}
		finding, scanErr := s.scanFile(entryLocation, header.Name, "application/octet-stream", entryData, archiveDepth, state)
		if finding != nil || scanErr != nil {
			return finding, scanErr
		}
	}
}

func (s *Scanner) readArchiveEntry(reader io.Reader, state *scanState) ([]byte, error) {
	if err := state.check("archive entry"); err != nil {
		return nil, err
	}
	reader = contextReader{ctx: state.ctx, reader: reader}
	remaining := s.options.MaxArchiveUncompressedBytes - state.archiveBytes
	if remaining <= 0 {
		return nil, errors.New("archive uncompressed-size limit exceeded")
	}
	limit := min(s.options.MaxAttachmentBytes, remaining)
	limited := &io.LimitedReader{R: reader, N: limit}
	data, err := io.ReadAll(limited)
	state.archiveBytes += int64(len(data))
	if err != nil {
		return data, err
	}
	var extra [1]byte
	if count, extraErr := io.ReadFull(reader, extra[:]); count > 0 {
		if remaining <= s.options.MaxAttachmentBytes {
			return data, errors.New("archive uncompressed-size limit exceeded")
		}
		return data, errors.New("archive entry size limit exceeded")
	} else if extraErr != nil && extraErr != io.EOF {
		return data, extraErr
	}
	return data, nil
}

// beginArchiveFile uses declared sizes for early rejection only. The
// authoritative cumulative accounting is performed on bytes actually produced
// by readArchiveEntry, so understated archive metadata cannot bypass the limit.
func (s *Scanner) beginArchiveFile(declaredSize uint64, state *scanState) error {
	if state.archiveFiles >= s.options.MaxArchiveFiles {
		return errArchiveFileCount
	}
	if err := s.checkArchiveFileSize(declaredSize, state); err != nil {
		return err
	}
	state.archiveFiles++
	return nil
}

func (s *Scanner) checkArchiveFileSize(declaredSize uint64, state *scanState) error {
	if declaredSize > uint64(s.options.MaxAttachmentBytes) {
		return errors.New("archive entry size limit exceeded")
	}
	remaining := s.options.MaxArchiveUncompressedBytes - state.archiveBytes
	if remaining < 0 || declaredSize > uint64(remaining) {
		return errors.New("archive uncompressed-size limit exceeded")
	}
	return nil
}

func (s *Scanner) blockedExtension(filename string) string {
	// Use the complete normalized name for policy checks. cleanName truncates
	// display paths, which must not be allowed to hide a suffix after rune 255.
	filename = strings.ToLower(normalizeName(filename))
	// Colons can introduce NTFS alternate data streams, but are ordinary
	// filename characters on other systems. Apply extension policy to every
	// colon-delimited filename segment so neither invoice.exe::$DATA nor
	// invoice:.js can hide a blocked suffix.
	for _, segment := range strings.Split(filename, ":") {
		segment = strings.TrimRight(segment, ". ")
		parts := strings.Split(segment, ".")
		for _, extension := range parts[1:] {
			if _, blocked := s.blocked[extension]; blocked {
				return extension
			}
		}
	}
	return ""
}

var attachmentWordDecoder = &mime.WordDecoder{
	CharsetReader: func(label string, input io.Reader) (io.Reader, error) {
		return charset.NewReaderLabel(label, input)
	},
}

func attachmentFilename(contentDisposition, contentType string) (string, error) {
	for _, header := range []string{contentDisposition, contentType} {
		_, params, err := mime.ParseMediaType(header)
		if err != nil {
			if hasFilenameParameter(header) {
				return "", fmt.Errorf("invalid encoded attachment filename: %w", err)
			}
			continue
		}
		for _, key := range []string{"filename", "name"} {
			raw := strings.TrimSpace(params[key])
			if raw != "" {
				decoded, decodeErr := decodeFilename(raw)
				if decodeErr != nil {
					return "", decodeErr
				}
				return decoded, nil
			}

			// mime.ParseMediaType only decodes RFC 2231 parameters declared as
			// UTF-8 or US-ASCII. Recover other supported character sets rather
			// than silently losing a security-relevant filename.
			extended, present, extendedErr := extendedFilenameParameter(header, key)
			if extendedErr != nil {
				return "", extendedErr
			}
			if present {
				return extended, nil
			}
		}
	}
	return "", nil
}

func decodeFilename(value string) (string, error) {
	decoded, err := attachmentWordDecoder.DecodeHeader(value)
	if err != nil {
		if strings.Contains(value, "=?") || strings.Contains(value, "?=") {
			return "", fmt.Errorf("cannot decode encoded attachment filename: %w", err)
		}
	} else {
		value = decoded
	}
	return normalizeName(value), nil
}

// extendedFilenameParameter recovers a single-part RFC 2231 filename or name
// parameter that mime.ParseMediaType could not decode. It rejects continuations
// rather than allowing a supplied filename to disappear from policy checks.
func extendedFilenameParameter(header, baseKey string) (string, bool, error) {
	for _, parameter := range splitMIMEParameters(header) {
		key, raw, found := strings.Cut(parameter, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == baseKey+"*" {
			if !found {
				return "", true, errors.New("encoded attachment filename has no value")
			}
			decoded, err := decodeExtendedFilename(strings.TrimSpace(raw))
			if err != nil {
				return "", true, err
			}
			return normalizeName(decoded), true, nil
		}
		if strings.HasPrefix(key, baseKey+"*") {
			return "", true, errors.New("unsupported continued attachment filename encoding")
		}
	}
	return "", false, nil
}

func decodeExtendedFilename(value string) (string, error) {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	label, remainder, ok := strings.Cut(value, "'")
	if !ok || strings.TrimSpace(label) == "" {
		return "", errors.New("encoded attachment filename has no character set")
	}
	_, encoded, ok := strings.Cut(remainder, "'")
	if !ok {
		return "", errors.New("encoded attachment filename has no language separator")
	}
	bytesValue, err := url.PathUnescape(encoded)
	if err != nil {
		return "", fmt.Errorf("cannot unescape encoded attachment filename: %w", err)
	}
	reader, err := charset.NewReaderLabel(label, strings.NewReader(bytesValue))
	if err != nil {
		return "", fmt.Errorf("unsupported attachment filename character set %q: %w", label, err)
	}
	decoded, err := io.ReadAll(reader)
	if err != nil {
		return "", fmt.Errorf("cannot decode attachment filename character set %q: %w", label, err)
	}
	return string(decoded), nil
}

func hasFilenameParameter(header string) bool {
	for _, parameter := range splitMIMEParameters(header) {
		key, _, _ := strings.Cut(parameter, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "filename" || key == "name" || strings.HasPrefix(key, "filename*") || strings.HasPrefix(key, "name*") {
			return true
		}
	}
	return false
}

func splitMIMEParameters(header string) []string {
	var parameters []string
	start := 0
	quoted := false
	escaped := false
	for index := 0; index < len(header); index++ {
		switch {
		case escaped:
			escaped = false
		case quoted && header[index] == '\\':
			escaped = true
		case header[index] == '"':
			quoted = !quoted
		case header[index] == ';' && !quoted:
			parameters = append(parameters, header[start:index])
			start = index + 1
		}
	}
	return append(parameters, header[start:])
}

func explicitAttachment(contentDisposition string) bool {
	disposition, _, err := mime.ParseMediaType(contentDisposition)
	return err == nil && strings.EqualFold(disposition, "attachment")
}

func (s *Scanner) disguisedBinaryContent(data []byte) bool {
	if s.options.RejectOLEObjects && (hasRTFHeader(data) || hasPrefix(data, []byte("PK\x03\x04"))) {
		return true
	}
	if s.options.DetectOfficeVBA && (hasPrefix(data, []byte(oleSignature)) || hasPrefix(data, []byte("PK\x03\x04"))) {
		return true
	}
	if s.options.InspectSignatures && (binaryExecutableSignature(data) != "" || s.configuredFormatSignature(data) != "") {
		return true
	}
	return s.options.InspectArchives && archiveFormat("", "", data) != ""
}

func normalizeName(value string) string {
	value = strings.ToValidUTF8(value, "�")
	value = norm.NFKC.String(value)
	value = strings.ReplaceAll(value, "\\", "/")
	value = path.Base(value)
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == '\u034f' ||
			(r >= '\ufe00' && r <= '\ufe0f') || (r >= '\U000e0100' && r <= '\U000e01ef') {
			return -1
		}
		return r
	}, value)
	value = strings.TrimSpace(value)
	if value == "." || value == ".." || value == "/" || value == "" {
		return "unnamed"
	}
	return value
}

func cleanName(value string) string {
	value = normalizeName(value)
	if utf8.RuneCountInString(value) > 255 {
		value = string([]rune(value)[:255])
	}
	return value
}

func cleanLocation(value string) string {
	parts := strings.Split(strings.ReplaceAll(value, "\\", "/"), "/")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = cleanName(part); part != "unnamed" {
			cleaned = append(cleaned, part)
		}
	}
	if len(cleaned) == 0 {
		return "message"
	}
	return strings.Join(cleaned, "/")
}

func joinLocation(parent, child string) string {
	return cleanLocation(parent) + "/" + cleanName(child)
}

func replaceLocationBase(location, filename string) string {
	location = cleanLocation(location)
	if slash := strings.LastIndex(location, "/"); slash >= 0 {
		return location[:slash+1] + cleanName(filename)
	}
	return cleanName(filename)
}

func stripCompressionExtension(filename string, extensions ...string) string {
	filename = normalizeName(filename)
	lower := strings.ToLower(filename)
	for _, extension := range extensions {
		if strings.HasSuffix(lower, extension) {
			name := strings.TrimSpace(filename[:len(filename)-len(extension)])
			if name != "" {
				return normalizeName(name)
			}
		}
	}
	return "unnamed"
}

func archiveFormat(filename, mediaType string, data []byte) string {
	lowerName := strings.ToLower(filename)
	switch {
	case hasPrefix(data, []byte{'P', 'K', 3, 4}) || hasPrefix(data, []byte{'P', 'K', 5, 6}) || hasPrefix(data, []byte{'P', 'K', 7, 8}):
		return "zip"
	case hasPrefix(data, []byte{0x1f, 0x8b}):
		return "gzip"
	case hasPrefix(data, []byte("BZh")):
		return "bzip2"
	case len(data) >= 265 && string(data[257:262]) == "ustar":
		return "tar"
	case strings.HasSuffix(lowerName, ".zip") || mediaType == "application/zip":
		return "zip"
	case strings.HasSuffix(lowerName, ".tar") || mediaType == "application/x-tar":
		return "tar"
	case strings.HasSuffix(lowerName, ".gz") || strings.HasSuffix(lowerName, ".gzip") || mediaType == "application/gzip" || mediaType == "application/x-gzip":
		return "gzip"
	case strings.HasSuffix(lowerName, ".bz2") || strings.HasSuffix(lowerName, ".bzip2") || mediaType == "application/x-bzip2":
		return "bzip2"
	default:
		return ""
	}
}

func (s *Scanner) checkFileContent(location, filename string, data []byte) *Finding {
	if s.options.InspectSignatures {
		if signature := s.prohibitedSignature(data); signature != "" {
			return &Finding{Path: cleanLocation(location), Detection: signature}
		}
	}
	return s.checkTypeMismatch(location, filename, data)
}

func (s *Scanner) checkTypeMismatch(location, filename string, data []byte) *Finding {
	if s.options.RejectTypeMismatch {
		if reason := typeMismatch(filename, data); reason != "" {
			return &Finding{Path: cleanLocation(location), Detection: reason, TypeMismatch: true}
		}
	}
	return nil
}

func (s *Scanner) prohibitedSignature(data []byte) string {
	if signature := s.configuredFormatSignature(data); signature != "" {
		return signature
	}
	return executableSignature(data)
}

func (s *Scanner) configuredFormatSignature(data []byte) string {
	if s.blocksAny("lnk") && hasPrefix(data, []byte{
		0x4c, 0x00, 0x00, 0x00,
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
	}) {
		return "Windows shell link signature"
	}
	if s.blocksAny("cab", "onepkg") && hasPrefix(data, []byte("MSCF")) {
		return "Microsoft cabinet signature"
	}
	if s.blocksAny("chm") && hasPrefix(data, []byte("ITSF")) {
		return "compiled HTML Help signature"
	}
	if s.blocksAny("iso", "img") && len(data) >= 32774 && string(data[32769:32774]) == "CD001" {
		return "ISO disk image signature"
	}
	if s.blocksAny("vhdx") && hasPrefix(data, []byte("vhdxfile")) {
		return "VHDX disk image signature"
	}
	if s.blocksAny("vhd") && (hasPrefix(data, []byte("conectix")) ||
		len(data) >= 512 && string(data[len(data)-512:len(data)-504]) == "conectix") {
		return "VHD disk image signature"
	}
	if s.blocksAny("dmg") && len(data) >= 512 && string(data[len(data)-512:len(data)-508]) == "koly" {
		return "Apple disk image signature"
	}
	if s.blocksAny("one", "onepkg") && hasPrefix(data, []byte{
		0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d,
		0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3,
	}) {
		return "Microsoft OneNote signature"
	}
	if s.blocksAny("apk") && len(data) >= 8 && string(data[:4]) == "dex\n" && data[7] == 0 {
		return "Android DEX executable signature"
	}
	_, blockCompress := s.blocked["z"]
	if blockCompress && len(data) >= 3 && hasPrefix(data, []byte{0x1f, 0x9d}) {
		flags, maxBits := data[2], data[2]&0x1f
		if flags&0x60 == 0 && maxBits >= 9 && maxBits <= 16 {
			return "Unix compress archive signature"
		}
	}
	_, blockRAR := s.blocked["rar"]
	_, block7z := s.blocked["7z"]
	switch {
	case blockRAR && (hasPrefix(data, []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00}) ||
		hasPrefix(data, []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00})):
		return "RAR archive signature"
	case block7z && hasPrefix(data, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z archive signature"
	default:
		return ""
	}
}

func (s *Scanner) blocksAny(extensions ...string) bool {
	for _, extension := range extensions {
		if _, blocked := s.blocked[extension]; blocked {
			return true
		}
	}
	return false
}

func executableSignature(data []byte) string {
	if signature := binaryExecutableSignature(data); signature != "" {
		return signature
	}
	if interpreter := scriptInterpreter(data); interpreter != "" {
		return "executable script signature (" + interpreter + ")"
	}
	return ""
}

func binaryExecutableSignature(data []byte) string {
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return "DOS/Windows executable signature"
	}
	if len(data) >= 4 && hasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
		return "ELF executable signature"
	}
	if len(data) >= 4 {
		magic := [4]byte{data[0], data[1], data[2], data[3]}
		switch magic {
		case [4]byte{0xfe, 0xed, 0xfa, 0xce}, [4]byte{0xce, 0xfa, 0xed, 0xfe},
			[4]byte{0xfe, 0xed, 0xfa, 0xcf}, [4]byte{0xcf, 0xfa, 0xed, 0xfe}:
			return "Mach-O executable signature"
		case [4]byte{0xca, 0xfe, 0xba, 0xbe}, [4]byte{0xbe, 0xba, 0xfe, 0xca},
			[4]byte{0xca, 0xfe, 0xba, 0xbf}, [4]byte{0xbf, 0xba, 0xfe, 0xca}:
			return "Mach-O universal executable signature"
		}
	}
	return ""
}

func scriptInterpreter(data []byte) string {
	if !hasPrefix(data, []byte("#!")) {
		return ""
	}
	line := string(data[2:min(len(data), 256)])
	if end := strings.IndexAny(line, "\r\n"); end >= 0 {
		line = line[:end]
	}
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) == 0 {
		return ""
	}
	interpreter := path.Base(fields[0])
	if interpreter == "env" && len(fields) > 1 {
		interpreter = path.Base(fields[1])
	}
	dangerous := map[string]bool{
		"ash": true, "bash": true, "csh": true, "dash": true, "fish": true,
		"ksh": true, "node": true, "perl": true, "php": true, "pwsh": true,
		"python": true, "python2": true, "python3": true, "ruby": true,
		"sh": true, "tcsh": true, "zsh": true,
	}
	if dangerous[interpreter] {
		return interpreter
	}
	return ""
}

// decodeTransferStrict is deliberately strict: partial decoded bytes are returned
// with an error so signatures can still be detected without claiming that an
// incomplete attachment was fully inspected. Message text extraction uses a
// separate recovery-oriented decoder to preserve readable evidence.
func decodeTransferStrict(ctx context.Context, encoding string, data []byte, limit int64) ([]byte, error) {
	var reader io.Reader = bytes.NewReader(data)
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		reader = base64.NewDecoder(base64.StdEncoding, reader)
	case "quoted-printable":
		reader = quotedprintable.NewReader(reader)
	case "", "7bit", "8bit", "binary":
	default:
		return nil, fmt.Errorf("unsupported content-transfer-encoding %q", encoding)
	}
	return readLimited(contextReader{ctx: ctx, reader: reader}, limit)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if reader.ctx != nil {
		select {
		case <-reader.ctx.Done():
			return 0, reader.ctx.Err()
		default:
		}
	}
	count, err := reader.reader.Read(buffer)
	if reader.ctx != nil {
		select {
		case <-reader.ctx.Done():
			return count, reader.ctx.Err()
		default:
		}
	}
	return count, err
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	if limit < 1 {
		return nil, errors.New("invalid attachment size limit")
	}
	limited := &io.LimitedReader{R: reader, N: limit}
	data, err := io.ReadAll(limited)
	if err != nil {
		return data, err
	}
	var extra [1]byte
	if count, extraErr := reader.Read(extra[:]); count > 0 {
		return data, errors.New("attachment size limit exceeded")
	} else if extraErr != nil && extraErr != io.EOF {
		return data, extraErr
	}
	return data, nil
}

func hasPrefix(data, prefix []byte) bool {
	return len(data) >= len(prefix) && bytes.Equal(data[:len(prefix)], prefix)
}
