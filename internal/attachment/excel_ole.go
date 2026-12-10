package attachment

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

const (
	oleSignature = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
	oleFree      = 0xffffffff
	oleEnd       = 0xfffffffe
)

var errExcelOLE = errors.New("invalid Excel compound-file structure")

type oleEntry struct {
	name               string
	kind               byte
	left, right, child uint32
}

// readOLEDirectory reads only the CFB directory and its allocation tables.
// It visits each physical sector at most once and never loads stream data.
func readOLEDirectory(data []byte, check func() error) ([]oleEntry, error) {
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	if len(data) < 512 || u16(data[28:]) != 0xfffe || u16(data[32:]) != 6 {
		return nil, errExcelOLE
	}
	version, shift := u16(data[26:]), u16(data[30:])
	if !(version == 3 && shift == 9 || version == 4 && shift == 12) {
		return nil, errExcelOLE
	}
	size := 1 << shift
	count := len(data)/size - 1
	if count < 2 || len(data)%size != 0 || count > 65536 {
		return nil, errExcelOLE
	}
	used := make([]bool, count)
	sector := func(id uint32) ([]byte, error) {
		if err := check(); err != nil {
			return nil, err
		}
		if id >= uint32(count) || used[id] {
			return nil, errExcelOLE
		}
		used[id] = true
		start := (int(id) + 1) * size
		return data[start : start+size], nil
	}
	fatCount, difCount := u32(data[44:]), u32(data[72:])
	if fatCount == 0 || fatCount > uint32(count) || difCount > uint32(count)-fatCount ||
		uint64(fatCount)*uint64(size/4) < uint64(count) {
		return nil, errExcelOLE
	}
	fat := make([]uint32, 0, count)
	var fatIDs uint32
	readFAT := func(id uint32) error {
		if id == oleFree {
			return nil
		}
		if fatIDs == fatCount {
			return errExcelOLE
		}
		block, err := sector(id)
		if err != nil {
			return err
		}
		fatIDs++
		for i := 0; i < len(block) && len(fat) < count; i += 4 {
			fat = append(fat, u32(block[i:]))
		}
		return nil
	}
	for i := 76; i < 512; i += 4 {
		if err := readFAT(u32(data[i:])); err != nil {
			return nil, err
		}
	}
	dif := u32(data[68:])
	for i := uint32(0); i < difCount; i++ {
		block, err := sector(dif)
		if err != nil {
			return nil, err
		}
		for j := 0; j < len(block)-4; j += 4 {
			if err := readFAT(u32(block[j:])); err != nil {
				return nil, err
			}
		}
		dif = u32(block[len(block)-4:])
	}
	if fatIDs != fatCount || dif != oleEnd && dif != oleFree {
		return nil, errExcelOLE
	}
	var entries []oleEntry
	for id := u32(data[48:]); id != oleEnd; id = fat[id] {
		block, err := sector(id)
		if err != nil {
			return nil, err
		}
		if len(entries)+len(block)/128 > 16384 {
			return nil, errors.New("Excel compound-file directory exceeds entry limit")
		}
		for i := 0; i < len(block); i += 128 {
			entry := block[i : i+128]
			kind := entry[66]
			if kind == 0 {
				entries = append(entries, oleEntry{})
				continue
			}
			length := int(u16(entry[64:]))
			if length < 4 || length > 64 || length%2 != 0 || u16(entry[length-2:]) != 0 {
				return nil, errExcelOLE
			}
			var chars [31]uint16
			for j := 0; j < length/2-1; j++ {
				chars[j] = u16(entry[j*2:])
			}
			entries = append(entries, oleEntry{strings.ToLower(string(utf16.Decode(chars[:length/2-1]))), kind,
				u32(entry[68:]), u32(entry[72:]), u32(entry[76:])})
		}
	}
	if len(entries) == 0 || entries[0].kind != 5 {
		return nil, errExcelOLE
	}
	return entries, nil
}

func inspectExcelOLE(location, filename string, data []byte, state *scanState) (*Finding, error) {
	entries, err := readOLEDirectory(data, func() error { return state.check(location) })
	if err != nil {
		return nil, &ScanError{Path: location, Err: err}
	}
	// Sibling trees are scoped to one storage. Only follow the root and VBA
	// project storages, leaving arbitrary embedded objects alone.
	type node struct {
		id    uint32
		scope string
	}
	pending := []node{{entries[0].child, ""}}
	seen := make([]bool, len(entries))
	var workbook, encryptionInfo, encryptedPackage, projectDir, projectData bool
	for len(pending) > 0 {
		if err := state.check(location); err != nil {
			return nil, err
		}
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if n.id == oleFree {
			continue
		}
		if n.id == 0 || n.id >= uint32(len(entries)) || seen[n.id] {
			return nil, &ScanError{Path: location, Err: errExcelOLE}
		}
		seen[n.id] = true
		e := entries[n.id]
		if e.kind != 1 && e.kind != 2 {
			return nil, &ScanError{Path: location, Err: errExcelOLE}
		}
		pending = append(pending, node{e.left, n.scope}, node{e.right, n.scope})
		switch n.scope {
		case "":
			if e.kind == 2 {
				workbook = workbook || e.name == "workbook" || e.name == "book"
				encryptionInfo = encryptionInfo || e.name == "encryptioninfo"
				encryptedPackage = encryptedPackage || e.name == "encryptedpackage"
			} else if e.name == "_vba_project_cur" || e.name == "vba" {
				pending = append(pending, node{e.child, e.name})
			}
		case "_vba_project_cur":
			if e.kind == 1 && e.name == "vba" {
				pending = append(pending, node{e.child, "vba"})
			}
		case "vba":
			if e.kind == 2 {
				projectDir = projectDir || e.name == "dir"
				projectData = projectData || e.name == "_vba_project"
			}
		}
	}
	if encryptionInfo && encryptedPackage {
		return nil, &ScanError{Path: location, Encrypted: true, Err: errors.New("encrypted Office package cannot be inspected")}
	}
	if workbook && projectDir && projectData {
		return &Finding{Path: location, Detection: "Excel VBA project"}, nil
	}
	if workbook && (projectDir || projectData) || !workbook && (excelZIPName(filename) || strings.HasSuffix(strings.ToLower(filename), ".xls")) {
		return nil, &ScanError{Path: location, Err: errExcelOLE}
	}
	return nil, nil
}
