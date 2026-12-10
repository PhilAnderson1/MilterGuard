package attachment

import (
	"encoding/binary"
	"errors"
)

// stream reads a bounded CFB stream through its FAT or MiniFAT chain.
func (a *oleAllocation) stream(root, entry oleEntry) ([]byte, error) {
	if entry.size >= 4096 {
		return a.chain(entry.start, entry.size, a.sectorSize, a.fat, a.data[a.sectorSize:])
	}
	if entry.size == 0 {
		return nil, nil
	}
	miniCount := binary.LittleEndian.Uint32(a.data[64:])
	miniStart := binary.LittleEndian.Uint32(a.data[60:])
	mini, err := a.chain(miniStart, uint64(miniCount)*uint64(a.sectorSize), a.sectorSize, a.fat, a.data[a.sectorSize:])
	if err != nil {
		return nil, err
	}
	miniFAT := make([]uint32, len(mini)/4)
	for i := range miniFAT {
		miniFAT[i] = binary.LittleEndian.Uint32(mini[i*4:])
	}
	pool, err := a.chain(root.start, root.size, a.sectorSize, a.fat, a.data[a.sectorSize:])
	if err != nil {
		return nil, err
	}
	return a.chain(entry.start, entry.size, 64, miniFAT, pool)
}

func (a *oleAllocation) chain(id uint32, length uint64, sectorSize int, fat []uint32, data []byte) ([]byte, error) {
	if length > uint64(len(data)) {
		return nil, errExcelOLE
	}
	result := make([]byte, int(length))
	seen := make([]bool, min(len(fat), (len(data)+sectorSize-1)/sectorSize))
	for offset := 0; offset < len(result); {
		if err := a.check(); err != nil {
			return nil, err
		}
		if id >= uint32(len(seen)) || seen[id] {
			return nil, errExcelOLE
		}
		seen[id] = true
		start := int(id) * sectorSize
		n := min(sectorSize, len(result)-offset)
		if start+n > len(data) {
			return nil, errExcelOLE
		}
		copy(result[offset:offset+n], data[start:start+n])
		offset += n
		id = fat[id]
	}
	if len(result) != 0 && id != oleEnd {
		return nil, errExcelOLE
	}
	return result, nil
}

func inspectLegacyPowerPoint(a *oleAllocation, root, document, currentUser oleEntry) (found, encrypted bool, err error) {
	if currentUser.kind != 0 {
		user, err := a.stream(root, currentUser)
		if err != nil {
			return false, false, err
		}
		if len(user) < 16 {
			return false, false, errExcelOLE
		}
		if binary.LittleEndian.Uint32(user[12:]) == 0xf3d1c4df {
			return false, true, errors.New("encrypted PowerPoint document")
		}
	}
	data, err := a.stream(root, document)
	if err != nil {
		return false, false, err
	}
	if len(data) < 8 {
		return false, false, errExcelOLE
	}
	found, err = scanPowerPointVBARecords(data, 0x03e8, a.check)
	return found, false, err
}

// Follow only DocumentContainer → DocInfoListContainer → VBAInfoContainer.
// Consider all document records in the stream, including older saved edits.
func scanPowerPointVBARecords(data []byte, wanted uint16, check func() error) (bool, error) {
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	for len(data) > 0 {
		if err := check(); err != nil {
			return false, err
		}
		if len(data) < 8 || uint64(u32(data[4:])) > uint64(len(data)-8) {
			return false, errors.New("invalid PowerPoint record size")
		}
		end := 8 + int(u32(data[4:]))
		if u16(data[2:]) == wanted {
			if u16(data)&0xf != 0xf {
				return false, errors.New("invalid PowerPoint VBA metadata container")
			}
			body := data[8:end]
			switch wanted {
			case 0x03e8, 0x07d0:
				next := uint16(0x07d0)
				if wanted == 0x07d0 {
					next = 0x03ff
				}
				if found, err := scanPowerPointVBARecords(body, next, check); found || err != nil {
					return found, err
				}
			case 0x03ff:
				if len(body) != 20 || u16(body) != 2 || u16(body[2:]) != 0x0400 || u32(body[4:]) != 12 || u32(body[12:]) > 1 {
					return false, errors.New("invalid PowerPoint VBA info record")
				}
				if u32(body[12:]) == 1 {
					return true, nil
				}
			}
		}
		data = data[end:]
	}
	return false, nil
}
