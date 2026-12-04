package detector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strings"
	"sync"
)

const (
	mmdbDataSeparatorSize = 16
	mmdbMaxMetadataSearch = 128 * 1024
	mmdbMaxDecodeDepth    = 64

	mmdbTypeExtended   = 0
	mmdbTypePointer    = 1
	mmdbTypeUTF8String = 2
	mmdbTypeDouble     = 3
	mmdbTypeBytes      = 4
	mmdbTypeUint16     = 5
	mmdbTypeUint32     = 6
	mmdbTypeMap        = 7
	mmdbTypeInt32      = 8
	mmdbTypeUint64     = 9
	mmdbTypeUint128    = 10
	mmdbTypeArray      = 11
	mmdbTypeContainer  = 12
	mmdbTypeEndMarker  = 13
	mmdbTypeBool       = 14
	mmdbTypeFloat      = 15
)

var (
	mmdbMetadataMarker = []byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

	// ErrMMDBClosed is returned when LookupCountry or Reload is called on a closed reader.
	ErrMMDBClosed = errors.New("mmdb reader is closed")
)

// MMDBMetadata contains the parsed MaxMind DB v2 metadata header fields.
type MMDBMetadata struct {
	BinaryFormatMajorVersion uint16
	BinaryFormatMinorVersion uint16
	BuildEpoch               uint64
	DatabaseType             string
	Description              map[string]string
	IPVersion                uint16
	Languages                []string
	NodeCount                uint32
	RecordSize               uint16
}

type mmdbSnapshot struct {
	data             []byte
	metadata         MMDBMetadata
	nodeCount        uint32
	recordSize       uint16
	nodeByteSize     int
	treeSize         int
	dataSectionStart int
	dataSectionEnd   int
	ipv4Start        uint32
}

// MMDBReader is a zero-dependency, thread-safe MaxMind DB v2 binary format reader.
type MMDBReader struct {
	mu     sync.RWMutex
	path   string
	snap   *mmdbSnapshot
	closed bool
}

// OpenMMDB loads a MaxMind DB v2 file from disk into memory and validates its structure.
func OpenMMDB(path string) (*MMDBReader, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mmdb file %q: %w", path, err)
	}
	snap, err := parseMMDBSnapshot(data)
	if err != nil {
		return nil, fmt.Errorf("parse mmdb file %q: %w", path, err)
	}
	return &MMDBReader{
		path: path,
		snap: snap,
	}, nil
}

// NewMMDBReader parses an in-memory MaxMind DB v2 byte slice.
func NewMMDBReader(data []byte) (*MMDBReader, error) {
	copied := make([]byte, len(data))
	copy(copied, data)
	snap, err := parseMMDBSnapshot(copied)
	if err != nil {
		return nil, err
	}
	return &MMDBReader{
		snap: snap,
	}, nil
}

// Metadata returns a copy of the loaded database metadata.
func (r *MMDBReader) Metadata() MMDBMetadata {
	if r == nil {
		return MMDBMetadata{}
	}
	r.mu.RLock()
	snap := r.snap
	r.mu.RUnlock()
	if snap == nil {
		return MMDBMetadata{}
	}
	meta := snap.metadata
	if snap.metadata.Description != nil {
		meta.Description = make(map[string]string, len(snap.metadata.Description))
		for k, v := range snap.metadata.Description {
			meta.Description[k] = v
		}
	}
	if snap.metadata.Languages != nil {
		meta.Languages = append([]string(nil), snap.metadata.Languages...)
	}
	return meta
}

// Reload re-reads the MMDB file from disk and atomically swaps the active snapshot.
// If reading or parsing fails, the previous snapshot remains active.
func (r *MMDBReader) Reload() error {
	if r == nil {
		return ErrMMDBClosed
	}
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return ErrMMDBClosed
	}
	path := r.path
	r.mu.RUnlock()

	if path == "" {
		return errors.New("cannot reload in-memory mmdb reader without a file path")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reload mmdb file %q: %w", path, err)
	}
	snap, err := parseMMDBSnapshot(data)
	if err != nil {
		return fmt.Errorf("parse reloaded mmdb file %q: %w", path, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrMMDBClosed
	}
	r.snap = snap
	return nil
}

// Close releases the underlying MMDB buffer. Safe to call multiple times.
func (r *MMDBReader) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.snap = nil
	return nil
}

// LookupCountry resolves an IP address to its ISO-3166 alpha-2 country code.
// It checks country.iso_code first, falling back to registered_country.iso_code.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are unmapped automatically.
func (r *MMDBReader) LookupCountry(ip netip.Addr) (string, bool, error) {
	if r == nil {
		return "", false, ErrMMDBClosed
	}
	r.mu.RLock()
	closed := r.closed
	snap := r.snap
	r.mu.RUnlock()

	if closed || snap == nil {
		return "", false, ErrMMDBClosed
	}
	if !ip.IsValid() {
		return "", false, nil
	}

	ip = ip.Unmap()

	record, found, err := snap.lookupRecord(ip)
	if err != nil || !found {
		return "", false, err
	}

	dataOffset := int(record-snap.nodeCount) - mmdbDataSeparatorSize
	if dataOffset < 0 {
		return "", false, fmt.Errorf("mmdb invalid data section pointer %d (nodeCount=%d)", record, snap.nodeCount)
	}
	fileOffset := snap.dataSectionStart + dataOffset
	if fileOffset < snap.dataSectionStart || fileOffset >= snap.dataSectionEnd {
		return "", false, fmt.Errorf("mmdb data offset %d out of bounds [%d, %d)", fileOffset, snap.dataSectionStart, snap.dataSectionEnd)
	}

	iso, err := snap.decodeCountryISO(fileOffset)
	if err != nil {
		return "", false, err
	}
	iso = strings.ToUpper(strings.TrimSpace(iso))
	if iso == "" {
		return "", false, nil
	}
	return iso, true, nil
}

func parseMMDBSnapshot(data []byte) (*mmdbSnapshot, error) {
	if len(data) < len(mmdbMetadataMarker) {
		return nil, errors.New("mmdb data too short")
	}

	searchStart := len(data) - mmdbMaxMetadataSearch
	if searchStart < 0 {
		searchStart = 0
	}
	relIdx := bytes.LastIndex(data[searchStart:], mmdbMetadataMarker)
	if relIdx < 0 {
		return nil, errors.New("mmdb metadata marker not found")
	}
	markerOffset := searchStart + relIdx
	metadataStart := markerOffset + len(mmdbMetadataMarker)
	if metadataStart >= len(data) {
		return nil, errors.New("mmdb metadata section is empty")
	}

	rawMeta, _, err := decodeMMDBValue(data, metadataStart, len(data), metadataStart, 0)
	if err != nil {
		return nil, fmt.Errorf("decode mmdb metadata: %w", err)
	}
	metaMap, ok := rawMeta.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mmdb metadata root must be a map, got %T", rawMeta)
	}

	meta, err := parseMMDBMetadata(metaMap)
	if err != nil {
		return nil, err
	}

	if meta.BinaryFormatMajorVersion != 2 {
		return nil, fmt.Errorf("unsupported mmdb major version %d (expected 2)", meta.BinaryFormatMajorVersion)
	}
	if meta.RecordSize != 24 && meta.RecordSize != 28 && meta.RecordSize != 32 {
		return nil, fmt.Errorf("unsupported mmdb record size %d (expected 24, 28, or 32)", meta.RecordSize)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return nil, fmt.Errorf("unsupported mmdb ip_version %d (expected 4 or 6)", meta.IPVersion)
	}

	nodeByteSize := int(meta.RecordSize) / 4
	treeSize64 := int64(meta.NodeCount) * int64(nodeByteSize)
	if treeSize64 < 0 || treeSize64+mmdbDataSeparatorSize > int64(markerOffset) {
		return nil, fmt.Errorf("mmdb search tree size %d exceeds file bounds (metadata at %d)", treeSize64, markerOffset)
	}

	snap := &mmdbSnapshot{
		data:             data,
		metadata:         meta,
		nodeCount:        meta.NodeCount,
		recordSize:       meta.RecordSize,
		nodeByteSize:     nodeByteSize,
		treeSize:         int(treeSize64),
		dataSectionStart: int(treeSize64) + mmdbDataSeparatorSize,
		dataSectionEnd:   markerOffset,
	}

	if meta.IPVersion == 6 {
		snap.ipv4Start = snap.findIPv4StartNode()
	}

	return snap, nil
}

func parseMMDBMetadata(m map[string]any) (MMDBMetadata, error) {
	var meta MMDBMetadata
	if v, ok := asUint64(m["binary_format_major_version"]); ok {
		meta.BinaryFormatMajorVersion = uint16(v)
	}
	if v, ok := asUint64(m["binary_format_minor_version"]); ok {
		meta.BinaryFormatMinorVersion = uint16(v)
	}
	if v, ok := asUint64(m["build_epoch"]); ok {
		meta.BuildEpoch = v
	}
	if v, ok := m["database_type"].(string); ok {
		meta.DatabaseType = v
	}
	if v, ok := asUint64(m["ip_version"]); ok {
		meta.IPVersion = uint16(v)
	}
	if v, ok := asUint64(m["node_count"]); ok {
		meta.NodeCount = uint32(v)
	}
	if v, ok := asUint64(m["record_size"]); ok {
		meta.RecordSize = uint16(v)
	}
	if desc, ok := m["description"].(map[string]any); ok {
		meta.Description = make(map[string]string, len(desc))
		for k, val := range desc {
			if s, ok := val.(string); ok {
				meta.Description[k] = s
			}
		}
	}
	if langs, ok := m["languages"].([]any); ok {
		meta.Languages = make([]string, 0, len(langs))
		for _, val := range langs {
			if s, ok := val.(string); ok {
				meta.Languages = append(meta.Languages, s)
			}
		}
	}
	return meta, nil
}

func asUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint16:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	case int32:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	default:
		return 0, false
	}
}

func (s *mmdbSnapshot) findIPv4StartNode() uint32 {
	node := uint32(0)
	for i := 0; i < 96 && node < s.nodeCount; i++ {
		node = s.readNode(node, 0)
	}
	return node
}

func (s *mmdbSnapshot) readNode(node uint32, bit byte) uint32 {
	off := int(node) * s.nodeByteSize
	b := s.data[off : off+s.nodeByteSize]

	switch s.recordSize {
	case 24:
		if bit == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
	case 28:
		if bit == 0 {
			return uint32(b[3]>>4)<<24 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	case 32:
		if bit == 0 {
			return binary.BigEndian.Uint32(b[0:4])
		}
		return binary.BigEndian.Uint32(b[4:8])
	default:
		return s.nodeCount
	}
}

func (s *mmdbSnapshot) lookupRecord(ip netip.Addr) (uint32, bool, error) {
	var bytesSlice []byte
	var node uint32

	if ip.Is4() {
		a4 := ip.As4()
		bytesSlice = a4[:]
		if s.metadata.IPVersion == 6 {
			node = s.ipv4Start
		}
	} else {
		if s.metadata.IPVersion == 4 {
			return 0, false, nil
		}
		a16 := ip.As16()
		bytesSlice = a16[:]
	}

	bitCount := len(bytesSlice) * 8
	for i := 0; i < bitCount; i++ {
		if node >= s.nodeCount {
			break
		}
		bit := (bytesSlice[i>>3] >> uint(7-(i&7))) & 1
		node = s.readNode(node, bit)
	}

	if node == s.nodeCount {
		return 0, false, nil
	}
	if node > s.nodeCount {
		return node, true, nil
	}
	return 0, false, fmt.Errorf("mmdb search tree ended on internal node %d (nodeCount=%d)", node, s.nodeCount)
}

func (s *mmdbSnapshot) decodeCountryISO(offset int) (string, error) {
	return decodeCountryISOFromMap(s.data, s.dataSectionStart, s.dataSectionEnd, offset, 0)
}

func decodeCountryISOFromMap(data []byte, base, limit, offset, depth int) (string, error) {
	if depth > mmdbMaxDecodeDepth {
		return "", errors.New("mmdb max decode depth exceeded")
	}
	if offset < base || offset >= limit {
		return "", fmt.Errorf("mmdb offset %d out of bounds [%d, %d)", offset, base, limit)
	}

	typeNum, size, next, err := decodeControl(data, limit, offset)
	if err != nil {
		return "", err
	}

	if typeNum == mmdbTypePointer {
		ptrOffset, _, err := decodePointer(data, base, limit, offset)
		if err != nil {
			return "", err
		}
		return decodeCountryISOFromMap(data, base, limit, ptrOffset, depth+1)
	}

	if typeNum != mmdbTypeMap {
		return "", fmt.Errorf("mmdb expected map record, got type %d", typeNum)
	}

	var countryISO string
	var registeredISO string

	pos := next
	for i := 0; i < size; i++ {
		key, afterKey, err := decodeStringField(data, base, limit, pos, depth+1)
		if err != nil {
			return "", err
		}
		pos = afterKey

		switch key {
		case "country":
			iso, afterVal, err := decodeISOFromSubmap(data, base, limit, pos, depth+1)
			if err != nil {
				return "", err
			}
			countryISO = iso
			pos = afterVal
			if countryISO != "" {
				return countryISO, nil
			}
		case "registered_country":
			iso, afterVal, err := decodeISOFromSubmap(data, base, limit, pos, depth+1)
			if err != nil {
				return "", err
			}
			registeredISO = iso
			pos = afterVal
		default:
			afterVal, err := skipMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return "", err
			}
			pos = afterVal
		}
	}

	if countryISO != "" {
		return countryISO, nil
	}
	return registeredISO, nil
}

func decodeISOFromSubmap(data []byte, base, limit, offset, depth int) (string, int, error) {
	if depth > mmdbMaxDecodeDepth {
		return "", 0, errors.New("mmdb max decode depth exceeded")
	}
	if offset < base || offset >= limit {
		return "", 0, fmt.Errorf("mmdb offset %d out of bounds [%d, %d)", offset, base, limit)
	}

	typeNum, size, next, err := decodeControl(data, limit, offset)
	if err != nil {
		return "", 0, err
	}

	if typeNum == mmdbTypePointer {
		ptrOffset, afterPtr, err := decodePointer(data, base, limit, offset)
		if err != nil {
			return "", 0, err
		}
		iso, _, err := decodeISOFromSubmap(data, base, limit, ptrOffset, depth+1)
		if err != nil {
			return "", 0, err
		}
		return iso, afterPtr, nil
	}

	if typeNum != mmdbTypeMap {
		afterVal, err := skipMMDBValue(data, base, limit, offset, depth+1)
		return "", afterVal, err
	}

	var iso string
	pos := next
	for i := 0; i < size; i++ {
		key, afterKey, err := decodeStringField(data, base, limit, pos, depth+1)
		if err != nil {
			return "", 0, err
		}
		pos = afterKey

		if key == "iso_code" {
			val, afterVal, err := decodeStringField(data, base, limit, pos, depth+1)
			if err != nil {
				return "", 0, err
			}
			iso = val
			pos = afterVal
		} else {
			afterVal, err := skipMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return "", 0, err
			}
			pos = afterVal
		}
	}

	return iso, pos, nil
}

func decodeStringField(data []byte, base, limit, offset, depth int) (string, int, error) {
	if depth > mmdbMaxDecodeDepth {
		return "", 0, errors.New("mmdb max decode depth exceeded")
	}
	if offset < base || offset >= limit {
		return "", 0, fmt.Errorf("mmdb offset %d out of bounds [%d, %d)", offset, base, limit)
	}

	typeNum, size, next, err := decodeControl(data, limit, offset)
	if err != nil {
		return "", 0, err
	}

	if typeNum == mmdbTypePointer {
		ptrOffset, afterPtr, err := decodePointer(data, base, limit, offset)
		if err != nil {
			return "", 0, err
		}
		val, _, err := decodeStringField(data, base, limit, ptrOffset, depth+1)
		if err != nil {
			return "", 0, err
		}
		return val, afterPtr, nil
	}

	if typeNum != mmdbTypeUTF8String {
		return "", 0, fmt.Errorf("mmdb expected utf8_string, got type %d", typeNum)
	}
	end := next + size
	if end > limit {
		return "", 0, fmt.Errorf("mmdb utf8_string exceeds bounds (%d > %d)", end, limit)
	}
	return string(data[next:end]), end, nil
}

func skipMMDBValue(data []byte, base, limit, offset, depth int) (int, error) {
	if depth > mmdbMaxDecodeDepth {
		return 0, errors.New("mmdb max decode depth exceeded")
	}
	if offset < base || offset >= limit {
		return 0, fmt.Errorf("mmdb offset %d out of bounds [%d, %d)", offset, base, limit)
	}

	typeNum, size, next, err := decodeControl(data, limit, offset)
	if err != nil {
		return 0, err
	}

	switch typeNum {
	case mmdbTypePointer:
		_, afterPtr, err := decodePointer(data, base, limit, offset)
		return afterPtr, err
	case mmdbTypeBool, mmdbTypeEndMarker:
		return next, nil
	case mmdbTypeMap:
		pos := next
		for i := 0; i < size; i++ {
			pos, err = skipMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return 0, err
			}
			pos, err = skipMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return 0, err
			}
		}
		return pos, nil
	case mmdbTypeArray:
		pos := next
		for i := 0; i < size; i++ {
			pos, err = skipMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return 0, err
			}
		}
		return pos, nil
	default:
		end := next + size
		if end > limit {
			return 0, fmt.Errorf("mmdb value of type %d exceeds bounds (%d > %d)", typeNum, end, limit)
		}
		return end, nil
	}
}

func decodeMMDBValue(data []byte, base, limit, offset, depth int) (any, int, error) {
	if depth > mmdbMaxDecodeDepth {
		return nil, 0, errors.New("mmdb max decode depth exceeded")
	}
	if offset < base || offset >= limit {
		return nil, 0, fmt.Errorf("mmdb offset %d out of bounds [%d, %d)", offset, base, limit)
	}

	typeNum, size, next, err := decodeControl(data, limit, offset)
	if err != nil {
		return nil, 0, err
	}

	switch typeNum {
	case mmdbTypePointer:
		ptrOffset, afterPtr, err := decodePointer(data, base, limit, offset)
		if err != nil {
			return nil, 0, err
		}
		val, _, err := decodeMMDBValue(data, base, limit, ptrOffset, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return val, afterPtr, nil

	case mmdbTypeUTF8String:
		end := next + size
		if end > limit {
			return nil, 0, fmt.Errorf("mmdb utf8_string exceeds bounds")
		}
		return string(data[next:end]), end, nil

	case mmdbTypeDouble:
		if size != 8 || next+8 > limit {
			return nil, 0, fmt.Errorf("mmdb invalid double size %d", size)
		}
		return math.Float64frombits(binary.BigEndian.Uint64(data[next : next+8])), next + 8, nil

	case mmdbTypeFloat:
		if size != 4 || next+4 > limit {
			return nil, 0, fmt.Errorf("mmdb invalid float size %d", size)
		}
		return math.Float32frombits(binary.BigEndian.Uint32(data[next : next+4])), next + 4, nil

	case mmdbTypeBytes:
		end := next + size
		if end > limit {
			return nil, 0, fmt.Errorf("mmdb bytes exceeds bounds")
		}
		out := make([]byte, size)
		copy(out, data[next:end])
		return out, end, nil

	case mmdbTypeUint16:
		if size > 2 || next+size > limit {
			return nil, 0, fmt.Errorf("mmdb invalid uint16 size %d", size)
		}
		return uint16(decodeUint(data[next : next+size])), next + size, nil

	case mmdbTypeUint32:
		if size > 4 || next+size > limit {
			return nil, 0, fmt.Errorf("mmdb invalid uint32 size %d", size)
		}
		return uint32(decodeUint(data[next : next+size])), next + size, nil

	case mmdbTypeInt32:
		if size > 4 || next+size > limit {
			return nil, 0, fmt.Errorf("mmdb invalid int32 size %d", size)
		}
		return int32(decodeUint(data[next : next+size])), next + size, nil

	case mmdbTypeUint64:
		if size > 8 || next+size > limit {
			return nil, 0, fmt.Errorf("mmdb invalid uint64 size %d", size)
		}
		return decodeUint(data[next : next+size]), next + size, nil

	case mmdbTypeUint128:
		if size > 16 || next+size > limit {
			return nil, 0, fmt.Errorf("mmdb invalid uint128 size %d", size)
		}
		var out [16]byte
		copy(out[16-size:], data[next:next+size])
		return out, next + size, nil

	case mmdbTypeBool:
		return size != 0, next, nil

	case mmdbTypeEndMarker:
		return nil, next, nil

	case mmdbTypeMap:
		m := make(map[string]any, size)
		pos := next
		for i := 0; i < size; i++ {
			k, afterKey, err := decodeStringField(data, base, limit, pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			v, afterVal, err := decodeMMDBValue(data, base, limit, afterKey, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[k] = v
			pos = afterVal
		}
		return m, pos, nil

	case mmdbTypeArray:
		arr := make([]any, size)
		pos := next
		for i := 0; i < size; i++ {
			v, afterVal, err := decodeMMDBValue(data, base, limit, pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			arr[i] = v
			pos = afterVal
		}
		return arr, pos, nil

	default:
		return nil, 0, fmt.Errorf("mmdb unsupported data type %d", typeNum)
	}
}

func decodeControl(data []byte, limit, offset int) (typeNum byte, size int, next int, err error) {
	if offset >= limit {
		return 0, 0, 0, fmt.Errorf("mmdb unexpected EOF at offset %d", offset)
	}
	ctrl := data[offset]
	typeNum = ctrl >> 5
	sizeField := int(ctrl & 0x1f)
	pos := offset + 1

	if typeNum == mmdbTypeExtended {
		if pos >= limit {
			return 0, 0, 0, fmt.Errorf("mmdb truncated extended type at offset %d", offset)
		}
		typeNum = 7 + data[pos]
		pos++
	}

	if typeNum == mmdbTypePointer {
		return typeNum, 0, pos, nil
	}
	if typeNum == mmdbTypeBool || typeNum == mmdbTypeEndMarker {
		return typeNum, sizeField, pos, nil
	}

	switch {
	case sizeField < 29:
		size = sizeField
	case sizeField == 29:
		if pos >= limit {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 1-byte size at offset %d", offset)
		}
		size = 29 + int(data[pos])
		pos++
	case sizeField == 30:
		if pos+2 > limit {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 2-byte size at offset %d", offset)
		}
		size = 285 + (int(data[pos])<<8 | int(data[pos+1]))
		pos += 2
	case sizeField == 31:
		if pos+3 > limit {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 3-byte size at offset %d", offset)
		}
		size = 65821 + (int(data[pos])<<16 | int(data[pos+1])<<8 | int(data[pos+2]))
		pos += 3
	}

	return typeNum, size, pos, nil
}

func decodePointer(data []byte, base, limit, offset int) (targetOffset int, afterPtr int, err error) {
	ctrl := data[offset]
	ptrSize := (ctrl >> 3) & 0x03
	v := uint32(ctrl & 0x07)

	var rel uint32
	switch ptrSize {
	case 0:
		if offset+2 > limit {
			return 0, 0, fmt.Errorf("mmdb truncated 1-byte pointer at offset %d", offset)
		}
		rel = (v << 8) | uint32(data[offset+1])
		afterPtr = offset + 2
	case 1:
		if offset+3 > limit {
			return 0, 0, fmt.Errorf("mmdb truncated 2-byte pointer at offset %d", offset)
		}
		rel = ((v << 16) | (uint32(data[offset+1]) << 8) | uint32(data[offset+2])) + 2048
		afterPtr = offset + 3
	case 2:
		if offset+4 > limit {
			return 0, 0, fmt.Errorf("mmdb truncated 3-byte pointer at offset %d", offset)
		}
		rel = ((v << 24) | (uint32(data[offset+1]) << 16) | (uint32(data[offset+2]) << 8) | uint32(data[offset+3])) + 526336
		afterPtr = offset + 4
	case 3:
		if offset+5 > limit {
			return 0, 0, fmt.Errorf("mmdb truncated 4-byte pointer at offset %d", offset)
		}
		rel = binary.BigEndian.Uint32(data[offset+1 : offset+5])
		afterPtr = offset + 5
	}

	targetOffset = base + int(rel)
	if targetOffset < base || targetOffset >= limit {
		return 0, 0, fmt.Errorf("mmdb pointer target %d out of bounds [%d, %d)", targetOffset, base, limit)
	}
	return targetOffset, afterPtr, nil
}

func decodeUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}
