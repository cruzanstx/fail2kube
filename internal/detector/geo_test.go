package detector

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// --- Spec-compliant synthetic MMDB v2 builder for tests ---

type testMMDBNode struct {
	children [2]int // >= 0: child node index; -1: empty; <= -2: leaf data index (-(idx+2))
}

type testMMDBBuilder struct {
	ipVersion  uint16
	recordSize uint16
	nodes      []testMMDBNode
	dataBuf    bytes.Buffer
	leafOffs   []int
}

func newTestMMDBBuilder(ipVersion, recordSize uint16) *testMMDBBuilder {
	return &testMMDBBuilder{
		ipVersion:  ipVersion,
		recordSize: recordSize,
		nodes:      []testMMDBNode{{children: [2]int{-1, -1}}},
	}
}

func (b *testMMDBBuilder) addRawData(encoded []byte) int {
	off := b.dataBuf.Len()
	b.dataBuf.Write(encoded)
	return off
}

func (b *testMMDBBuilder) registerLeaf(dataOffset int) int {
	idx := len(b.leafOffs)
	b.leafOffs = append(b.leafOffs, dataOffset)
	return -(idx + 2)
}

func (b *testMMDBBuilder) insertPrefix(cidr string, dataOffset int) {
	p := netip.MustParsePrefix(cidr).Masked()
	var bits []byte
	var totalBits int

	if b.ipVersion == 6 {
		var raw [16]byte
		if p.Addr().Is4() {
			a4 := p.Addr().As4()
			copy(raw[12:], a4[:])
			totalBits = 96 + p.Bits()
		} else {
			raw = p.Addr().As16()
			totalBits = p.Bits()
		}
		bits = raw[:]
	} else {
		a4 := p.Addr().As4()
		bits = a4[:]
		totalBits = p.Bits()
	}

	leaf := b.registerLeaf(dataOffset)
	nodeIdx := 0
	for i := 0; i < totalBits; i++ {
		bit := (bits[i>>3] >> uint(7-(i&7))) & 1
		if i == totalBits-1 {
			b.nodes[nodeIdx].children[bit] = leaf
			return
		}
		next := b.nodes[nodeIdx].children[bit]
		if next < 0 {
			next = len(b.nodes)
			b.nodes = append(b.nodes, testMMDBNode{children: [2]int{-1, -1}})
			b.nodes[nodeIdx].children[bit] = next
		}
		nodeIdx = next
	}
}

func (b *testMMDBBuilder) build() []byte {
	nodeCount := uint32(len(b.nodes))
	resolveVal := func(c int) uint32 {
		if c == -1 {
			return nodeCount
		}
		if c >= 0 {
			return uint32(c)
		}
		leafIdx := -(c + 2)
		return nodeCount + mmdbDataSeparatorSize + uint32(b.leafOffs[leafIdx])
	}

	var out bytes.Buffer
	for _, n := range b.nodes {
		l := resolveVal(n.children[0])
		r := resolveVal(n.children[1])
		switch b.recordSize {
		case 24:
			out.Write([]byte{
				byte(l >> 16), byte(l >> 8), byte(l),
				byte(r >> 16), byte(r >> 8), byte(r),
			})
		case 28:
			mid := byte(((l >> 24) & 0x0f) << 4)
			mid |= byte((r >> 24) & 0x0f)
			out.Write([]byte{
				byte(l >> 16), byte(l >> 8), byte(l),
				mid,
				byte(r >> 16), byte(r >> 8), byte(r),
			})
		case 32:
			var buf [8]byte
			binary.BigEndian.PutUint32(buf[0:4], l)
			binary.BigEndian.PutUint32(buf[4:8], r)
			out.Write(buf[:])
		}
	}

	// 16-byte separator
	out.Write(make([]byte, mmdbDataSeparatorSize))
	// Data section
	out.Write(b.dataBuf.Bytes())
	// Metadata marker
	out.Write(mmdbMetadataMarker)

	// Metadata map
	var meta bytes.Buffer
	writeMMDBMapHeader(&meta, 9)
	writeMMDBString(&meta, "binary_format_major_version")
	writeMMDBUint16(&meta, 2)
	writeMMDBString(&meta, "binary_format_minor_version")
	writeMMDBUint16(&meta, 0)
	writeMMDBString(&meta, "build_epoch")
	writeMMDBUint64(&meta, 1733000000)
	writeMMDBString(&meta, "database_type")
	writeMMDBString(&meta, "GeoLite2-Country-Test")
	writeMMDBString(&meta, "description")
	writeMMDBMapHeader(&meta, 1)
	writeMMDBString(&meta, "en")
	writeMMDBString(&meta, "Synthetic test MMDB")
	writeMMDBString(&meta, "ip_version")
	writeMMDBUint16(&meta, b.ipVersion)
	writeMMDBString(&meta, "languages")
	writeMMDBArrayHeader(&meta, 1)
	writeMMDBString(&meta, "en")
	writeMMDBString(&meta, "node_count")
	writeMMDBUint32(&meta, nodeCount)
	writeMMDBString(&meta, "record_size")
	writeMMDBUint16(&meta, b.recordSize)

	out.Write(meta.Bytes())
	return out.Bytes()
}

func writeMMDBControl(buf *bytes.Buffer, typeNum byte, size int) {
	var sizeBits byte
	var extra []byte
	switch {
	case size < 29:
		sizeBits = byte(size)
	case size < 285:
		sizeBits = 29
		extra = []byte{byte(size - 29)}
	case size < 65821:
		sizeBits = 30
		v := size - 285
		extra = []byte{byte(v >> 8), byte(v)}
	default:
		sizeBits = 31
		v := size - 65821
		extra = []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}

	if typeNum <= 7 {
		buf.WriteByte((typeNum << 5) | sizeBits)
	} else {
		buf.WriteByte(sizeBits) // type 0 = extended
		buf.WriteByte(typeNum - 7)
	}
	if len(extra) > 0 {
		buf.Write(extra)
	}
}

func writeMMDBString(buf *bytes.Buffer, s string) {
	writeMMDBControl(buf, mmdbTypeUTF8String, len(s))
	buf.WriteString(s)
}

func writeMMDBUint16(buf *bytes.Buffer, v uint16) {
	if v == 0 {
		writeMMDBControl(buf, mmdbTypeUint16, 0)
		return
	}
	if v <= 0xff {
		writeMMDBControl(buf, mmdbTypeUint16, 1)
		buf.WriteByte(byte(v))
		return
	}
	writeMMDBControl(buf, mmdbTypeUint16, 2)
	buf.Write([]byte{byte(v >> 8), byte(v)})
}

func writeMMDBUint32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	i := 0
	for i < 4 && b[i] == 0 {
		i++
	}
	writeMMDBControl(buf, mmdbTypeUint32, 4-i)
	buf.Write(b[i:])
}

func writeMMDBUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < 8 && b[i] == 0 {
		i++
	}
	writeMMDBControl(buf, mmdbTypeUint64, 8-i)
	buf.Write(b[i:])
}

func writeMMDBBool(buf *bytes.Buffer, v bool) {
	sizeField := byte(0)
	if v {
		sizeField = 1
	}
	buf.WriteByte(sizeField) // extended type 0 + sizeField
	buf.WriteByte(mmdbTypeBool - 7)
}

func writeMMDBDouble(buf *bytes.Buffer, v float64) {
	writeMMDBControl(buf, mmdbTypeDouble, 8)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], math.Float64bits(v))
	buf.Write(b[:])
}

func writeMMDBMapHeader(buf *bytes.Buffer, count int) {
	writeMMDBControl(buf, mmdbTypeMap, count)
}

func writeMMDBArrayHeader(buf *bytes.Buffer, count int) {
	writeMMDBControl(buf, mmdbTypeArray, count)
}

func writeMMDBPointer(buf *bytes.Buffer, offset int) {
	switch {
	case offset < 2048:
		ctrl := byte(mmdbTypePointer<<5) | byte((offset>>8)&0x07)
		buf.WriteByte(ctrl)
		buf.WriteByte(byte(offset & 0xff))
	case offset < 526336:
		v := offset - 2048
		ctrl := byte(mmdbTypePointer<<5) | (1 << 3) | byte((v>>16)&0x07)
		buf.WriteByte(ctrl)
		buf.WriteByte(byte((v >> 8) & 0xff))
		buf.WriteByte(byte(v & 0xff))
	default:
		ctrl := byte(mmdbTypePointer<<5) | (3 << 3)
		buf.WriteByte(ctrl)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(offset))
		buf.Write(b[:])
	}
}

// buildFixtureMMDB builds a spec-compliant MMDB v2 fixture with CN, US, DE (IPv4 + IPv6),
// pointers for shared keys/submaps, and a registered_country fallback entry.
func buildFixtureMMDB(ipVersion, recordSize uint16) []byte {
	b := newTestMMDBBuilder(ipVersion, recordSize)

	// Shared strings in data section to exercise pointer decoding.
	var tmp bytes.Buffer
	writeMMDBString(&tmp, "country")
	keyCountryOff := b.addRawData(tmp.Bytes())

	tmp.Reset()
	writeMMDBString(&tmp, "iso_code")
	keyISOOff := b.addRawData(tmp.Bytes())

	tmp.Reset()
	writeMMDBString(&tmp, "registered_country")
	keyRegCountryOff := b.addRawData(tmp.Bytes())

	// CN record with extra fields (uint32, bool, array, double) + pointer keys.
	tmp.Reset()
	writeMMDBMapHeader(&tmp, 3)
	writeMMDBString(&tmp, "traits")
	writeMMDBMapHeader(&tmp, 2)
	writeMMDBString(&tmp, "is_anonymous")
	writeMMDBBool(&tmp, false)
	writeMMDBString(&tmp, "confidence")
	writeMMDBDouble(&tmp, 0.99)
	writeMMDBPointer(&tmp, keyCountryOff)
	writeMMDBMapHeader(&tmp, 3)
	writeMMDBString(&tmp, "geoname_id")
	writeMMDBUint32(&tmp, 1814991)
	writeMMDBPointer(&tmp, keyISOOff)
	writeMMDBString(&tmp, "CN")
	writeMMDBString(&tmp, "tags")
	writeMMDBArrayHeader(&tmp, 2)
	writeMMDBString(&tmp, "asia")
	writeMMDBUint16(&tmp, 86)
	writeMMDBString(&tmp, "is_eu")
	writeMMDBBool(&tmp, false)
	cnOff := b.addRawData(tmp.Bytes())

	// US country submap referenced via pointer from the top-level record.
	tmp.Reset()
	writeMMDBMapHeader(&tmp, 2)
	writeMMDBPointer(&tmp, keyISOOff)
	writeMMDBString(&tmp, "US")
	writeMMDBString(&tmp, "geoname_id")
	writeMMDBUint32(&tmp, 6252001)
	usSubmapOff := b.addRawData(tmp.Bytes())

	tmp.Reset()
	writeMMDBMapHeader(&tmp, 1)
	writeMMDBPointer(&tmp, keyCountryOff)
	writeMMDBPointer(&tmp, usSubmapOff)
	usOff := b.addRawData(tmp.Bytes())

	// DE record using only registered_country.iso_code (tests fallback when country is absent).
	tmp.Reset()
	writeMMDBMapHeader(&tmp, 1)
	writeMMDBPointer(&tmp, keyRegCountryOff)
	writeMMDBMapHeader(&tmp, 2)
	writeMMDBString(&tmp, "is_in_european_union")
	writeMMDBBool(&tmp, true)
	writeMMDBPointer(&tmp, keyISOOff)
	writeMMDBString(&tmp, "DE")
	deOff := b.addRawData(tmp.Bytes())

	// Insert IPv4 CIDRs.
	b.insertPrefix("1.2.3.0/24", cnOff)
	b.insertPrefix("8.8.8.0/24", usOff)
	b.insertPrefix("46.4.0.0/16", deOff)

	// Insert IPv6 CIDRs when ip_version == 6.
	if ipVersion == 6 {
		b.insertPrefix("2400:da00::/32", cnOff)
		b.insertPrefix("2001:4860:4860::/48", usOff)
		b.insertPrefix("2a01:4f8::/32", deOff)
	}

	return b.build()
}

func TestMMDBReaderRecordSizesAndLookups(t *testing.T) {
	for _, recordSize := range []uint16{24, 28, 32} {
		t.Run(
			"recordSize_"+string(rune('0'+recordSize/10))+string(rune('0'+recordSize%10)),
			func(t *testing.T) {
				raw := buildFixtureMMDB(6, recordSize)
				reader, err := NewMMDBReader(raw)
				if err != nil {
					t.Fatalf("NewMMDBReader(recordSize=%d): %v", recordSize, err)
				}
				defer reader.Close()

				meta := reader.Metadata()
				if meta.BinaryFormatMajorVersion != 2 || meta.RecordSize != recordSize || meta.IPVersion != 6 {
					t.Fatalf("unexpected metadata: %+v", meta)
				}
				if meta.DatabaseType != "GeoLite2-Country-Test" {
					t.Fatalf("unexpected database_type: %q", meta.DatabaseType)
				}

				tests := []struct {
					name    string
					ip      string
					wantISO string
					wantOK  bool
				}{
					{"ipv4 CN", "1.2.3.45", "CN", true},
					{"ipv4 US (pointer submap)", "8.8.8.8", "US", true},
					{"ipv4 DE (registered_country fallback)", "46.4.12.34", "DE", true},
					{"ipv4-mapped ipv6 CN", "::ffff:1.2.3.99", "CN", true},
					{"ipv4-mapped ipv6 US", "::ffff:8.8.8.4", "US", true},
					{"ipv6 CN", "2400:da00::6666", "CN", true},
					{"ipv6 US", "2001:4860:4860::8888", "US", true},
					{"ipv6 DE", "2a01:4f8:c17:b8f::2", "DE", true},
					{"private ipv4 unmapped", "10.0.0.1", "", false},
					{"rfc1918 192.168 unmapped", "192.168.1.50", "", false},
					{"unmapped public ipv4", "93.184.216.34", "", false},
					{"unmapped ipv6", "2606:2800:220:1::1", "", false},
				}

				for _, tc := range tests {
					t.Run(tc.name, func(t *testing.T) {
						addr := netip.MustParseAddr(tc.ip)
						iso, ok, err := reader.LookupCountry(addr)
						if err != nil {
							t.Fatalf("LookupCountry(%s) error: %v", tc.ip, err)
						}
						if ok != tc.wantOK || iso != tc.wantISO {
							t.Fatalf("LookupCountry(%s) = (%q, %v), want (%q, %v)", tc.ip, iso, ok, tc.wantISO, tc.wantOK)
						}
					})
				}
			},
		)
	}
}

func TestMMDBReaderIPv4OnlyDatabase(t *testing.T) {
	raw := buildFixtureMMDB(4, 24)
	reader, err := NewMMDBReader(raw)
	if err != nil {
		t.Fatalf("NewMMDBReader: %v", err)
	}
	defer reader.Close()

	if iso, ok, err := reader.LookupCountry(netip.MustParseAddr("1.2.3.4")); err != nil || !ok || iso != "CN" {
		t.Fatalf("IPv4 lookup = (%q, %v, %v), want (CN, true, nil)", iso, ok, err)
	}
	if iso, ok, err := reader.LookupCountry(netip.MustParseAddr("::ffff:8.8.8.8")); err != nil || !ok || iso != "US" {
		t.Fatalf("IPv4-mapped lookup = (%q, %v, %v), want (US, true, nil)", iso, ok, err)
	}
	// Native IPv6 in IPv4-only DB must return not found without error.
	if iso, ok, err := reader.LookupCountry(netip.MustParseAddr("2001:4860:4860::8888")); err != nil || ok || iso != "" {
		t.Fatalf("IPv6 in IPv4 DB = (%q, %v, %v), want ('', false, nil)", iso, ok, err)
	}
}

func TestMMDBReaderConcurrentLookupsAndReload(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.mmdb")

	if err := os.WriteFile(dbPath, buildFixtureMMDB(6, 28), 0o600); err != nil {
		t.Fatalf("write initial mmdb: %v", err)
	}

	reader, err := OpenMMDB(dbPath)
	if err != nil {
		t.Fatalf("OpenMMDB: %v", err)
	}

	ips := []netip.Addr{
		netip.MustParseAddr("1.2.3.4"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("46.4.1.1"),
		netip.MustParseAddr("::ffff:1.2.3.9"),
		netip.MustParseAddr("2400:da00::1"),
		netip.MustParseAddr("10.0.0.1"),
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ip := ips[(id+i)%len(ips)]
				_, _, err := reader.LookupCountry(ip)
				if err != nil {
					t.Errorf("concurrent LookupCountry(%s) error: %v", ip, err)
					return
				}
			}
		}(g)
	}

	// Reload concurrently with lookups.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if err := reader.Reload(); err != nil {
				t.Errorf("Reload failed: %v", err)
				return
			}
		}
	}()

	wg.Wait()

	// Closing reader makes subsequent lookups return ErrMMDBClosed.
	if err := reader.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("second Close should be idempotent: %v", err)
	}
	if _, _, err := reader.LookupCountry(netip.MustParseAddr("1.2.3.4")); err != ErrMMDBClosed {
		t.Fatalf("LookupCountry after Close = %v, want ErrMMDBClosed", err)
	}
	if err := reader.Reload(); err != ErrMMDBClosed {
		t.Fatalf("Reload after Close = %v, want ErrMMDBClosed", err)
	}
}

func TestMMDBReaderErrors(t *testing.T) {
	if _, err := NewMMDBReader([]byte("not an mmdb file")); err == nil {
		t.Fatal("expected error for missing metadata marker")
	}
	if _, err := OpenMMDB(filepath.Join(t.TempDir(), "does-not-exist.mmdb")); err == nil {
		t.Fatal("expected error for missing file")
	}

	// Reload on an in-memory reader should fail cleanly.
	reader, err := NewMMDBReader(buildFixtureMMDB(6, 24))
	if err != nil {
		t.Fatalf("NewMMDBReader: %v", err)
	}
	defer reader.Close()
	if err := reader.Reload(); err == nil {
		t.Fatal("expected error calling Reload on in-memory MMDBReader")
	}

	// Invalid netip.Addr returns not found without error.
	if iso, ok, err := reader.LookupCountry(netip.Addr{}); err != nil || ok || iso != "" {
		t.Fatalf("invalid addr = (%q, %v, %v), want ('', false, nil)", iso, ok, err)
	}
}

func TestGeoEvaluatorJSONAndRegex(t *testing.T) {
	eval, err := NewGeoEvaluator(GeoConfig{
		CountryField:          "cf_ipcountry",
		CountryRegex:          `geo=(?P<country>[A-Za-z]{2})\b`,
		DenyCountries:         []string{"cn", "ru"},
		InstantBan:            true,
		BanDurationMultiplier: 4,
	})
	if err != nil {
		t.Fatalf("NewGeoEvaluator: %v", err)
	}
	defer eval.Close()

	// JSON fast path (case-insensitive normalization).
	d := eval.Evaluate(`{"client_ip":"1.2.3.4","cf_ipcountry":"cn"}`, netip.MustParseAddr("1.2.3.4"))
	if !d.Matched || d.Country != "CN" || !d.InstantBan || d.DurationMultiplier != 4 {
		t.Fatalf("unexpected decision for denied JSON country: %+v", d)
	}

	// Allowed country in JSON -> not matched, multiplier stays 1.
	d = eval.Evaluate(`{"client_ip":"8.8.8.8","cf_ipcountry":"us"}`, netip.MustParseAddr("8.8.8.8"))
	if d.Matched || d.Country != "US" || d.InstantBan || d.DurationMultiplier != 1 {
		t.Fatalf("unexpected decision for non-denied JSON country: %+v", d)
	}

	// Regex fallback when line is non-JSON.
	d = eval.Evaluate(`2026-12-04 GET /wp-login.php ip=5.6.7.8 geo=ru status=403`, netip.MustParseAddr("5.6.7.8"))
	if !d.Matched || d.Country != "RU" || !d.InstantBan || d.DurationMultiplier != 4 {
		t.Fatalf("unexpected decision for regex country: %+v", d)
	}

	// Nested JSON field support.
	nestedEval, err := NewGeoEvaluator(GeoConfig{
		CountryField:  "headers.cf-ipcountry",
		DenyCountries: []string{"KP"},
	})
	if err != nil {
		t.Fatalf("NewGeoEvaluator nested: %v", err)
	}
	d = nestedEval.Evaluate(`{"headers":{"cf-ipcountry":"kp"}}`, netip.Addr{})
	if !d.Matched || d.Country != "KP" || d.InstantBan || d.DurationMultiplier != 1 {
		t.Fatalf("unexpected decision for nested JSON country: %+v", d)
	}
}

func TestGeoEvaluatorMMDBFallbackAndAllowCountries(t *testing.T) {
	reader, err := NewMMDBReader(buildFixtureMMDB(6, 24))
	if err != nil {
		t.Fatalf("NewMMDBReader: %v", err)
	}
	defer reader.Close()

	eval, err := NewGeoEvaluatorWithReader(GeoConfig{
		CountryField:          "country_code",
		AllowCountries:        []string{"us", "de"},
		InstantBan:            false,
		BanDurationMultiplier: 3,
	}, reader)
	if err != nil {
		t.Fatalf("NewGeoEvaluatorWithReader: %v", err)
	}

	// Header takes precedence over MMDB (IP is CN in MMDB, but header says US -> allowed).
	d := eval.Evaluate(`{"country_code":"US"}`, netip.MustParseAddr("1.2.3.4"))
	if d.Matched || d.Country != "US" || d.DurationMultiplier != 1 {
		t.Fatalf("header precedence failed: %+v", d)
	}

	// Missing header falls back to MMDB (1.2.3.4 -> CN, not in AllowCountries -> matched).
	d = eval.Evaluate(`plain log line without country`, netip.MustParseAddr("1.2.3.4"))
	if !d.Matched || d.Country != "CN" || d.InstantBan || d.DurationMultiplier != 3 {
		t.Fatalf("MMDB fallback for CN failed: %+v", d)
	}

	// MMDB resolves DE (via registered_country) -> in AllowCountries -> not matched.
	d = eval.Evaluate(``, netip.MustParseAddr("46.4.12.34"))
	if d.Matched || d.Country != "DE" || d.DurationMultiplier != 1 {
		t.Fatalf("MMDB fallback for allowed DE failed: %+v", d)
	}

	// Unknown / private IP -> safe no-op even with AllowCountries configured.
	d = eval.Evaluate(``, netip.MustParseAddr("192.168.1.10"))
	if d.Matched || d.Country != "" || d.InstantBan || d.DurationMultiplier != 1 {
		t.Fatalf("private IP should be no-op: %+v", d)
	}

	// Invalid IP -> safe no-op.
	d = eval.Evaluate(``, netip.Addr{})
	if d.Matched || d.Country != "" || d.DurationMultiplier != 1 {
		t.Fatalf("invalid IP should be no-op: %+v", d)
	}
}

func TestGeoEvaluatorUnconfiguredAndValidation(t *testing.T) {
	// Nil evaluator is a safe no-op.
	var nilEval *GeoEvaluator
	d := nilEval.Evaluate(`{"cf_ipcountry":"CN"}`, netip.MustParseAddr("1.2.3.4"))
	if d.Matched || d.Country != "" || d.DurationMultiplier != 1 {
		t.Fatalf("nil evaluator should be no-op: %+v", d)
	}

	// Empty DenyCountries and AllowCountries is a safe no-op.
	noopEval, err := NewGeoEvaluator(GeoConfig{CountryField: "cf_ipcountry"})
	if err != nil {
		t.Fatalf("NewGeoEvaluator empty: %v", err)
	}
	if noopEval.Enabled() {
		t.Fatal("expected Enabled() == false when no deny/allow countries configured")
	}
	d = noopEval.Evaluate(`{"cf_ipcountry":"CN"}`, netip.MustParseAddr("1.2.3.4"))
	if d.Matched || d.Country != "" || d.DurationMultiplier != 1 {
		t.Fatalf("unconfigured evaluator should be no-op: %+v", d)
	}

	// CountryRegex without (?P<country>...) fails validation.
	if _, err := NewGeoEvaluator(GeoConfig{
		CountryRegex:  `geo=([A-Z]{2})`,
		DenyCountries: []string{"CN"},
	}); err == nil {
		t.Fatal("expected error for CountryRegex missing named capture group")
	}

	// OpenMMDB via GeoConfig.MMDBPath + Reload + Close.
	dbPath := filepath.Join(t.TempDir(), "geo.mmdb")
	if err := os.WriteFile(dbPath, buildFixtureMMDB(6, 24), 0o600); err != nil {
		t.Fatalf("write mmdb: %v", err)
	}
	fileEval, err := NewGeoEvaluator(GeoConfig{
		MMDBPath:      dbPath,
		DenyCountries: []string{"CN"},
		InstantBan:    true,
	})
	if err != nil {
		t.Fatalf("NewGeoEvaluator with MMDBPath: %v", err)
	}
	d = fileEval.Evaluate("", netip.MustParseAddr("::ffff:1.2.3.4"))
	if !d.Matched || d.Country != "CN" || !d.InstantBan || d.DurationMultiplier != 1 {
		t.Fatalf("MMDBPath evaluation failed: %+v", d)
	}
	if err := fileEval.Reload(); err != nil {
		t.Fatalf("fileEval.Reload: %v", err)
	}
	if err := fileEval.Close(); err != nil {
		t.Fatalf("fileEval.Close: %v", err)
	}
}
