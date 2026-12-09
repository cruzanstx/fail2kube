package blocklist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/cruzanstx/fail2kube/internal/enforcer"
)

const maxScannerLineBytes = 1 << 20 // 1 MiB

// ParseCIDRList parses a newline-delimited IP/CIDR threat feed.
//
// Lines may contain full-line or inline comments starting with '#' or ';'
// (supporting Spamhaus DROP, FireHOL netset, and Tor bulk exit list formats).
// Blank and comment-only lines are skipped. Every valid IP/CIDR is normalized
// via enforcer.NormalizeCIDR, deduplicated, and returned in deterministic
// sorted order. Invalid non-empty lines are counted in invalidLines and skipped.
//
// If maxCIDRs > 0 and the number of unique valid CIDRs exceeds maxCIDRs, the
// returned slice is capped to maxCIDRs entries and truncated is set to true.
func ParseCIDRList(r io.Reader, maxCIDRs int) (cidrs []string, truncated bool, invalidLines int, err error) {
	if r == nil {
		return nil, false, 0, errors.New("blocklist: nil reader")
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxScannerLineBytes)

	seen := make(map[string]struct{})

	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		normalized, _, normErr := enforcer.NormalizeCIDR(line)
		if normErr != nil {
			invalidLines++
			continue
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		cidrs = append(cidrs, normalized)
	}
	if err := scanner.Err(); err != nil {
		return nil, false, invalidLines, fmt.Errorf("blocklist: reading CIDR list: %w", err)
	}

	slices.Sort(cidrs)

	if maxCIDRs > 0 && len(cidrs) > maxCIDRs {
		cidrs = cidrs[:maxCIDRs]
		truncated = true
	}

	return cidrs, truncated, invalidLines, nil
}
