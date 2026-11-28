package enforcer

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

// Enforcer applies or removes IP bans for a given BanPolicy.
type Enforcer interface {
	Sync(ctx context.Context, policy *v1alpha1.BanPolicy, bannedCIDRs []string) error
	Cleanup(ctx context.Context, policy *v1alpha1.BanPolicy) error
}

// NormalizeCIDR converts a bare IP or CIDR string into a canonical CIDR
// (e.g. "203.0.113.42" -> "203.0.113.42/32") and reports whether it is IPv6.
func NormalizeCIDR(raw string) (cidr string, isV6 bool, err error) {
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		masked := prefix.Masked()
		addr := masked.Addr().Unmap()
		bits := masked.Bits()
		// If the original prefix was an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n),
		// adjust prefix length from 128-bit space to 32-bit IPv4 space.
		if masked.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		return netip.PrefixFrom(addr, bits).Masked().String(), addr.Is6(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", false, fmt.Errorf("invalid IP or CIDR %q: %w", raw, err)
	}
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(addr, bits).String(), addr.Is6(), nil
}

// SplitAndSortCIDRs normalizes, deduplicates, and separates IPv4 and IPv6 CIDRs.
func SplitAndSortCIDRs(raw []string) (v4 []string, v6 []string, err error) {
	for _, item := range raw {
		cidr, isV6, err := NormalizeCIDR(item)
		if err != nil {
			return nil, nil, err
		}
		if isV6 {
			v6 = append(v6, cidr)
		} else {
			v4 = append(v4, cidr)
		}
	}
	slices.Sort(v4)
	v4 = slices.Compact(v4)
	slices.Sort(v6)
	v6 = slices.Compact(v6)
	return v4, v6, nil
}
