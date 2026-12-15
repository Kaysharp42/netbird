package http

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	errBlocked = errors.New("blocked")
	errOffline = errors.New("not connected")
	label      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	numeric    = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
)

func allowedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 0 || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) {
			return false
		}
	}
	return ip != netip.MustParseAddr("100.100.100.200") && ip != netip.MustParseAddr("fd00:ec2::254")
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return false
		}
		if ip.Is4In6() {
			return canonicalIPv6(ip) == host && allowedIP(ip)
		}
		return ip.String() == host && allowedIP(ip)
	}
	if len(host) > 253 || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	parts := strings.Split(host, ".")
	for _, s := range parts {
		if !label.MatchString(s) {
			return false
		}
	}
	return !numeric.MatchString(parts[len(parts)-1])
}

// canonicalIPv6 formats the WHATWG URL IPv6 serialization. netip formats
// IPv4-mapped addresses in dotted form, while browsers canonicalize them to
// lowercase hex groups (::ffff:c000:201).
func canonicalIPv6(ip netip.Addr) string {
	b := ip.As16()
	var groups [8]uint16
	for i := range groups {
		groups[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	bestStart, bestLen := -1, 0
	for i := 0; i < len(groups); {
		if groups[i] != 0 {
			i++
			continue
		}
		j := i
		for j < len(groups) && groups[j] == 0 {
			j++
		}
		if j-i > bestLen {
			bestStart, bestLen = i, j-i
		}
		i = j
	}
	if bestLen < 2 {
		bestStart = -1
	}
	var sb strings.Builder
	for i := 0; i < len(groups); {
		if i == bestStart {
			sb.WriteString("::")
			i += bestLen
			continue
		}
		if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "::") {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatUint(uint64(groups[i]), 16))
		i++
	}
	return sb.String()
}

func destination(raw string) (*url.URL, bool) {
	if strings.ContainsAny(raw, `\#`) || !printable(raw) || strings.Contains(raw, " ") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.String() != raw || !validHost(u.Hostname()) ||
		(u.Scheme != "https" && u.Scheme != "http") || strings.HasSuffix(u.Host, ":") ||
		strings.Contains(u.Host, "%") || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") ||
		strings.HasPrefix(u.Host, "[") != strings.Contains(u.Hostname(), ":") {
		return nil, false
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, false
	}
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 || p[0] == '0' {
			return nil, false
		}
		if (u.Scheme == "http" && port == 80) || (u.Scheme == "https" && port == 443) {
			return nil, false
		}
	}
	return u, true
}

func originOf(u *url.URL) string {
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port == "" || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		return u.Scheme + "://" + host
	}
	return u.Scheme + "://" + host + ":" + port
}

type route struct {
	deny    map[string]bool
	lookup  func(context.Context, string) ([]string, error)
	connect func(context.Context, netip.AddrPort) (net.Conn, error)
}

func (r route) dial(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !validHost(host) || r.deny[host] {
		return nil, errBlocked
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, errBlocked
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deniedIPs, err := r.protectedIPs(ctx)
	if err != nil {
		return nil, err
	}
	answers := []string{host}
	if _, err := netip.ParseAddr(host); err != nil {
		if r.lookup == nil {
			return nil, errBlocked
		}
		answers, err = r.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	var selected netip.Addr
	for _, answer := range answers {
		ip, err := netip.ParseAddr(answer)
		ip = ip.Unmap()
		if err != nil || !allowedIP(ip) || r.deny[ip.String()] || deniedIPs[ip] {
			return nil, errBlocked
		}
		if !selected.IsValid() {
			selected = ip
		}
	}
	if !selected.IsValid() {
		return nil, errBlocked
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.connect(ctx, netip.AddrPortFrom(selected, uint16(p)))
}

// protectedIPs resolves protected hostnames through the same netstack
// resolver used for the target. A target answer sharing an address with a
// protected endpoint is denied, so hostname aliases and CNAMEs cannot bypass
// the hostname block. Resolution failures fail closed; NXDOMAIN means there
// is no address to deny.
func (r route) protectedIPs(ctx context.Context) (map[netip.Addr]bool, error) {
	var denied map[netip.Addr]bool
	for name := range r.deny {
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		if r.lookup == nil {
			return nil, errBlocked
		}
		answers, err := r.lookup(ctx, name)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				continue
			}
			return nil, errBlocked
		}
		for _, answer := range answers {
			ip, err := netip.ParseAddr(answer)
			if err != nil || !ip.IsValid() {
				return nil, errBlocked
			}
			if denied == nil {
				denied = make(map[netip.Addr]bool)
			}
			denied[ip.Unmap()] = true
		}
	}
	return denied, nil
}
