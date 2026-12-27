package intel

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
)

// AllowLocalFetchEnv lets tests (and operators with on-box or RFC1918 feeds)
// opt into loopback and private destinations. Link-local, unspecified,
// multicast, and cloud-metadata addresses stay blocked even when this is set.
const AllowLocalFetchEnv = "ARTEX_INTEL_ALLOW_LOCAL"

func allowLocalFetch() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalFetchEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedFetchIP reports whether ip is in a range the intel fetcher must not
// contact: private, loopback, link-local, unspecified, multicast, and well-known
// cloud metadata endpoints. IPv4-mapped IPv6 is unwrapped first so
// ::ffff:127.0.0.1 cannot bypass the check.
func isBlockedFetchIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || isCloudMetadataIP(ip) {
		return true
	}
	if allowLocalFetch() {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func isCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// AWS/GCP/Azure IMDS, and Alibaba Cloud metadata.
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
		if v4[0] == 100 && v4[1] == 100 && v4[2] == 100 && v4[3] == 200 {
			return true
		}
		return false
	}
	// AWS IMDSv2 IPv6 unique-local metadata address.
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

func lookupFetchIPs(host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("feed host %q could not be resolved: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("feed host %q resolved to no addresses", host)
	}
	return ips, nil
}

// validateFetchURL rejects non-http(s) URLs and any host whose literal or
// resolved addresses fall in a blocked range.
func validateFetchURL(u *url.URL) error {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("feed URL must be absolute http(s)")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("feed URL must be absolute http(s)")
	}
	ips, err := lookupFetchIPs(host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if isBlockedFetchIP(ip) {
			return fmt.Errorf("feed URL resolves to a blocked address")
		}
	}
	return nil
}

func validateFetchURLString(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("feed URL must be absolute http(s)")
	}
	return validateFetchURL(u)
}

// blockInternalFetchDial is the Transport Control hook. It inspects the address
// actually being connected to, which closes DNS-rebinding and redirect gaps
// that a URL-only check would miss.
func blockInternalFetchDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("feed dial address %q is not an IP", host)
	}
	if isBlockedFetchIP(ip) {
		return fmt.Errorf("feed dial to blocked address is not allowed")
	}
	return nil
}

func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// sameOrigin reports whether two URLs share scheme, host, and port.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		originPort(a) == originPort(b)
}

func resolveAgainst(base *url.URL, raw string) (*url.URL, error) {
	ref, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if base == nil {
		return ref, nil
	}
	return base.ResolveReference(ref), nil
}
