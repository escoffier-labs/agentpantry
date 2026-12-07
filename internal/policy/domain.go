package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode"
)

// Domain is an allow/deny policy over cookie host names.
type Domain struct {
	Allow []string `toml:"allow"`
	Deny  []string `toml:"deny"`
}

// Validate rejects domain entries that can never match a host as browsers
// store it. Such an entry is harmless in allow (nothing syncs) but silently
// disables a deny, so it is a load error in both lists.
func (d Domain) Validate() error {
	for _, item := range []struct {
		name    string
		entries []string
	}{{"domains.allow", d.Allow}, {"domains.deny", d.Deny}} {
		for _, entry := range item.entries {
			if reason := domainEntryProblem(entry); reason != "" {
				return fmt.Errorf("invalid %s entry %q: %s", item.name, entry, reason)
			}
		}
	}
	return nil
}

// domainEntryProblem returns why entry is not a usable policy entry, or "" when
// it is. The reason ends with a corrected form only when that form is valid.
func domainEntryProblem(entry string) string {
	if strings.TrimSpace(entry) == "" {
		return "must not be empty"
	}
	if validDomainEntry(entry) {
		return ""
	}
	if canonical, ok := canonicalIPv6Entry(entry); ok {
		return fmt.Sprintf("an IPv6 address must be in the form a browser stores, with no zone; did you mean %q?", canonical)
	}
	reason := "must be a host name of lowercase letters, digits, '-' and '_' in labels separated by single dots"
	trimmed := strings.TrimPrefix(entry, ".")
	switch {
	case strings.IndexFunc(entry, unicode.IsSpace) >= 0:
		reason = "whitespace is not allowed"
	case strings.IndexFunc(entry, func(r rune) bool { return r > unicode.MaxASCII }) >= 0:
		reason = "only ASCII is allowed; write an internationalized name in its punycode (xn--) form"
	case strings.IndexFunc(entry, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0:
		reason = "uppercase is not allowed"
	case strings.Contains(entry, "*"):
		reason = "wildcards are not allowed; a bare name already covers its subdomains"
	case strings.ContainsAny(entry, "/:"):
		reason = "schemes, ports and paths are not allowed; use a bare host name"
	case strings.HasPrefix(trimmed, "."):
		reason = "at most one leading dot is allowed"
	case strings.HasSuffix(entry, "."):
		reason = "a trailing dot is not allowed"
	}
	if fixed := normalizeDomainEntry(entry); fixed != "" && fixed != entry && validDomainEntry(fixed) {
		reason += fmt.Sprintf("; did you mean %q?", fixed)
	}
	return reason
}

// validDomainEntry reports whether entry has a shape a stored host can take: an
// optional single leading dot followed by lowercase ASCII labels, or a canonical
// IPv6 literal with or without brackets (cookie hosts keep the brackets,
// localStorage origins drop them).
func validDomainEntry(entry string) bool {
	if isCanonicalIPv6(entry) {
		return true
	}
	host := strings.TrimPrefix(entry, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			allowed := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !allowed {
				return false
			}
		}
	}
	// A host whose last label is a number is an IPv4 address to a browser,
	// which stores it as four plain decimal parts. Shorthand such as 127.1,
	// 2130706433 or 0x7f000001 is never stored, so it can never match.
	if isIPv4Number(labels[len(labels)-1]) {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is4() && addr.String() == host
	}
	return true
}

// isIPv4Number reports whether label is a number in a form a URL parser reads
// as part of an IPv4 address: decimal digits, or hex after a 0x prefix.
func isIPv4Number(label string) bool {
	digits, isHex := label, false
	if strings.HasPrefix(label, "0x") {
		digits, isHex = label[2:], true
	} else if label == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		digit := c >= '0' && c <= '9' || isHex && c >= 'a' && c <= 'f'
		if !digit {
			return false
		}
	}
	return true
}

func isCanonicalIPv6(entry string) bool {
	if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
		entry = entry[1 : len(entry)-1]
	}
	addr, err := netip.ParseAddr(entry)
	return err == nil && addr.Is6() && addr.Zone() == "" && browserIPv6(addr) == entry
}

// browserIPv6 renders addr the way a URL host is serialized. That is the
// address's usual text form, except that an IPv4-mapped address stays in hex
// (::ffff:7f00:1), where netip prints dotted decimal.
func browserIPv6(addr netip.Addr) string {
	if !addr.Is4In6() {
		return addr.String()
	}
	b := addr.As16()
	return fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
}

// canonicalIPv6Entry returns the accepted spelling of an IPv6 entry that
// parses but is not in that form, keeping the entry's brackets.
func canonicalIPv6Entry(entry string) (string, bool) {
	inner, bracketed := entry, false
	if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
		inner, bracketed = entry[1:len(entry)-1], true
	}
	addr, err := netip.ParseAddr(inner)
	if err != nil || !addr.Is6() {
		return "", false
	}
	canonical := browserIPv6(addr.WithZone(""))
	if bracketed {
		canonical = "[" + canonical + "]"
	}
	return canonical, true
}

// normalizeDomainEntry applies every common repair at once so a suggested
// correction is never itself invalid for a second reason. It returns "" when
// no repair is safe to suggest: userinfo ("user@host") makes the real host
// ambiguous, and a glob such as "*bank.com" covers hosts a bare name does not.
func normalizeDomainEntry(entry string) string {
	s := strings.ToLower(strings.TrimSpace(entry))
	if strings.Contains(s, "@") {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "*.") {
		s = s[1:]
	}
	if strings.Contains(s, "*") {
		return ""
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 && isPort(s[i+1:]) {
		s = s[:i]
	}
	lead := ""
	if strings.HasPrefix(s, ".") {
		lead = "."
	}
	return lead + strings.Trim(s, ".")
}

func isPort(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func matches(host, entry string) bool {
	host = strings.TrimPrefix(host, ".")
	entry = strings.TrimPrefix(entry, ".")
	if host == entry {
		return true
	}
	return strings.HasSuffix(host, "."+entry)
}

func anyMatch(host string, entries []string) bool {
	for _, e := range entries {
		if matches(host, e) {
			return true
		}
	}
	return false
}

// Permit reports whether cookies for host may sync. Deny overrides Allow.
func (d Domain) Permit(host string) bool {
	if anyMatch(host, d.Deny) {
		return false
	}
	return anyMatch(host, d.Allow)
}
