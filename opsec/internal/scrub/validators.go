package scrub

import (
	"net"
	"net/mail"
	"regexp"
	"strings"
)

// RE2-safe core PII patterns paired with pure-Go checksum/format validators.
var (
	reCreditCard = regexp.MustCompile(`\b(?:3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|(?:4\d{3}|5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{3,4}){2,3})\b`)
	reIBAN       = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b`)
	reUSSSN      = regexp.MustCompile(`\b\d{3}[- .]\d{2}[- .]\d{4}\b`)
	reMAC        = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b`)
	reEmail      = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rePhone      = regexp.MustCompile(`(?:(?:\+|\b00)[1-9]\d{0,2}[\s.-])?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3,4}[\s.-]\d{4}\b`)
	reIPv6       = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`)
)

// ValidateLuhn verifies a credit card number using the Luhn mod-10 checksum.
func ValidateLuhn(s string) bool {
	digits := make([]int, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		digits = append(digits, int(c-'0'))
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	// Reject all-identical digits (e.g. 0000...0000).
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}

	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// ValidateIBAN verifies an International Bank Account Number using ISO 7064 mod-97.
func ValidateIBAN(s string) bool {
	var clean strings.Builder
	clean.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
		clean.WriteByte(c)
	}
	iban := clean.String()
	if len(iban) < 15 || len(iban) > 34 {
		return false
	}
	// First 2 chars must be country letters, next 2 must be check digits.
	if iban[0] < 'A' || iban[0] > 'Z' || iban[1] < 'A' || iban[1] > 'Z' {
		return false
	}
	if iban[2] < '0' || iban[2] > '9' || iban[3] < '0' || iban[3] > '9' {
		return false
	}

	// Move first 4 characters to the end and compute mod 97 iteratively.
	rearranged := iban[4:] + iban[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			val := int(c-'A') + 10
			rem = (rem*100 + val) % 97
		}
	}
	return rem == 1
}

// ValidateUSSSN checks US Social Security Number format and invalid SSA area/group/serial rules.
func ValidateUSSSN(s string) bool {
	var delim byte
	var digits [9]byte
	dIdx := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '.' || c == ' ' {
			if delim == 0 {
				delim = c
			} else if delim != c {
				return false // mismatched delimiters
			}
			continue
		}
		if c < '0' || c > '9' || dIdx >= 9 {
			return false
		}
		digits[dIdx] = c
		dIdx++
	}
	if dIdx != 9 {
		return false
	}

	// Reject all-same-digit SSNs.
	allSame := true
	for i := 1; i < 9; i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}

	area := string(digits[0:3])
	group := string(digits[3:5])
	serial := string(digits[5:9])

	// Area 000, 666, and 900-999 are never issued by the SSA.
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	if group == "00" || serial == "0000" {
		return false
	}
	// Known advertising/placeholder SSNs.
	full := string(digits[:])
	if full == "987654320" || full == "078051120" {
		return false
	}
	return true
}

// ValidateIPv4 checks whether s is a valid non-loopback, non-unspecified IPv4 address.
func ValidateIPv4(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified()
}

// ValidateIPv6 checks whether s is a valid non-loopback, non-unspecified IPv6 address.
func ValidateIPv6(s string) bool {
	if !strings.Contains(s, ":") {
		return false
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() != nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified()
}

// ValidateMAC checks whether s is a valid IEEE 802 MAC address.
func ValidateMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	if err != nil {
		return false
	}
	// Reject all-zero or broadcast MACs to reduce noise.
	allZero, allFF := true, true
	for _, b := range hw {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF
}

// ValidateEmail checks whether s is a syntactically valid email address.
func ValidateEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 {
		return false
	}
	domain := s[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	return dot > 0 && len(domain)-dot-1 >= 2
}

// ValidatePhone checks whether s is a plausible phone number (10-15 digits, not an IP, dotted quad, or date).
func ValidatePhone(s string) bool {
	if net.ParseIP(s) != nil {
		return false
	}
	// Reject 4-part dot-separated numeric sequences (e.g. 1.202.555.0199, version quads, OIDs).
	if strings.Count(s, ".") >= 3 {
		return false
	}
	digitCount := 0
	var firstDigit byte
	allSame := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			if digitCount == 0 {
				firstDigit = c
			} else if c != firstDigit {
				allSame = false
			}
			digitCount++
		}
	}
	if digitCount < 10 || digitCount > 15 || allSame {
		return false
	}
	return true
}
