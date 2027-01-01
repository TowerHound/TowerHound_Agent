package system

import (
	"cmp"
	"strings"
)

// compareVersions orders versions and kernel releases the way rpm does: runs of digits as numbers, runs of letters as
// text, a number above letters, "~" below everything. It is only used to order what one distribution made; whether an
// update exists is always the answer of the package manager.
func compareVersions(a, b string) int {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	alpha := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	for {
		a = strings.TrimLeftFunc(a, separator)
		b = strings.TrimLeftFunc(b, separator)
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		switch {
		case at && bt:
			a, b = a[1:], b[1:]
			continue
		case at:
			return -1
		case bt:
			return 1
		case a == "" || b == "":
			return cmp.Compare(len(a), len(b))
		}
		kind := alpha
		if digit(a[0]) {
			kind = digit
		}
		x, y := run(a, kind), run(b, kind)
		if y == "" { // different kinds
			if digit(a[0]) {
				return 1
			}
			return -1
		}
		a, b = a[len(x):], b[len(y):]
		if digit(x[0]) {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if c := cmp.Compare(len(x), len(y)); c != 0 {
				return c
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
}

func separator(r rune) bool {
	return r != '~' && !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
}

func run(s string, kind func(byte) bool) string {
	n := 0
	for n < len(s) && kind(s[n]) {
		n++
	}
	return s[:n]
}
