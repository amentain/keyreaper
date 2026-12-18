package selfupdate

import (
	"strconv"
	"strings"
)

// Compare orders two versions by semver precedence: -1 if a is older than
// b, 0 if equal, +1 if newer. A leading "v" and build metadata ("+...")
// are ignored; "0.2.0-dev" is older than "0.2.0". A version that is not
// MAJOR.MINOR.PATCH (a development build) is older than any that is.
func Compare(a, b string) int {
	an, ap, aok := parseVersion(a)
	bn, bp, bok := parseVersion(b)
	switch {
	case !aok && !bok:
		return 0
	case !aok:
		return -1
	case !bok:
		return 1
	}
	for i := range an {
		if an[i] != bn[i] {
			return cmp(an[i], bn[i])
		}
	}
	return comparePre(ap, bp)
}

func cmp(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func parseVersion(s string) (nums [3]int, pre string, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	s, _, _ = strings.Cut(s, "+")
	s, pre, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nums, "", false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nums, "", false
		}
		nums[i] = n
	}
	return nums, pre, true
}

// comparePre compares pre-release strings: none is newer than any;
// otherwise dot-separated identifiers, numeric ones as numbers and below
// alphanumeric ones, a longer list winning a tie.
func comparePre(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		if x == y {
			continue
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			return cmp(xn, yn)
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		}
		return strings.Compare(x, y)
	}
	return cmp(len(as), len(bs))
}
