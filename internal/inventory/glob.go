package inventory

import (
	"path/filepath"
	"sort"
)

func globSorted(p string) ([]string, error) {
	m, err := filepath.Glob(p)
	sort.Strings(m)
	return m, err
}
