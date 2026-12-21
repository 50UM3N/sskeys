// Package release compares published sskeys and Box SSH API versions.
package release

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Version [3]int

const part = `(0|[1-9][0-9]{0,8})`

var tag = regexp.MustCompile(`^v` + part + `\.` + part + `\.` + part + `$`)

// Parse accepts only canonical stable tags. The digit limit also bounds
// conversions on 32-bit platforms and matches the server's numeric limits.
func Parse(text string) (Version, bool) {
	match := tag.FindStringSubmatch(text)
	var v Version
	if match == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(match[i+1])
	}
	return v, true
}

// CLI also accepts the source build's exact -dev suffix. A development
// build implements its base tag's protocol but can update to the stable tag.
func CLI(text string) (Version, bool) {
	return Parse(strings.TrimSuffix(text, "-dev"))
}

func (v Version) Compare(other Version) int { return slices.Compare(v[:], other[:]) }
