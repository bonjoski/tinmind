package ptyrec

import (
	"strings"
)

func filterBlockedEnv(environ []string, patterns []string) ([]string, []string) {
	if len(patterns) == 0 {
		return environ, nil
	}
	filtered := make([]string, 0, len(environ))
	var blockedVals []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			filtered = append(filtered, kv)
			continue
		}
		if matchesAnyEnvPattern(k, patterns) {
			if len(strings.TrimSpace(v)) >= 6 {
				blockedVals = append(blockedVals, v)
			}
			continue
		}
		filtered = append(filtered, kv)
	}
	return filtered, blockedVals
}

func matchesAnyEnvPattern(key string, patterns []string) bool {
	upperKey := strings.ToUpper(strings.TrimSpace(key))
	if upperKey == "" || upperKey == "TINMIND_SESSION_ID" {
		return false
	}
	for _, pat := range patterns {
		upperPat := strings.ToUpper(strings.TrimSpace(pat))
		if upperPat != "" && wildcardMatch(upperPat, upperKey) {
			return true
		}
	}
	return false
}

// wildcardMatch matches '*' against any sequence of characters (including '/').
func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
