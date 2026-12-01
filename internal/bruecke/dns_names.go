package bruecke

import (
	"fmt"
	"strings"
)

func normalizeDNSSuffix(raw string) (string, error) {
	name, err := normalizeHostname(raw)
	if err != nil {
		return "", err
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return name, nil
}

func normalizeLocalSearchDomains(raw []string) ([]string, error) {
	seen := make(map[string]bool, len(raw))
	var names []string
	for _, value := range raw {
		name, err := normalizeDNSSuffix(value)
		if err != nil {
			return nil, fmt.Errorf("local search domain %q: %w", value, err)
		}
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return names, nil
}
