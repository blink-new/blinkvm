// Package wordcount counts words in text.
package wordcount

import "strings"

// Count returns how many times each lowercased word appears in text.
func Count(text string) map[string]int {
	counts := map[string]int{}
	for _, w := range strings.Fields(strings.ToLower(text)) {
		w = strings.Trim(w, ".,;:!?\"'()")
		if w != "" {
			counts[w]++
		}
	}
	return counts
}
