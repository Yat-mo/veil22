package router

import "slices"

// For large rule sets, look up substrings of the host, not every rule.
// A non-empty word matches iff some offset has its first byte and its length
// and the substring there equals the word. Keeping the smallest original rule
// index for each word and taking min also across the other rule types preserves
// first-match order, even for duplicates and overlapping words.
type keywordIndex struct {
	lengths [256][]int
	first   map[string]int
}

func indexKeywords(rules []customRule, ids []int) *keywordIndex {
	if len(ids) < 64 {
		return nil // tiny lists are cheaper to scan
	}
	k := &keywordIndex{first: make(map[string]int, len(ids))}
	for _, i := range ids {
		s := rules[i].value
		if len(s) == 0 { // not emitted by the parser; retain linear semantics
			return nil
		}
		if _, exists := k.first[s]; !exists {
			k.first[s] = i
			sizes := k.lengths[s[0]]
			if j, found := slices.BinarySearch(sizes, len(s)); !found {
				k.lengths[s[0]] = slices.Insert(sizes, j, len(s))
			}
		}
	}
	return k
}

func (k *keywordIndex) earliest(host string, best int) int {
	for off := 0; off < len(host) && best != 0; off++ {
		rest := host[off:]
		for _, n := range k.lengths[rest[0]] {
			if n > len(rest) {
				break
			}
			if i, ok := k.first[rest[:n]]; ok && i < best {
				best = i
			}
		}
	}
	return best
}
