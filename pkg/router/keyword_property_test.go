package router

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func FuzzKeywordFirstMatch(f *testing.F) {
	for _, s := range []string{"", "ababa", "a.a", "文ab 文", "prefix-service-00042.test", strings.Repeat("x", 256) + "ababa"} {
		f.Add(s, uint64(8), uint16(443))
	}
	f.Fuzz(func(t *testing.T, host string, seed uint64, port uint16) {
		if len(host) > 1024 {
			t.Skip()
		}
		rng := rand.New(rand.NewPCG(seed, 17))
		words := []string{"a", "aa", "aba", "ba", "a.", ".a", "文", "文ab", "SERVICE", "service-00042", host}
		rules := make([]customRule, 0, 140)
		for i := 0; i < 140; i++ {
			word := words[rng.IntN(len(words))]
			if word == "" {
				word = "absent"
			}
			kind := ruleDomainKeyword
			if i%4 == 0 {
				kind = []ruleKind{ruleDomain, ruleDomainSuffix, ruleDstPort}[rng.IntN(3)]
			}
			rules = append(rules, customRule{kind: kind, value: word, port: uint16(rng.IntN(2)) * 443, action: Action(rng.IntN(3)), tag: fmt.Sprint(i)})
		}
		ix := buildCustomIndex(rules)
		got, ok := ix.matchDomain(host, port)
		for _, r := range rules {
			if r.matchDomain(host) || r.matchPort(port) {
				if !ok || got != makeDecision(r.action, r.tag) {
					t.Fatalf("first match #%s, got %+v", r.tag, got)
				}
				return
			}
		}
		if ok {
			t.Fatalf("spurious match: %+v", got)
		}
	})
}
