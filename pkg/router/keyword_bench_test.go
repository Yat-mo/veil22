package router

import (
	"fmt"
	"slices"
	"testing"
)

// A second, heterogeneous fixture: model the checked-in domain vocabulary
// as keywords (not an assertion that users actually configure it that way).
func BenchmarkKeywordDomainCorpus(b *testing.B) {
	loadTables()
	keys := make([]string, 0, len(builtinDomains))
	for k := range builtinDomains {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) == 0 {
		b.Fatal("empty vocabulary")
	}
	o := DefaultOptions()
	hosts := make([]string, 0, 2*len(keys))
	for i, k := range keys {
		o.CustomRules = append(o.CustomRules, "DOMAIN-KEYWORD,"+k+",REJECT")
		hosts = append(hosts, "www."+k, fmt.Sprintf("unlisted-%04d.fixture.test", i))
	}
	r := NewWithOptions(ModeRule, nil, o)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = r.DecideDomain(hosts[i%len(hosts)])
	}
	b.ReportMetric(float64(len(keys)), "words")
}

func BenchmarkAppKeywordRouting(b *testing.B) {
	for _, n := range []int{0, 16, 1000, 10000} {
		o := DefaultOptions()
		for i := 0; i < n; i++ {
			o.CustomRules = append(o.CustomRules, fmt.Sprintf("DOMAIN-KEYWORD,service-%05d,REJECT", i))
		}
		rt := NewWithOptions(ModeRule, nil, o)
		last := fmt.Sprintf("cdn.service-%05d.example.net", n-1)
		hosts := []string{"news.example.org", last, "img.service-00000.example.net", "media.example.net"}
		b.Run(fmt.Sprintf("rules_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = rt.DecideDomain(hosts[i%len(hosts)])
			}
		})
		if n > 0 {
			b.Run(fmt.Sprintf("reload_%d", n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					rt.SetOptions(o)
				}
			})
		}
	}
}
