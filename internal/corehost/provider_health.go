package corehost

import (
	"fmt"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/config"
	p "github.com/metacubex/mihomo/constant/provider"
)

// Initial failures are logged by mihomo but not returned by ApplyConfig.
// Report what the initialized providers actually contain, not whether the
// download succeeded: a usable cache is fine and an empty list may be valid.
func providerWarnings(cfg *config.Config) []string {
	var proxies, rules []string
	for name, provider := range cfg.Providers {
		if v := provider.VehicleType(); (v == p.HTTP || v == p.File) && provider.Count() == 0 {
			proxies = append(proxies, name)
		}
	}
	for name, provider := range cfg.RuleProviders {
		if v := provider.VehicleType(); (v == p.HTTP || v == p.File) && provider.Count() == 0 {
			rules = append(rules, name)
		}
	}
	var warnings []string
	warn := func(message string, names []string) {
		if len(names) == 0 {
			return
		}
		slices.Sort(names)
		warnings = append(warnings, fmt.Sprintf("%s (%d): %s", message, len(names), strings.Join(names[:min(3, len(names))], ", ")))
	}
	warn("Empty proxy providers; affected groups may be unavailable", proxies)
	warn("Empty rule providers; traffic may match later rules", rules)
	return warnings
}
