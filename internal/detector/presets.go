package detector

import (
	"fmt"
	"slices"
)

// PresetFilter defines built-in Fail2Ban failregex and ignoreregex patterns.
type PresetFilter struct {
	Patterns       []string
	IgnorePatterns []string
}

var builtinPresets = map[string]PresetFilter{
	"sshd": {
		Patterns: []string{
			`Failed (?:password|publickey) for (?:invalid user )?\S+ from (?P<ip>[0-9a-fA-F:.]+)`,
			`Invalid user \S+ from (?P<ip>[0-9a-fA-F:.]+)`,
			`Connection closed by authenticating user \S+ (?P<ip>[0-9a-fA-F:.]+)`,
		},
		IgnorePatterns: []string{
			`Accepted (?:password|publickey) for `,
		},
	},
	"nginx-http-auth": {
		Patterns: []string{
			`user "[^"]+" was not found in "[^"]+", client: (?P<ip>[0-9a-fA-F:.]+)`,
			`user "[^"]+": password mismatch, client: (?P<ip>[0-9a-fA-F:.]+)`,
			`no user/password was provided for basic authentication, client: (?P<ip>[0-9a-fA-F:.]+)`,
		},
	},
	"http-401": {
		Patterns: []string{
			`^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]+"\s+401\b`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|metrics)\b`,
		},
	},
	"http-404-scan": {
		Patterns: []string{
			`^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:GET|POST|HEAD)\s+/(?:wp-login\.php|wp-admin|xmlrpc\.php|\.env|\.git|phpmyadmin|admin|cgi-bin)\S*(?:\s+HTTP/\S+)?"\s+(?:403|404)\b`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|favicon\.ico|robots\.txt)\b`,
		},
	},
	"postgres-auth": {
		Patterns: []string{
			`FATAL:\s+password authentication failed for user "[^"]+".*(?:host=|from\s+|connection\s+)(?P<ip>[0-9a-fA-F:.]+)`,
			`FATAL:\s+no pg_hba\.conf entry for host "(?P<ip>[0-9a-fA-F:.]+)"`,
		},
	},
}

// ResolvePreset returns the built-in Fail2Ban filter patterns for the given preset name.
func ResolvePreset(name string) (PresetFilter, error) {
	preset, ok := builtinPresets[name]
	if !ok {
		return PresetFilter{}, fmt.Errorf("unknown detection preset %q (supported: %v)", name, PresetNames())
	}
	return PresetFilter{
		Patterns:       slices.Clone(preset.Patterns),
		IgnorePatterns: slices.Clone(preset.IgnorePatterns),
	}, nil
}

// PresetNames returns the sorted list of all built-in preset names.
func PresetNames() []string {
	names := make([]string, 0, len(builtinPresets))
	for name := range builtinPresets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
