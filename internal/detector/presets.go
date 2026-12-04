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
	"nginx-botsearch": {
		Patterns: []string{
			`(?i)^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:GET|POST|HEAD|OPTIONS)\s+/(?:[^\s?]*/)?(?:\.env\S*|\.git(?:/\S*)?|\.svn(?:/\S*)?|\.htaccess|\.htpasswd|wp-login\.php|wp-admin(?:/\S*)?|wp-config\.php|xmlrpc\.php|phpmyadmin(?:/\S*)?|pma(?:/\S*)?|adminer(?:\.php)?|actuator(?:/\S*)?|cgi-bin(?:/\S*)?|vendor/phpunit(?:/\S*)?|eval-stdin\.php|config\.php)\S*(?:\s+HTTP/\S+)?"\s+(?:400|403|404)\b`,
			`(?i)(?:open\(\)|FastCGI sent in stderr:)[^\n]*client:\s*(?P<ip>[0-9a-fA-F:.]+),[^\n]*request:\s*"(?:GET|POST|HEAD|OPTIONS)\s+/(?:[^\s?]*/)?(?:\.env\S*|\.git(?:/\S*)?|\.svn(?:/\S*)?|\.htaccess|\.htpasswd|wp-login\.php|wp-admin(?:/\S*)?|wp-config\.php|xmlrpc\.php|phpmyadmin(?:/\S*)?|pma(?:/\S*)?|adminer(?:\.php)?|actuator(?:/\S*)?|cgi-bin(?:/\S*)?|vendor/phpunit(?:/\S*)?|eval-stdin\.php|config\.php)`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|favicon\.ico|robots\.txt)\b`,
		},
	},
	"traefik-auth": {
		Patterns: []string{
			`"ClientHost"\s*:\s*"\[?(?P<ip>[0-9a-fA-F:.]+)\]?"[^}]*"DownstreamStatus"\s*:\s*(?:401|403)\b`,
			`"DownstreamStatus"\s*:\s*(?:401|403)\b[^}]*"ClientHost"\s*:\s*"\[?(?P<ip>[0-9a-fA-F:.]+)\]?"`,
			`"ClientAddr"\s*:\s*"\[?(?P<ip>[0-9a-fA-F:.]+)\]?(?::\d+)?"[^}]*"DownstreamStatus"\s*:\s*(?:401|403)\b`,
			`^\[?(?P<ip>[0-9a-fA-F:.]+)\]?\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]+"\s+(?:401|403)\b`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|metrics|ping)\b`,
			`"RequestPath"\s*:\s*"/(?:healthz?|readyz?|livez?|metrics|ping)(?:[/?"]|$)`,
		},
	},
	"envoy-401": {
		Patterns: []string{
			`^\[[^\]]+\]\s+"[^"]+"\s+(?:401|403)\s+\S+(?:\s+\S+){0,3}\s+(?:\d+|-)\s+(?:\d+|-)\s+(?:\d+|-)\s+(?:\d+|-)\s+"\[?(?P<ip>[0-9a-fA-F:.]+)\]?(?:,\s*[^"]*)?"`,
			`"response_code"\s*:\s*(?:401|403)\b[^}]*"(?:x_forwarded_for|downstream_remote_address|downstream_direct_remote_address)"\s*:\s*"\[?(?P<ip>[0-9a-fA-F:.]+)\]?(?::\d+)?(?:,\s*[^"]*)?"`,
			`"(?:x_forwarded_for|downstream_remote_address|downstream_direct_remote_address)"\s*:\s*"\[?(?P<ip>[0-9a-fA-F:.]+)\]?(?::\d+)?(?:,\s*[^"]*)?"[^}]*"response_code"\s*:\s*(?:401|403)\b`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|metrics)\b`,
			`"(?:path|x_envoy_original_path)"\s*:\s*"/(?:healthz?|readyz?|livez?|metrics)(?:[/?"]|$)`,
		},
	},
	"wordpress": {
		Patterns: []string{
			`^\[?(?P<ip>[0-9a-fA-F:.]+)\]?\s+\S+\s+\S+\s+\[[^\]]+\]\s+"POST\s+/(?:[^\s?]*/)?(?:wp-login\.php|xmlrpc\.php)\S*(?:\s+HTTP/\S+)?"\s+(?:200|401|403)\b`,
			`(?:Authentication failure for \S+|Authentication attempt for unknown user \S+|XML-RPC authentication failure) from \[?(?P<ip>[0-9a-fA-F:.]+)\]?`,
		},
		IgnorePatterns: []string{
			`"(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|wp-cron\.php)\b`,
		},
	},
	"keycloak": {
		Patterns: []string{
			`(?i)type="?LOGIN_ERROR"?[^\n]*ipAddress="?(?P<ip>[0-9a-fA-F:.]+)"?`,
			`(?i)ipAddress="?(?P<ip>[0-9a-fA-F:.]+)"?[^\n]*(?:type="?LOGIN_ERROR"?|error="?(?:invalid_user_credentials|user_not_found)"?)`,
		},
		IgnorePatterns: []string{
			`(?i)error="?(?:expired_code|stale_code)"?`,
		},
	},
	"gitea": {
		Patterns: []string{
			`Failed authentication attempt for .+ from \[?(?P<ip>[0-9a-fA-F:.]+)\]?(?::\d+)?`,
			`Failed connection from \[?(?P<ip>[0-9a-fA-F:.]+)\]?(?::\d+)? with error:.*(?:ssh: no auth passed|unable to authenticate|handshake failed)`,
		},
	},
	"vaultwarden": {
		Patterns: []string{
			`(?:Username or password is incorrect|Invalid (?:TOTP|Duo|Yubikey|U2F|WebAuthn|2FA|admin) (?:code|token)|2FA token not provided|Failed login attempt)[^\n]*IP:\s*\[?(?P<ip>[0-9a-fA-F:.]*[0-9a-fA-F:])\]?(?:\.(?:\s|$)|\s|$)`,
		},
	},
	"jellyfin": {
		Patterns: []string{
			`Authentication request for .+ has been denied \(IP:\s*"?\[?(?P<ip>[0-9a-fA-F:.]+)\]?"?\)`,
		},
	},
	"home-assistant": {
		Patterns: []string{
			`Login attempt or request with invalid authentication from [^\n(]*\(\[?(?P<ip>[0-9a-fA-F:.]+)\]?\)`,
			`Login attempt or request with invalid authentication from \[?(?P<ip>[0-9a-fA-F:.]*[0-9a-fA-F:])\]?(?:\.(?:\s|$)|\s|$)`,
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
