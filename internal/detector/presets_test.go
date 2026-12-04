package detector

import (
	"slices"
	"testing"

	v1alpha1 "github.com/cruzanstx/fail2kube/api/v1alpha1"
)

func TestPresetNamesSortedAndComplete(t *testing.T) {
	want := []string{
		"envoy-401",
		"gitea",
		"home-assistant",
		"http-401",
		"http-404-scan",
		"jellyfin",
		"keycloak",
		"nginx-botsearch",
		"nginx-http-auth",
		"postgres-auth",
		"sshd",
		"traefik-auth",
		"vaultwarden",
		"wordpress",
	}

	got := PresetNames()
	if !slices.IsSorted(got) {
		t.Fatalf("PresetNames() is not sorted: %v", got)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("PresetNames() = %v, want %v", got, want)
	}

	for _, name := range got {
		preset, err := ResolvePreset(name)
		if err != nil {
			t.Fatalf("ResolvePreset(%q) returned error: %v", name, err)
		}
		if len(preset.Patterns) == 0 {
			t.Fatalf("preset %q has no patterns", name)
		}
		// Ensure every preset compiles cleanly via NewExtractorFromSpec (valid Go regex + (?P<ip>...)).
		if _, err := NewExtractorFromSpec(v1alpha1.DetectionSpec{Preset: name}); err != nil {
			t.Fatalf("NewExtractorFromSpec(preset=%q) failed: %v", name, err)
		}
		// Ensure ResolvePreset clones slices so caller mutation cannot corrupt built-ins.
		origFirst := preset.Patterns[0]
		preset.Patterns[0] = "mutated"
		again, err := ResolvePreset(name)
		if err != nil {
			t.Fatalf("ResolvePreset(%q) second call error: %v", name, err)
		}
		if again.Patterns[0] != origFirst {
			t.Fatalf("ResolvePreset(%q) did not clone Patterns slice", name)
		}
	}

	if _, err := ResolvePreset("nonexistent-preset"); err == nil {
		t.Fatal("expected error for unknown preset")
	}
}

func TestAllBuiltInPresets(t *testing.T) {
	cases := []struct {
		name      string
		preset    string
		line      string
		wantIP    string
		wantMatch bool
	}{
		// 1. sshd
		{
			name:      "sshd/ipv4 failed password",
			preset:    "sshd",
			line:      "May 10 12:00:01 host sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 54321 ssh2",
			wantIP:    "203.0.113.10",
			wantMatch: true,
		},
		{
			name:      "sshd/ipv6 invalid user",
			preset:    "sshd",
			line:      "May 10 12:00:01 host sshd[1234]: Invalid user root from 2001:db8::10 port 54321",
			wantIP:    "2001:db8::10",
			wantMatch: true,
		},
		{
			name:      "sshd/ipv4 connection closed authenticating",
			preset:    "sshd",
			line:      "May 10 12:00:01 host sshd[1234]: Connection closed by authenticating user root 198.51.100.10 port 42222 [preauth]",
			wantIP:    "198.51.100.10",
			wantMatch: true,
		},
		{
			name:      "sshd/ignore accepted publickey",
			preset:    "sshd",
			line:      "May 10 12:00:01 host sshd[1234]: Accepted publickey for alice from 203.0.113.10 port 54321 ssh2",
			wantMatch: false,
		},
		{
			name:      "sshd/benign session opened",
			preset:    "sshd",
			line:      "May 10 12:00:01 host sshd[1234]: pam_unix(sshd:session): session opened for user alice",
			wantMatch: false,
		},

		// 2. nginx-http-auth
		{
			name:      "nginx-http-auth/ipv4 password mismatch",
			preset:    "nginx-http-auth",
			line:      `2026/05/10 12:00:01 [error] 42#42: *9 user "admin": password mismatch, client: 198.51.100.20, server: example.com`,
			wantIP:    "198.51.100.20",
			wantMatch: true,
		},
		{
			name:      "nginx-http-auth/ipv6 user not found",
			preset:    "nginx-http-auth",
			line:      `2026/05/10 12:00:01 [error] 42#42: *10 user "ghost" was not found in "/etc/nginx/.htpasswd", client: 2001:db8::20, server: example.com`,
			wantIP:    "2001:db8::20",
			wantMatch: true,
		},
		{
			name:      "nginx-http-auth/no credentials",
			preset:    "nginx-http-auth",
			line:      `2026/05/10 12:00:01 [error] 42#42: *11 no user/password was provided for basic authentication, client: 203.0.113.21, server: example.com`,
			wantIP:    "203.0.113.21",
			wantMatch: true,
		},
		{
			name:      "nginx-http-auth/benign notice",
			preset:    "nginx-http-auth",
			line:      `2026/05/10 12:00:01 [notice] 1#1: start worker processes`,
			wantMatch: false,
		},

		// 3. http-401
		{
			name:      "http-401/ipv4 unauthorized",
			preset:    "http-401",
			line:      `192.0.2.30 - - [10/May/2026:12:00:01 +0000] "POST /api/login HTTP/1.1" 401 42`,
			wantIP:    "192.0.2.30",
			wantMatch: true,
		},
		{
			name:      "http-401/ipv6 unauthorized",
			preset:    "http-401",
			line:      `2001:db8::30 - - [10/May/2026:12:00:01 +0000] "GET /admin HTTP/2.0" 401 18`,
			wantIP:    "2001:db8::30",
			wantMatch: true,
		},
		{
			name:      "http-401/ignore healthz",
			preset:    "http-401",
			line:      `192.0.2.30 - - [10/May/2026:12:00:01 +0000] "GET /healthz HTTP/1.1" 401 0`,
			wantMatch: false,
		},
		{
			name:      "http-401/benign 200",
			preset:    "http-401",
			line:      `192.0.2.30 - - [10/May/2026:12:00:01 +0000] "GET /api/items HTTP/1.1" 200 1024`,
			wantMatch: false,
		},

		// 4. http-404-scan
		{
			name:      "http-404-scan/ipv4 wp-login 404",
			preset:    "http-404-scan",
			line:      `203.0.113.40 - - [10/May/2026:12:00:01 +0000] "GET /wp-login.php HTTP/1.1" 404 153`,
			wantIP:    "203.0.113.40",
			wantMatch: true,
		},
		{
			name:      "http-404-scan/ipv6 env 403",
			preset:    "http-404-scan",
			line:      `2001:db8::40 - - [10/May/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 403 162`,
			wantIP:    "2001:db8::40",
			wantMatch: true,
		},
		{
			name:      "http-404-scan/ignore favicon",
			preset:    "http-404-scan",
			line:      `203.0.113.40 - - [10/May/2026:12:00:01 +0000] "GET /favicon.ico HTTP/1.1" 404 153`,
			wantMatch: false,
		},
		{
			name:      "http-404-scan/benign normal 404",
			preset:    "http-404-scan",
			line:      `203.0.113.40 - - [10/May/2026:12:00:01 +0000] "GET /docs/missing-page HTTP/1.1" 404 153`,
			wantMatch: false,
		},

		// 5. postgres-auth
		{
			name:      "postgres-auth/ipv4 password failed",
			preset:    "postgres-auth",
			line:      `2026-05-10 12:00:01 UTC [101] FATAL:  password authentication failed for user "postgres" host=198.51.100.50`,
			wantIP:    "198.51.100.50",
			wantMatch: true,
		},
		{
			name:      "postgres-auth/ipv6 no pg_hba",
			preset:    "postgres-auth",
			line:      `2026-05-10 12:00:01 UTC [102] FATAL:  no pg_hba.conf entry for host "2001:db8::50", user "app", database "prod"`,
			wantIP:    "2001:db8::50",
			wantMatch: true,
		},
		{
			name:      "postgres-auth/benign checkpoint",
			preset:    "postgres-auth",
			line:      `2026-05-10 12:00:01 UTC [1] LOG:  checkpoint complete: wrote 42 buffers`,
			wantMatch: false,
		},

		// 6. nginx-botsearch
		{
			name:      "nginx-botsearch/ipv4 .env 404",
			preset:    "nginx-botsearch",
			line:      `203.0.113.51 - - [10/May/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.4.0"`,
			wantIP:    "203.0.113.51",
			wantMatch: true,
		},
		{
			name:      "nginx-botsearch/ipv4 actuator 403",
			preset:    "nginx-botsearch",
			line:      `198.51.100.52 - - [10/May/2026:12:00:01 +0000] "GET /actuator/env HTTP/1.1" 403 162 "-" "python-requests/2.31"`,
			wantIP:    "198.51.100.52",
			wantMatch: true,
		},
		{
			name:      "nginx-botsearch/ipv4 phpmyadmin 400",
			preset:    "nginx-botsearch",
			line:      `198.51.100.53 - - [10/May/2026:12:00:01 +0000] "GET /phpMyAdmin/index.php HTTP/1.1" 400 150 "-" "Go-http-client/1.1"`,
			wantIP:    "198.51.100.53",
			wantMatch: true,
		},
		{
			name:      "nginx-botsearch/ipv6 .git config 404",
			preset:    "nginx-botsearch",
			line:      `2001:db8::51 - - [10/May/2026:12:00:01 +0000] "GET /.git/config HTTP/2.0" 404 153 "-" "Mozilla/5.0"`,
			wantIP:    "2001:db8::51",
			wantMatch: true,
		},
		{
			name:      "nginx-botsearch/error log open failed",
			preset:    "nginx-botsearch",
			line:      `2026/05/10 12:00:01 [error] 42#42: *9 open() "/usr/share/nginx/html/wp-login.php" failed (2: No such file or directory), client: 203.0.113.54, server: example.com, request: "GET /wp-login.php HTTP/1.1", host: "example.com"`,
			wantIP:    "203.0.113.54",
			wantMatch: true,
		},
		{
			name:      "nginx-botsearch/ignore robots.txt",
			preset:    "nginx-botsearch",
			line:      `203.0.113.51 - - [10/May/2026:12:00:01 +0000] "GET /robots.txt HTTP/1.1" 404 153 "-" "Googlebot"`,
			wantMatch: false,
		},
		{
			name:      "nginx-botsearch/benign normal 404",
			preset:    "nginx-botsearch",
			line:      `203.0.113.51 - - [10/May/2026:12:00:01 +0000] "GET /blog/my-post HTTP/1.1" 404 153 "-" "Mozilla/5.0"`,
			wantMatch: false,
		},
		{
			name:      "nginx-botsearch/benign 200 ok",
			preset:    "nginx-botsearch",
			line:      `203.0.113.51 - - [10/May/2026:12:00:01 +0000] "GET /wp-login.php HTTP/1.1" 200 4096 "-" "Mozilla/5.0"`,
			wantMatch: false,
		},

		// 7. traefik-auth
		{
			name:      "traefik-auth/json ipv4 401",
			preset:    "traefik-auth",
			line:      `{"ClientAddr":"203.0.113.61:54321","ClientHost":"203.0.113.61","ClientPort":"54321","DownstreamStatus":401,"RequestMethod":"GET","RequestPath":"/admin","RouterName":"admin@kubernetescrd"}`,
			wantIP:    "203.0.113.61",
			wantMatch: true,
		},
		{
			name:      "traefik-auth/json ipv6 403",
			preset:    "traefik-auth",
			line:      `{"ClientAddr":"[2001:db8::61]:54321","ClientHost":"2001:db8::61","ClientPort":"54321","DownstreamStatus":403,"RequestMethod":"POST","RequestPath":"/api/secret"}`,
			wantIP:    "2001:db8::61",
			wantMatch: true,
		},
		{
			name:      "traefik-auth/json ClientAddr only",
			preset:    "traefik-auth",
			line:      `{"ClientAddr":"198.51.100.62:44321","DownstreamStatus":401,"RequestMethod":"GET","RequestPath":"/private"}`,
			wantIP:    "198.51.100.62",
			wantMatch: true,
		},
		{
			name:      "traefik-auth/clf ipv4 401",
			preset:    "traefik-auth",
			line:      `203.0.113.63 - admin [10/May/2026:12:00:01 +0000] "GET /dashboard/ HTTP/2.0" 401 17 "-" "-" 42 "dashboard@internal" "-" 1ms`,
			wantIP:    "203.0.113.63",
			wantMatch: true,
		},
		{
			name:      "traefik-auth/clf ipv6 403",
			preset:    "traefik-auth",
			line:      `2001:db8::63 - - [10/May/2026:12:00:01 +0000] "POST /api/login HTTP/1.1" 403 19 "-" "-" 43 "api@kubernetescrd" "http://10.0.0.5:8080" 2ms`,
			wantIP:    "2001:db8::63",
			wantMatch: true,
		},
		{
			name:      "traefik-auth/ignore json ping",
			preset:    "traefik-auth",
			line:      `{"ClientAddr":"203.0.113.61:54321","ClientHost":"203.0.113.61","DownstreamStatus":401,"RequestMethod":"GET","RequestPath":"/ping"}`,
			wantMatch: false,
		},
		{
			name:      "traefik-auth/ignore clf healthz",
			preset:    "traefik-auth",
			line:      `203.0.113.63 - - [10/May/2026:12:00:01 +0000] "GET /healthz HTTP/1.1" 401 0 "-" "-" 44 "health@internal" "-" 1ms`,
			wantMatch: false,
		},
		{
			name:      "traefik-auth/benign json 200",
			preset:    "traefik-auth",
			line:      `{"ClientAddr":"203.0.113.61:54321","ClientHost":"203.0.113.61","DownstreamStatus":200,"RequestMethod":"GET","RequestPath":"/admin"}`,
			wantMatch: false,
		},

		// 8. envoy-401
		{
			name:      "envoy-401/istio text ipv4 401",
			preset:    "envoy-401",
			line:      `[2026-05-10T12:00:01.123Z] "GET /api/v1/secrets HTTP/1.1" 401 - via_upstream - "-" 0 0 12 10 "203.0.113.71" "curl/8.4.0" "req-id-123" "api.example.com" "10.0.0.15:8080"`,
			wantIP:    "203.0.113.71",
			wantMatch: true,
		},
		{
			name:      "envoy-401/standard text ipv6 403",
			preset:    "envoy-401",
			line:      `[2026-05-10T12:00:01.123Z] "POST /admin HTTP/2" 403 - 0 19 4 3 "2001:db8::71" "Mozilla/5.0" "req-id" "example.com" "10.0.0.5:8080"`,
			wantIP:    "2001:db8::71",
			wantMatch: true,
		},
		{
			name:      "envoy-401/json ipv4 401",
			preset:    "envoy-401",
			line:      `{"start_time":"2026-05-10T12:00:01.123Z","method":"GET","path":"/api/secret","response_code":401,"downstream_remote_address":"198.51.100.72:54321","x_forwarded_for":"198.51.100.72"}`,
			wantIP:    "198.51.100.72",
			wantMatch: true,
		},
		{
			name:      "envoy-401/json ipv6 downstream_remote_address 403",
			preset:    "envoy-401",
			line:      `{"downstream_remote_address":"[2001:db8::72]:44321","method":"POST","path":"/login","response_code":403}`,
			wantIP:    "2001:db8::72",
			wantMatch: true,
		},
		{
			name:      "envoy-401/ignore text healthz",
			preset:    "envoy-401",
			line:      `[2026-05-10T12:00:01.123Z] "GET /healthz HTTP/1.1" 401 - 0 0 1 1 "203.0.113.71" "kube-probe/1.30" "req-id" "api.example.com" "10.0.0.15:8080"`,
			wantMatch: false,
		},
		{
			name:      "envoy-401/ignore json metrics",
			preset:    "envoy-401",
			line:      `{"method":"GET","path":"/metrics","response_code":401,"downstream_remote_address":"198.51.100.72:54321"}`,
			wantMatch: false,
		},
		{
			name:      "envoy-401/benign text 200",
			preset:    "envoy-401",
			line:      `[2026-05-10T12:00:01.123Z] "GET /api/v1/items HTTP/1.1" 200 - via_upstream - "-" 0 256 12 10 "203.0.113.71" "curl/8.4.0" "req-id-123" "api.example.com" "10.0.0.15:8080"`,
			wantMatch: false,
		},
		{
			name:      "envoy-401/does not capture upstream when xff is dash",
			preset:    "envoy-401",
			line:      `[2026-05-10T12:00:01.123Z] "GET /api/v1/secrets HTTP/1.1" 401 - via_upstream - "-" 0 0 12 10 "-" "curl/8.4.0" "req-id-123" "api.example.com" "10.0.0.15:8080"`,
			wantMatch: false,
		},

		// 9. wordpress
		{
			name:      "wordpress/ipv4 POST wp-login 200",
			preset:    "wordpress",
			line:      `203.0.113.81 - - [10/May/2026:12:00:01 +0000] "POST /wp-login.php HTTP/1.1" 200 4523 "-" "Mozilla/5.0"`,
			wantIP:    "203.0.113.81",
			wantMatch: true,
		},
		{
			name:      "wordpress/ipv6 POST xmlrpc 200",
			preset:    "wordpress",
			line:      `2001:db8::81 - - [10/May/2026:12:00:01 +0000] "POST /xmlrpc.php HTTP/1.1" 200 403 "-" "python-requests/2.31"`,
			wantIP:    "2001:db8::81",
			wantMatch: true,
		},
		{
			name:      "wordpress/syslog auth failure ipv4",
			preset:    "wordpress",
			line:      `May 10 12:00:01 wp wordpress(example.com)[1234]: Authentication failure for admin from 198.51.100.81`,
			wantIP:    "198.51.100.81",
			wantMatch: true,
		},
		{
			name:      "wordpress/syslog unknown user ipv6",
			preset:    "wordpress",
			line:      `May 10 12:00:01 wp wordpress(example.com)[1234]: Authentication attempt for unknown user root from 2001:db8::82`,
			wantIP:    "2001:db8::82",
			wantMatch: true,
		},
		{
			name:      "wordpress/ignore wp-cron",
			preset:    "wordpress",
			line:      `203.0.113.81 - - [10/May/2026:12:00:01 +0000] "GET /wp-cron.php HTTP/1.1" 200 0 "-" "WordPress"`,
			wantMatch: false,
		},
		{
			name:      "wordpress/benign successful login 302",
			preset:    "wordpress",
			line:      `203.0.113.81 - - [10/May/2026:12:00:01 +0000] "POST /wp-login.php HTTP/1.1" 302 0 "-" "Mozilla/5.0"`,
			wantMatch: false,
		},
		{
			name:      "wordpress/benign GET login page",
			preset:    "wordpress",
			line:      `203.0.113.81 - - [10/May/2026:12:00:01 +0000] "GET /wp-login.php HTTP/1.1" 200 4523 "-" "Mozilla/5.0"`,
			wantMatch: false,
		},

		// 10. keycloak
		{
			name:      "keycloak/ipv4 quoted LOGIN_ERROR",
			preset:    "keycloak",
			line:      `2026-05-10 12:00:01,123 WARN  [org.keycloak.events] (executor-thread-12) type="LOGIN_ERROR", realmId="master", clientId="security-admin-console", userId="null", ipAddress="203.0.113.91", error="invalid_user_credentials"`,
			wantIP:    "203.0.113.91",
			wantMatch: true,
		},
		{
			name:      "keycloak/ipv6 unquoted LOGIN_ERROR",
			preset:    "keycloak",
			line:      `2026-05-10 12:00:01,123 WARN  [org.keycloak.events] (default task-4) type=LOGIN_ERROR, realmId=homelab, clientId=account, userId=null, ipAddress=2001:db8::91, error=INVALID_USER_CREDENTIALS`,
			wantIP:    "2001:db8::91",
			wantMatch: true,
		},
		{
			name:      "keycloak/ignore expired_code",
			preset:    "keycloak",
			line:      `2026-05-10 12:00:01,123 WARN  [org.keycloak.events] (executor-thread-12) type="LOGIN_ERROR", realmId="homelab", ipAddress="203.0.113.91", error="expired_code"`,
			wantMatch: false,
		},
		{
			name:      "keycloak/benign LOGIN success",
			preset:    "keycloak",
			line:      `2026-05-10 12:00:01,123 INFO  [org.keycloak.events] (executor-thread-12) type="LOGIN", realmId="homelab", clientId="account", userId="abc-123", ipAddress="203.0.113.91"`,
			wantMatch: false,
		},

		// 11. gitea
		{
			name:      "gitea/ipv4 with port failed auth",
			preset:    "gitea",
			line:      `2026/05/10 12:00:01 ...ers/web/auth/auth.go:240:SignInPost() [I] [663e1a2b] Failed authentication attempt for admin from 203.0.113.101:54321`,
			wantIP:    "203.0.113.101",
			wantMatch: true,
		},
		{
			name:      "gitea/ipv6 bracketed with port failed auth",
			preset:    "gitea",
			line:      `2026/05/10 12:00:01 ...ers/web/auth/auth.go:240:SignInPost() [I] Failed authentication attempt for root from [2001:db8::101]:54321`,
			wantIP:    "2001:db8::101",
			wantMatch: true,
		},
		{
			name:      "gitea/ipv4 ssh failed connection",
			preset:    "gitea",
			line:      `2026/05/10 12:00:01 ...modules/ssh/ssh.go:200:Listen() [W] Failed connection from 198.51.100.101:44444 with error: ssh: handshake failed`,
			wantIP:    "198.51.100.101",
			wantMatch: true,
		},
		{
			name:      "gitea/benign startup log",
			preset:    "gitea",
			line:      `2026/05/10 12:00:01 cmd/web.go:110:runWeb() [I] Starting Gitea on PID: 1`,
			wantMatch: false,
		},

		// 12. vaultwarden
		{
			name:      "vaultwarden/ipv4 incorrect password with trailing dot",
			preset:    "vaultwarden",
			line:      `[2026-05-10 12:00:01.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.111. Username: user@example.com.`,
			wantIP:    "203.0.113.111",
			wantMatch: true,
		},
		{
			name:      "vaultwarden/ipv6 incorrect password with trailing dot",
			preset:    "vaultwarden",
			line:      `[2026-05-10 12:00:01.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 2001:db8::111. Username: admin@example.com.`,
			wantIP:    "2001:db8::111",
			wantMatch: true,
		},
		{
			name:      "vaultwarden/ipv4 invalid TOTP",
			preset:    "vaultwarden",
			line:      `[2026-05-10 12:00:01.123][vaultwarden::api::identity][ERROR] Invalid TOTP code! IP: 198.51.100.111. Username: user@example.com.`,
			wantIP:    "198.51.100.111",
			wantMatch: true,
		},
		{
			name:      "vaultwarden/ipv4 invalid admin token",
			preset:    "vaultwarden",
			line:      `[2026-05-10 12:00:01.123][vaultwarden::api::admin][ERROR] Invalid admin token. IP: 198.51.100.112`,
			wantIP:    "198.51.100.112",
			wantMatch: true,
		},
		{
			name:      "vaultwarden/benign login success",
			preset:    "vaultwarden",
			line:      `[2026-05-10 12:00:01.123][vaultwarden::api::identity][INFO] User user@example.com logged in successfully. IP: 203.0.113.111`,
			wantMatch: false,
		},

		// 13. jellyfin
		{
			name:      "jellyfin/ipv4 denied",
			preset:    "jellyfin",
			line:      `[2026-05-10 12:00:01.123 +00:00] [INF] [42] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for "admin" has been denied (IP: "203.0.113.121").`,
			wantIP:    "203.0.113.121",
			wantMatch: true,
		},
		{
			name:      "jellyfin/ipv6 denied",
			preset:    "jellyfin",
			line:      `[2026-05-10 12:00:01.123 +00:00] [INF] [42] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for "admin" has been denied (IP: "2001:db8::121").`,
			wantIP:    "2001:db8::121",
			wantMatch: true,
		},
		{
			name:      "jellyfin/ipv4-mapped ipv6 unmaps to ipv4",
			preset:    "jellyfin",
			line:      `[2026-05-10 12:00:01.123 +00:00] [INF] [42] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for "admin" has been denied (IP: "::ffff:198.51.100.121").`,
			wantIP:    "198.51.100.121",
			wantMatch: true,
		},
		{
			name:      "jellyfin/benign succeeded",
			preset:    "jellyfin",
			line:      `[2026-05-10 12:00:01.123 +00:00] [INF] [42] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for "alice" has succeeded.`,
			wantMatch: false,
		},

		// 14. home-assistant
		{
			name:      "home-assistant/ipv4 parenthesized",
			preset:    "home-assistant",
			line:      `2026-05-10 12:00:01.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from host.example.com (203.0.113.131). Requested URL: '/auth/login_flow/abc'. (Mozilla/5.0)`,
			wantIP:    "203.0.113.131",
			wantMatch: true,
		},
		{
			name:      "home-assistant/ipv6 parenthesized",
			preset:    "home-assistant",
			line:      `2026-05-10 12:00:01.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 2001:db8::131 (2001:db8::131). Requested URL: '/api/states'.`,
			wantIP:    "2001:db8::131",
			wantMatch: true,
		},
		{
			name:      "home-assistant/ipv4 bare legacy format",
			preset:    "home-assistant",
			line:      `2026-05-10 12:00:01 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 198.51.100.131`,
			wantIP:    "198.51.100.131",
			wantMatch: true,
		},
		{
			name:      "home-assistant/ipv6 bare with trailing dot",
			preset:    "home-assistant",
			line:      `2026-05-10 12:00:01 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 2001:db8::132.`,
			wantIP:    "2001:db8::132",
			wantMatch: true,
		},
		{
			name:      "home-assistant/benign info log",
			preset:    "home-assistant",
			line:      `2026-05-10 12:00:01.123 INFO (MainThread) [homeassistant.core] Starting Home Assistant`,
			wantMatch: false,
		},
	}

	testedPresets := make(map[string]bool)
	for _, tc := range cases {
		testedPresets[tc.preset] = true
		t.Run(tc.name, func(t *testing.T) {
			ext, err := NewExtractorFromSpec(v1alpha1.DetectionSpec{Preset: tc.preset})
			if err != nil {
				t.Fatalf("NewExtractorFromSpec(%q) error: %v", tc.preset, err)
			}
			gotIP, ok := ext.ExtractIP(tc.line)
			if ok != tc.wantMatch {
				t.Fatalf("ExtractIP(%q) matched=%v, want %v (ip=%q)", tc.line, ok, tc.wantMatch, gotIP)
			}
			if ok && gotIP != tc.wantIP {
				t.Fatalf("ExtractIP(%q) ip=%q, want %q", tc.line, gotIP, tc.wantIP)
			}
		})
	}

	// Verify every single built-in preset has test cases above.
	for _, name := range PresetNames() {
		if !testedPresets[name] {
			t.Errorf("built-in preset %q has no test cases in TestAllBuiltInPresets", name)
		}
	}
}
