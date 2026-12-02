package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

// sessionWithChallenge returns a Session whose authConfig data is already set,
// so resolveEnv can be exercised without a network round trip.
func sessionWithChallenge(mode LoginMode, supplied string) *Session {
	return &Session{
		mode:             mode,
		suppliedEnv:      strings.TrimSpace(supplied) != "",
		suppliedEnvValue: strings.TrimSpace(supplied),
		serverAntiMITM: antiMITMAttackData{
			DevicePubKeyMod: "9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080",
			DevicePubKeyExp: "10001",
			Challenge:       "stub-challenge-value",
		},
		macAddresses: []string{"aa:bb:cc:dd:ee:ff"},
	}
}

// TestBrowserSDPEnvIsLegacyPayload documents the payload the web client sends:
// base64 JSON carrying only the device ID. Gateways with a "client with virtual
// net component" login policy reject it with 75500000, which is why the native
// identity exists; keeping it available is what makes browser mode useful as a
// comparison baseline.
func TestBrowserSDPEnvIsLegacyPayload(t *testing.T) {
	got := browserSDPEnv("dev-1")
	want := base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"dev-1"}`))
	if got != want {
		t.Fatalf("browserSDPEnv() = %q, want %q", got, want)
	}
	decoded, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("fallback is not valid base64: %v", err)
	}
	if !strings.Contains(string(decoded), `"deviceId":"dev-1"`) {
		t.Fatalf("fallback decoded to %q, expected a deviceId JSON object", decoded)
	}
}

// TestResolveEnvUsesSuppliedValueVerbatim pins the behaviour that makes gateways
// with a "client with virtual net component" login policy accept the login: a
// captured x-sdp-env (a 256-byte AES blob, 512 hex chars, as produced by the
// local agent's /v1/service/getEnv) is used exactly as given.
func TestResolveEnvUsesSuppliedValueVerbatim(t *testing.T) {
	// Shape of the value real clients send (a 256-byte AES blob as 512 hex
	// chars), but a synthetic value: this test is about passthrough, and
	// env_test.go already pins the real captured vector.
	supplied := strings.Repeat("0123456789abcdef", 32)

	s := sessionWithChallenge(LoginModeDevice, supplied)
	if err := s.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv() error = %v", err)
	}
	if s.env != supplied {
		t.Fatalf("env = %q, want the supplied value", s.env)
	}
	if len(s.env)%2 != 0 || strings.ContainsAny(s.env, "GHIJKLMNOPQRSTUVWXYZ+/=") {
		t.Fatalf("supplied env is not lowercase hex: %q", s.env)
	}
}

// TestResolveEnvTrimsWhitespace covers reading the value from a file, which
// typically ends with a newline.
func TestResolveEnvTrimsWhitespace(t *testing.T) {
	s := sessionWithChallenge(LoginModeDevice, "  deadbeef\n")
	if err := s.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv() error = %v", err)
	}
	if s.env != "deadbeef" {
		t.Fatalf("env = %q, want %q", s.env, "deadbeef")
	}
}

// TestResolveEnvBrowserIgnoresSuppliedValue is the regression test for the bug
// where a forced browser session still advertised a device identity: the two
// reports then contradicted each other and the gateway answered with an opaque
// failure. Whatever the caller supplied, browser mode must send the legacy
// payload.
func TestResolveEnvBrowserIgnoresSuppliedValue(t *testing.T) {
	const supplied = "5f77fb7db63969f7d1205416f422eabc153e4b2295c05d4c7fce201e2fdeb7f9"

	s := sessionWithChallenge(LoginModeBrowser, supplied)
	if err := s.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv() error = %v", err)
	}
	if s.deviceEnv {
		t.Fatal("browser mode must not present the native identity")
	}
	if s.env != browserSDPEnv("dev-1") {
		t.Fatalf("env = %q, want the legacy browser payload", s.env)
	}
}

// TestResolveEnvAutoUpgradesWhenChallengeAvailable documents auto mode: the
// native identity is used whenever it can actually be produced.
func TestResolveEnvAutoUpgradesWhenChallengeAvailable(t *testing.T) {
	s := sessionWithChallenge(LoginModeAuto, "")
	if err := s.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv() error = %v", err)
	}
	if !s.deviceEnv {
		t.Fatal("auto mode should present the native identity when a challenge exists")
	}
	// Derived values are lower-case hex of a padded AES blob.
	if len(s.env)%2 != 0 || strings.ContainsAny(s.env, "GHIJKLMNOPQRSTUVWXYZ+/=") {
		t.Fatalf("derived env is not lowercase hex: %q", s.env)
	}
	if s.env == browserSDPEnv("dev-1") {
		t.Fatal("auto mode must not fall back to the browser payload when it can derive")
	}
}

// TestResolveEnvAutoFallsBackWithoutChallenge covers a gateway that offers no
// anti-MITM data at all: auto mode keeps the legacy identity rather than
// failing, which preserves the pre-existing behaviour on such servers.
func TestResolveEnvAutoFallsBackWithoutChallenge(t *testing.T) {
	s := &Session{mode: LoginModeAuto}
	if err := s.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv() error = %v", err)
	}
	if s.deviceEnv {
		t.Fatal("auto mode must not claim the native identity without a challenge")
	}
	if s.env != browserSDPEnv("dev-1") {
		t.Fatalf("env = %q, want the legacy browser payload", s.env)
	}
}

// TestIdentityNameReportsResolvedIdentity guards the log line operators use to
// confirm which identity a session actually presented. Reporting the requested
// mode would print "auto" on a fallback to the browser payload, which is
// precisely the case that needs to be visible.
func TestIdentityNameReportsResolvedIdentity(t *testing.T) {
	device := sessionWithChallenge(LoginModeAuto, "")
	if err := device.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv: %v", err)
	}
	if got := device.identityName(); got != "device" {
		t.Fatalf("auto with challenge -> identityName = %q, want device", got)
	}

	browser := NewSession("vpn.example.com", nil) // no anti-MITM data
	browser.mode = LoginModeAuto
	if err := browser.resolveEnv("dev-1"); err != nil {
		t.Fatalf("resolveEnv: %v", err)
	}
	if got := browser.identityName(); got != "browser" {
		t.Fatalf("auto without challenge -> identityName = %q, want browser", got)
	}
}
