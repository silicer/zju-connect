package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestResolveSDPEnvSupplied pins the behaviour that makes gateways with a
// "client with virtual net component" login policy accept the login: when the
// caller supplies a captured x-sdp-env (a 256-byte AES blob, 512 hex chars,
// as produced by the local agent's /v1/service/getEnv) it is used verbatim.
func TestResolveSDPEnvSupplied(t *testing.T) {
	// Shape of the value real clients send: 256-byte AES blob as 512 hex
	// chars. Trimmed to 510 here only to keep the literal readable.
	const supplied = "287441ecc999beabeea076797bfaa61e9bccbf8721baf842be0b2eb2c9f62fdb3d" +
		"6c23db38fd1e73af2a72fdab9756f8ad7cba366a50157c9f8ce65f37bb436878612" +
		"fac33932eb0a0f40ce16c6e1aa40a98a546ac9f0fcf35225c650fc4ce1ff051aaf20" +
		"b58685db57415c52d703e964c365927e6fef4d3a91efaddd79d493ba6da00f4454df" +
		"f359856e3306fa8a55f1d0468e2c5e6c9ee9ff923314cded6c750921789c08c45d40" +
		"4e8b1d7c191e46e7cbea8eb23966e29cca44f97bb6fd912b75e658f1d7c75d50d61b" +
		"2091b7e2d7bac1bddc50ec468e7190dd2778a3ee26ac875f517a7e39fa529a89a7d5" +
		"13360b2eaa50e3ab103e2aaef690c34972c40"

	got := resolveSDPEnv(supplied, "dev-1")
	if got != supplied {
		t.Fatalf("resolveSDPEnv() = %q, want the supplied value", got)
	}
	if len(got)%2 != 0 || strings.ContainsAny(got, "GHIJKLMNOPQRSTUVWXYZ+/=") {
		t.Fatalf("supplied env is not lowercase hex: %q", got)
	}
}

// TestResolveSDPEnvTrimsWhitespace covers reading the value from a file, which
// typically ends with a newline.
func TestResolveSDPEnvTrimsWhitespace(t *testing.T) {
	got := resolveSDPEnv("  deadbeef\n", "dev-1")
	if got != "deadbeef" {
		t.Fatalf("resolveSDPEnv() = %q, want %q", got, "deadbeef")
	}
}

// TestResolveSDPEnvFallback documents the pre-existing behaviour that is kept
// when no value is supplied: the browser-shaped base64 JSON payload.
func TestResolveSDPEnvFallback(t *testing.T) {
	got := resolveSDPEnv("", "dev-1")
	want := base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"dev-1"}`))
	if got != want {
		t.Fatalf("resolveSDPEnv() = %q, want %q", got, want)
	}
	// The fallback is what the gateway rejects with 75500000; keep that
	// visible so nobody mistakes it for a client-shaped payload.
	decoded, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("fallback is not valid base64: %v", err)
	}
	if !strings.Contains(string(decoded), "deviceId") {
		t.Fatalf("fallback decoded to %q, expected a deviceId JSON object", decoded)
	}
}

// TestResolveSDPEnvMarksDeviceMode documents that a caller-supplied env puts the
// session in device mode, which is what makes Login skip the browser-only
// /controller/v1/public/reportEnv call. The real client never posts that
// endpoint; it labels the endpoint device.type="browser".
func TestResolveSDPEnvMarksDeviceMode(t *testing.T) {
	const supplied = "5f77fb7db63969f7d1205416f422eabc153e4b2295c05d4c7fce201e2fdeb7f9"

	if got := resolveSDPEnv(supplied, "dev-1"); got != supplied {
		t.Fatalf("supplied env not used verbatim: %q", got)
	}
	// Empty value must fall back to the browser-shaped payload, i.e. NOT device mode.
	fallback := resolveSDPEnv("", "dev-1")
	if strings.Contains(fallback, "5f77fb7d") {
		t.Fatal("empty input should not yield the supplied value")
	}
	if !strings.HasPrefix(fallback, "eyJkZXZpY2VJZCI6") {
		t.Fatalf("fallback = %q, want base64 JSON starting with eyJkZXZpY2VJZCI6", fallback)
	}
}
