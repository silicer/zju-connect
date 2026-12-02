package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func antiMITMProbeData() antiMITMAttackData {
	return antiMITMAttackData{
		DevicePubKeyMod: "A1B2C3",
		DevicePubKeyExp: "10001",
		Challenge:       "challenge-vector",
		Ticket:          "ticket",
	}
}

func antiMITMServerReturning(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

// TestAntiMITMRequestSurfacesServerVerdict guards the ordering of the response
// checks. A denied request echoes no nonce, so comparing nonces first reported
// every denial as "nonce mismatch" — hiding both a lost session and a genuine
// MITM detection, the one case where the reason matters most.
func TestAntiMITMRequestSurfacesServerVerdict(t *testing.T) {
	cases := []struct {
		name string
		code int
		want string
	}{
		{"session not found", 10000004, "session not found"},
		{"mitm detected", 10000008, "detected a MITM attack"},
		{"other rejection", 10000001, "failed with code 10000001"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"code":%d,"message":"server says no"}`, testCase.code)
			server := antiMITMServerReturning(t, http.StatusOK, body)

			err := newTLSTestSession(server).performAntiMITMRequest(antiMITMProbeData(), "")
			if err == nil {
				t.Fatalf("code %d: got nil error, want failure", testCase.code)
			}
			if !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("code %d: got %q, want it to mention %q", testCase.code, err, testCase.want)
			}
			if strings.Contains(err.Error(), "nonce mismatch") {
				t.Fatalf("code %d: server verdict was masked as a nonce mismatch: %v", testCase.code, err)
			}
		})
	}
}

// TestAntiMITMRequestNonceMismatchIsReported keeps the real nonce check intact:
// a successful response that echoes the wrong nonce must still fail, and say so.
func TestAntiMITMRequestNonceMismatchIsReported(t *testing.T) {
	server := antiMITMServerReturning(t, http.StatusOK, `{"code":0,"data":{"nonce":"not-what-we-sent"}}`)

	err := newTLSTestSession(server).performAntiMITMRequest(antiMITMProbeData(), "")
	if err == nil {
		t.Fatal("got nil error, want nonce mismatch")
	}
	if !strings.Contains(err.Error(), "nonce mismatch") {
		t.Fatalf("got %q, want a nonce mismatch", err)
	}
}

// TestAntiMITMRequestSignsTheRequest covers the header the gateway actually
// checks. Without X-Request-Sig the endpoint answers code 10000008 "interface
// sig verify failed" — the same code it returns for a detected MITM attack —
// so an unsigned request is indistinguishable from a reported attack at the
// caller. Verified against a live gateway: the identical body succeeds once
// this header is present.
func TestAntiMITMRequestSignsTheRequest(t *testing.T) {
	data := antiMITMProbeData()
	var sawSignature string
	var sawPath string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		sawSignature = r.Header.Get("X-Request-Sig")
		sawPath = r.URL.Path + "?" + r.URL.RawQuery
		if sawSignature == "" {
			_, _ = w.Write([]byte(`{"code":10000008,"message":"interface sig verify failed"}`))
			return
		}
		var request struct {
			Nonce string `json:"nonce"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			t.Fatal(err)
		}
		response := []byte(fmt.Sprintf(`{"code":0,"data":{"nonce":%q,"antiMITMEnable":1}}`, request.Nonce))
		w.Header().Set("X-Response-Sig", sangforHMAC(sangforSignatureKey(data), response))
		_, _ = w.Write(response)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	if err := session.performAntiMITMRequest(data, "csrf-token"); err != nil {
		t.Fatalf("signed anti-MITM request: %v", err)
	}
	if !strings.HasPrefix(sawPath, "/controller/v1/public/antiMITMRequest?") {
		t.Fatalf("request path = %q", sawPath)
	}
	if len(sawSignature) != 64 {
		t.Fatalf("X-Request-Sig = %q, want 64 hex chars", sawSignature)
	}
}
