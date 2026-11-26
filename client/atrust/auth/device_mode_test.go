package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestApplyDeviceHeadersOnlyInDeviceMode pins the header set the native aTrust
// client sends on portal JSON calls. In device mode zju-connect must mirror it;
// in the browser fallback it must not add these.
func TestApplyDeviceHeadersOnlyInDeviceMode(t *testing.T) {
	cases := []struct {
		name      string
		deviceEnv bool
		wantSec   string
	}{
		{"device mode", true, "cross-site"},
		{"browser mode", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{deviceEnv: tc.deviceEnv}
			req, err := http.NewRequest("POST", "https://vpn.example/passport/v1/auth/psw", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			s.applyDeviceHeaders(req)

			if got := req.Header.Get("Sec-Fetch-Site"); got != tc.wantSec {
				t.Fatalf("Sec-Fetch-Site = %q, want %q", got, tc.wantSec)
			}
			if tc.deviceEnv {
				if got := req.Header.Get("Accept"); !strings.Contains(got, "application/json") {
					t.Fatalf("Accept = %q, want application/json", got)
				}
				if got := req.Header.Get("Sec-Fetch-Dest"); got != "empty" {
					t.Fatalf("Sec-Fetch-Dest = %q, want empty", got)
				}
			}
		})
	}
}

// TestDeviceModeSkipsBrowserReportEnv locks in the behavioural difference that
// matters: with a device-shaped env, Login must not call the browser-only
// /controller/v1/public/reportEnv, because that endpoint labels the endpoint
// device.type="browser" and contradicts the native-client report.
//
// The real client never posts that endpoint at all.
func TestDeviceModeSkipsBrowserReportEnv(t *testing.T) {
	var reportEnvCalled bool
	srv := stubAuthServer(t, &reportEnvCalled)
	defer srv.Close()

	s := newTLSTestSession(srv)
	_, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		SDPEnv:   "5f77fb7db63969f7d1205416f422eabc153e4b2295c05d4c7fce201e2fdeb7f9",
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if reportEnvCalled {
		t.Fatal("device mode must not call /controller/v1/public/reportEnv")
	}
}

// TestBrowserModeStillReportsEnv is the counterpart: without a supplied env the
// previous behaviour (post the browser report) is preserved unchanged.
func TestBrowserModeStillReportsEnv(t *testing.T) {
	var reportEnvCalled bool
	srv := stubAuthServer(t, &reportEnvCalled)
	defer srv.Close()

	s := newTLSTestSession(srv)
	_, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		// Auto would upgrade to the device identity because the stub server
		// offers a challenge, so ask for the browser identity explicitly.
		Mode: LoginModeBrowser,
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if !reportEnvCalled {
		t.Fatal("browser mode must still call /controller/v1/public/reportEnv")
	}
}

// stubAuthServer returns an httptest server that behaves like a minimal aTrust
// gateway. reportEnv records whether the browser-only report endpoint was hit.
//
// A real RSA modulus/exponent is supplied so the credential step can actually
// encrypt the password and proceed to reportEnv.
// stubModulus is a place-sized hexadecimal modulus; the stub server never
// decrypts anything, it just needs a non-empty value for the key derivation.
const stubModulus = "9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080"

func stubAuthServer(t *testing.T, reportEnv *bool) *httptest.Server {
	return stubAuthServerRecording(t, reportEnv, nil)
}

// stubAuthServerRecording is stubAuthServer plus an optional pointer that
// receives the x-sdp-env header the credential call actually sent.
func stubAuthServerRecording(t *testing.T, reportEnv *bool, sentEnv *string) *httptest.Server {
	t.Helper()
	// 2048-bit modulus suffices; the server never decrypts in these tests.
	const modulus = "C4A3B2E1D0F9E8D7C6B5A4938271605142334251607182930415263748596071829" +
		"3041526374859607182930415263748596071829304152637485960718293041526374" +
		"8596071829304152637485960718293041526374859607182930415263748596071829" +
		"3041526374859607182930415263748596071829304152637485960718293041526374" +
		"85960718293041526374859607182930415263748596071829304152637485960718293"
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "public/reportEnv"):
			if reportEnv != nil {
				*reportEnv = true
			}
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.Contains(r.URL.Path, "authConfig"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"isLogin":0,"csrfToken":"c",` +
				`"pubKey":"` + modulus + `","pubKeyExp":"65537","antiReplayRand":"0011223344556677",` +
				`"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}],` +
				`"antiMITMAttackData":{"enable":0,` +
				`"devicePubKeyMod":"` + stubModulus + `","devicePubKeyExp":"10001",` +
				`"challenge":"stub-challenge-value"}}}`))
		case strings.Contains(r.URL.Path, "auth/psw"):
			if sentEnv != nil {
				*sentEnv = r.Header.Get("x-sdp-env")
			}
			// ticket is required before reportEnv; provide one so the flow can
			// reach the browser report path in the non-device case.
			_, _ = w.Write([]byte(`{"code":0,"data":{"nextService":"auth/authCheck",` +
				`"ticket":"stub-ticket"}}`))
		case strings.Contains(r.URL.Path, "authCheck"):
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		case strings.Contains(r.URL.Path, "onlineInfo"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"username":"u"}}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		}
	}))
}

// stubAuthServerWithoutChallenge behaves like a gateway that offers no anti-MITM
// data at all, so no device identity can be derived locally.
func stubAuthServerWithoutChallenge(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "authConfig"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"isLogin":0,"csrfToken":"c",` +
				`"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		}
	}))
}

// TestLoginModeDeviceForcesNativeIdentity covers the explicit identity switch:
// device mode derives its own env from the server challenge, so it must neither
// need a supplied env nor post the browser-only reportEnv.
func TestLoginModeDeviceForcesNativeIdentity(t *testing.T) {
	var reportEnvCalled bool
	srv := stubAuthServer(t, &reportEnvCalled)
	defer srv.Close()

	s := newTLSTestSession(srv)
	if _, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		Mode:     LoginModeDevice,
	}); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if reportEnvCalled {
		t.Fatal("device mode must not call /controller/v1/public/reportEnv")
	}
	if !s.deviceEnv {
		t.Fatal("device mode must present the native identity")
	}
}

// TestLoginModeBrowserSuppressesEnv is the mirror case: an explicit browser
// request must not send a device-shaped env and must keep the legacy report.
// It asserts the header actually put on the wire, not just the internal flag,
// because that is where the two identities can diverge.
func TestLoginModeBrowserSuppressesEnv(t *testing.T) {
	var reportEnvCalled bool
	var sentEnv string
	srv := stubAuthServerRecording(t, &reportEnvCalled, &sentEnv)
	defer srv.Close()

	s := newTLSTestSession(srv)
	if _, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		Mode:     LoginModeBrowser,
		// Even with a supplied env, browser mode must ignore it.
		SDPEnv: "5f77fb7db63969f7d1205416f422eabc153e4b2295c05d4c7fce201e2fdeb7f9",
	}); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if !reportEnvCalled {
		t.Fatal("browser mode must call /controller/v1/public/reportEnv")
	}
	if s.deviceEnv {
		t.Fatal("browser mode must not present the native identity")
	}
	if sentEnv != browserSDPEnv("dev-1") {
		t.Fatalf("browser mode sent x-sdp-env = %q, want the legacy base64 payload", sentEnv)
	}
	if strings.Contains(sentEnv, "5f77fb7d") {
		t.Fatal("browser mode leaked the supplied device-shaped env")
	}
}

// TestDeviceModeSendsSuppliedEnvOnWire pins that the supplied value really is
// what reaches the gateway, not merely what the session stores.
func TestDeviceModeSendsSuppliedEnvOnWire(t *testing.T) {
	const supplied = "5f77fb7db63969f7d1205416f422eabc153e4b2295c05d4c7fce201e2fdeb7f9"

	var reportEnvCalled bool
	var sentEnv string
	srv := stubAuthServerRecording(t, &reportEnvCalled, &sentEnv)
	defer srv.Close()

	s := newTLSTestSession(srv)
	if _, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		Mode:     LoginModeDevice,
		SDPEnv:   supplied,
	}); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if sentEnv != supplied {
		t.Fatalf("credential call sent x-sdp-env = %q, want the supplied value", sentEnv)
	}
}

// TestLoginModeDeviceFailsWithoutChallenge verifies device mode fails loudly
// instead of silently downgrading to the browser identity. The stub server
// reports no anti-MITM challenge and no env is supplied, so there is nothing to
// derive a device identity from.
func TestLoginModeDeviceFailsWithoutChallenge(t *testing.T) {
	srv := stubAuthServerWithoutChallenge(t)
	defer srv.Close()

	s := newTLSTestSession(srv)
	_, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		Mode:     LoginModeDevice,
	})
	if err == nil {
		t.Fatal("device mode without challenge data must fail, not downgrade")
	}
	if !strings.Contains(err.Error(), "login mode device") {
		t.Fatalf("error = %v, want a login-mode-device diagnostic", err)
	}
}

// TestParseLoginMode covers the accepted spellings; the aliases exist so a
// config file written by hand ("client", "native", "web", "portal") works.
func TestParseLoginMode(t *testing.T) {
	cases := map[string]LoginMode{
		"":        LoginModeAuto,
		"auto":    LoginModeAuto,
		"device":  LoginModeDevice,
		"client":  LoginModeDevice,
		"native":  LoginModeDevice,
		"browser": LoginModeBrowser,
		"web":     LoginModeBrowser,
		"portal":  LoginModeBrowser,
	}
	for in, want := range cases {
		got, err := ParseLoginMode(in)
		if err != nil {
			t.Fatalf("ParseLoginMode(%q) error = %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseLoginMode(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := ParseLoginMode("nonsense"); err == nil {
		t.Fatal("ParseLoginMode should reject unknown modes")
	}
}
