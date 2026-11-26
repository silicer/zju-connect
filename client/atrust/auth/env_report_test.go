package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestPreLoginEnvReportRunsWhenRequested pins the fix for the 75599999 report:
// when the credential step answers with env.need=true, the session must call
// endpointStrategy and then POST the pre-login env report before authCheck.
//
// The real gateway sends exactly this in its auth/psw response:
//
//	"env":{"need":true,"timing":"pre-login"}
//
// and answers authCheck with a generic 75599999 if the report never arrives.
func TestPreLoginEnvReportRunsWhenRequested(t *testing.T) {
	var (
		mu             sync.Mutex
		publicReport   bool
		reportBody     string
		userReportSeen bool
		strategySeen   bool
		order          []string
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		order = append(order, r.URL.Path)
		mu.Unlock()

		switch {
		case strings.Contains(r.URL.Path, "authConfig"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"isLogin":0,"csrfToken":"c",` +
				`"pubKey":"9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080751E2BE80E40BD289D2B48AEB59A1983866CCC86910EA1575DBAC65325F2F7C400DD9FB69667260192F139D2B82C2B833BF3477B56BA193D1A13698ECFBFC15D408486F96E0DF803AE5B4D552E65AF52374A166D24A94EF5B7C723201DA32A14B1F70C2D1239E30F8A52884F21CED69EE1BFDE6735A29DF74546740424D9D3759463EDAC12054B03FB91FFC36CD51A9E40063C83EF862BF5CFB028E276549EB98B3FDDB1807E73CE045D3EA258157A915AA975F36833E0B","pubKeyExp":"65537","antiReplayRand":"0011223344556677",` +
				`"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}],` +
				`"antiMITMAttackData":{"enable":0,` +
				`"devicePubKeyMod":"9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080751E2BE80E40BD289D2B48AEB59A1983866CCC86910EA1575DBAC65325F2F7C400DD9FB69667260192F139D2B82C2B833BF3477B56BA193D1A13698ECFBFC15D408486F96E0DF803AE5B4D552E65AF52374A166D24A94EF5B7C723201DA32A14B1F70C2D1239E30F8A52884F21CED69EE1BFDE6735A29DF74546740424D9D3759463EDAC12054B03FB91FFC36CD51A9E40063C83EF862BF5CFB028E276549EB98B3FDDB1807E73CE045D3EA258157A915AA975F36833E0B","devicePubKeyExp":"10001",` +
				`"challenge":"stub-challenge"}}}`))
		case strings.Contains(r.URL.Path, "auth/psw"):
			// This is the shape the real gateway returns.
			_, _ = w.Write([]byte(`{"code":0,"data":{"ticket":"tk-1",` +
				`"nextService":"auth/authCheck","env":{"need":true,"timing":"pre-login"}}}`))
		case strings.Contains(r.URL.Path, "endpointStrategy"):
			mu.Lock()
			strategySeen = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0,"data":{"env":[],"interval":60,` +
				`"reportItems":[],"ticket":"tk-2"},"message":"OK"}`))
		case strings.Contains(r.URL.Path, "controller/v1/public/reportEnv"):
			var body map[string]json.RawMessage
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			publicReport = true
			reportBody = string(raw)
			mu.Unlock()
			// Mirror the portal's validation exactly: Env is required and must
			// decode into map[string]interface{}.
			rawEnv, ok := body["env"]
			if !ok {
				_, _ = w.Write([]byte(`{"code":10000001,"message":` +
					`"ERR_INVALID_ARGUMENT: bad json body: Key: 'ReportEnvParams.Env' Error:Field validation for 'Env' failed on the 'required' tag"}`))
				return
			}
			var envMap map[string]any
			if err := json.Unmarshal(rawEnv, &envMap); err != nil || envMap == nil {
				msg := "json: cannot unmarshal array into Go struct field ReportEnvParams.env of type map[string]interface {}"
				_, _ = w.Write([]byte(`{"code":10000001,"message":"ERR_INVALID_ARGUMENT: bad json body: ` + msg + `"}`))
				return
			}
			// The portal tracks devices by this top-level field.
			var devID string
			if rawDev, ok := body["deviceId"]; ok {
				_ = json.Unmarshal(rawDev, &devID)
			}
			if devID == "" {
				_, _ = w.Write([]byte(`{"code":10000001,"message":"ERR_INVALID_ARGUMENT: deviceId not exist"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"message":"OK"}`))
		case strings.Contains(r.URL.Path, "controller/v1/user/reportEnv"):
			mu.Lock()
			userReportSeen = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.Contains(r.URL.Path, "authCheck"):
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		case strings.Contains(r.URL.Path, "onlineInfo"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"username":"u"}}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		}
	}))
	defer srv.Close()

	s := newTLSTestSession(srv)
	if _, err := s.Login(PasswordLogin{Username: "u", Password: "p", Domain: "local"}, LoginOptions{
		DeviceID: "dev-1",
		Mode:     LoginModeDevice,
	}); err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if !strategySeen {
		t.Error("endpointStrategy was not called")
	}
	if !publicReport {
		t.Error("pre-login reportEnv was not posted even though the gateway asked for it")
	}
	if userReportSeen {
		t.Error("device mode must not post the post-login user/reportEnv")
	}
	if !strings.Contains(reportBody, `"env"`) {
		t.Fatalf("report body must carry the env field, got %s", reportBody)
	}
	// The portal tracks devices by the top-level deviceId, so it must be set.
	var parsed struct {
		DeviceID string         `json:"deviceId"`
		Env      map[string]any `json:"env"`
	}
	if err := json.Unmarshal([]byte(reportBody), &parsed); err != nil {
		t.Fatalf("unmarshal report body: %v", err)
	}
	if parsed.DeviceID != "dev-1" {
		t.Fatalf("deviceId = %q, want dev-1", parsed.DeviceID)
	}
	if _, ok := parsed.Env["endpoint"]; !ok {
		t.Fatalf("env.endpoint missing: %v", parsed.Env)
	}
}
