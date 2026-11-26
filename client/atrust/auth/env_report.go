package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/mythologyli/zju-connect/log"
)

// endpointStrategyResult is the subset of the endpointStrategy response we act on.
type endpointStrategyResult struct {
	Code int `json:"code"`
	Data struct {
		// Env lists the variables the portal wants evaluated and reported.
		Env []struct {
			Name   string `json:"name"`
			Type   string `json:"type"`
			BindID string `json:"bindId"`
		} `json:"env"`
		Interval    int   `json:"interval"`
		ReportItems []any `json:"reportItems"`
		// Ticket is a refreshed session ticket; later calls must use this one.
		Ticket string `json:"ticket"`
	} `json:"data"`
	Message string `json:"message"`
}

// fetchEndpointStrategy asks the portal what it wants reported before auth.
func (s *Session) fetchEndpointStrategy(timing string) (*endpointStrategyResult, error) {
	log.Printf("Perform GET /controller/v1/public/endpointStrategy?timing=%s", timing)

	params := WithSharedParams(nil)
	params.Set("timing", timing)

	u := s.baseURL + "/controller/v1/public/endpointStrategy?" + params.Encode()
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	s.applyDeviceHeaders(req)

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	log.DebugPrintf("Received endpoint strategy: %s", string(body))

	var res endpointStrategyResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("endpointStrategy failed with code %d: %s", res.Code, res.Message)
	}
	return &res, nil
}

// reportEnvBeforeLogin performs the pre-login environment report the portal asks
// for in the credential response ("env":{"need":true,"timing":"pre-login"}).
//
// The portal endpoint takes a DIFFERENT shape from the local agent's
// /v1/service/reportEnvBeforeLogin. This is the portal wire format, matching the
// browser path's payload: ticket and deviceId at the top level, with the
// endpoint description nested under env.endpoint.
func (s *Session) reportEnvBeforeLogin() error {
	timing := s.envTiming
	if timing == "" {
		timing = "pre-login"
	}

	strategy, err := s.fetchEndpointStrategy(timing)
	if err != nil {
		return err
	}
	if strategy.Data.Ticket != "" {
		s.ticket = strategy.Data.Ticket
	}

	// The portal tracks devices by the id the client reports. It answers
	// "deviceId not exist" when the top-level field is missing.
	env := map[string]any{
		"endpoint": map[string]any{
			"device_id": s.deviceID,
			"device": map[string]any{
				"type": "client",
			},
			"mac_addresses": s.macAddresses,
		},
	}
	if len(strategy.Data.Env) > 0 {
		vars := make(map[string]any, len(strategy.Data.Env))
		for _, v := range strategy.Data.Env {
			vars[v.Name] = nil
		}
		env["vars"] = vars
	}

	payload := map[string]any{
		"ticket":   s.ticket,
		"deviceId": s.deviceID,
		"env":      env,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	log.DebugPrintf("Sending report env: %s", string(body))
	log.Printf("Perform POST /controller/v1/public/reportEnv (timing=%s)", timing)

	query := WithSharedParams(nil).Encode()
	u := s.baseURL + "/controller/v1/public/reportEnv?" + query
	req, err := http.NewRequest("POST", u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte("/controller/v1/public/reportEnv?"+query), body...)))
	s.applyDeviceHeaders(req)

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	log.DebugPrintf("Received report env: %s", string(respBody))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(respBody, &re); err != nil {
		return err
	}
	if re.Code != 0 {
		return fmt.Errorf("reportEnv failed with code %d: %s", re.Code, re.Message)
	}
	return nil
}
