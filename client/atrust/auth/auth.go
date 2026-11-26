package auth

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/log"
)

const (
	UserAgent    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType"
	maxAttempts  = 5
	maxAuthSteps = 8
)

var sharedParams = url.Values{
	"clientType": {"SDPClient"},
	"platform":   {"Linux"},
	"lang":       {"en-US"},
}

func WithSharedParams(extra url.Values) url.Values {
	combined := make(url.Values, len(sharedParams)+len(extra))
	for k, v := range sharedParams {
		combined[k] = append([]string(nil), v...)
	}

	for k, v := range extra {
		for _, val := range v {
			// notice: not Add()
			combined.Set(k, val)
		}
	}

	return combined
}

type Cookie struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type ClientAuthData struct {
	Cookies           []Cookie        `json:"cookies"`
	DeviceID          string          `json:"device_id"`
	MACAddresses      []string        `json:"mac_addresses,omitempty"`
	ServerVersionInfo json.RawMessage `json:"server_version_info,omitempty"`
}

type ServerVersionInfo struct {
	Code int `json:"code"`
	Data struct {
		Capacities struct {
			ZeroRTT struct {
				Version string `json:"version"`
			} `json:"zeroRTT"`
		} `json:"capacities"`
		Options struct {
			Tun0RTT struct {
				Enable bool `json:"enable"`
			} `json:"tun0rtt"`
		} `json:"options"`
	} `json:"data"`
}

func ParseServerVersionInfo(data []byte) (ServerVersionInfo, error) {
	var info ServerVersionInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return info, fmt.Errorf("failed to parse aTrust server manifest: %w", err)
	}
	if info.Code != 0 {
		return info, fmt.Errorf("aTrust server manifest failed with code %d", info.Code)
	}
	return info, nil
}

func (i ServerVersionInfo) TCPTunnelZeroRTT() bool {
	return i.Data.Capacities.ZeroRTT.Version != "" && i.Data.Options.Tun0RTT.Enable
}

type Session struct {
	ctx          context.Context
	client       *http.Client
	deviceID     string
	macAddresses []string
	signKey      []byte
	username     string
	totpSecret   string

	baseHost string
	baseURL  string

	rid string
	env string
	// suppliedEnv records that the caller provided x-sdp-env verbatim; such a
	// value must be used as-is rather than re-derived.
	suppliedEnv bool
	// mode is the requested client identity.
	mode LoginMode
	// deviceEnv is resolved after authConfig and says whether this session will
	// present the native-client identity. It is true either because an env was
	// supplied or because one can be derived from the server challenge.
	deviceEnv bool
	// serverAntiMITM is the most recent antiMITMAttackData returned by
	// authConfig; it is the input to the x-sdp-env key derivation.
	serverAntiMITM antiMITMAttackData
	csrfToken      string
	pubKey         string
	pubKeyExp      string
	antiReplayRand string
	ticket         string
	nextService    string
	// envNeed/envTiming come from the credential response: the gateway asks for
	// an environment report before it will admit the session.
	envNeed   bool
	envTiming string

	response         map[string]json.RawMessage
	challengeHandler authchallenge.Handler
}

func NewSession(server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	return NewSessionContext(context.Background(), server, tlsKeyLogWriter, dialContext...)
}

func NewSessionContext(ctx context.Context, server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			KeyLogWriter:       tlsKeyLogWriter,
		},
	}
	if len(dialContext) > 0 && dialContext[0] != nil {
		tr.DialContext = dialContext[0]
	}
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Transport: tr, Jar: jar, Timeout: 20 * time.Second}

	return &Session{
		ctx:      ctx,
		client:   httpClient,
		baseHost: server,
		baseURL:  "https://" + server,
		rid:      base64.StdEncoding.EncodeToString([]byte(server)),
		response: make(map[string]json.RawMessage),
	}
}

func (s *Session) request(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.ctx, cancel)

	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}

	resp.Body = &releaseOnClose{ReadCloser: resp.Body, release: func() { stop(); cancel() }}
	return resp, nil
}

type releaseOnClose struct {
	io.ReadCloser
	release func()
}

func (b *releaseOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type AuthInfo struct {
	LoginDomain string `json:"loginDomain"`
	AuthID      string `json:"authId"`
	AuthType    string `json:"authType"`
	AuthName    string `json:"authName"`
	SubType     string `json:"subType"`
	LoginURL    string `json:"loginUrl"`
}

// LoginMode selects which client identity zju-connect presents to the gateway.
//
// The two identities are not just cosmetic: a real aTrust deployment can be
// configured to only admit the native client, and the gateway distinguishes them
// by whether the session carries a device-shaped x-sdp-env and whether it posts
// the browser-only /controller/v1/public/reportEnv.
type LoginMode int

const (
	// LoginModeAuto picks the native-client identity whenever an x-sdp-env can
	// be produced (supplied by the caller or derived from the server challenge),
	// and falls back to the browser identity otherwise.
	LoginModeAuto LoginMode = iota
	// LoginModeDevice forces the native-client identity. Login fails rather than
	// silently downgrading if no env can be produced.
	LoginModeDevice
	// LoginModeBrowser forces the legacy web-portal identity.
	LoginModeBrowser
)

func (m LoginMode) String() string {
	switch m {
	case LoginModeDevice:
		return "device"
	case LoginModeBrowser:
		return "browser"
	default:
		return "auto"
	}
}

// ParseLoginMode maps a user-facing string to a LoginMode.
func ParseLoginMode(s string) (LoginMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return LoginModeAuto, nil
	case "device", "client", "native":
		return LoginModeDevice, nil
	case "browser", "web", "portal":
		return LoginModeBrowser, nil
	default:
		return LoginModeAuto, fmt.Errorf("unknown login mode %q (want auto, device or browser)", s)
	}
}

type LoginOptions struct {
	DeviceID     string
	MACAddresses []string
	Cookies      []Cookie
	TOTPSecret   string
	// SDPEnv, when non-empty, is sent verbatim as the x-sdp-env header on the
	// authentication requests. Real aTrust clients obtain this value from the
	// local aTrust agent (/v1/service/getEnv, field data.encryptEnv) as a
	// 256-byte AES blob encoded as hex. Leaving it empty falls back to the
	// browser-shaped base64 JSON payload, which gateways enforcing the
	// "virtual net component" login policy reject with 75500000.
	SDPEnv string
	// Mode selects the client identity to present. The zero value is
	// LoginModeAuto, which preserves the previous behaviour.
	Mode             LoginMode
	ChallengeHandler authchallenge.Handler
}

type LoginResult struct {
	Username string
	SID      string
	Cookies  []Cookie
}

type LoginMethod interface {
	AuthType() string
	LoginDomain() string
	login(*Session, AuthInfo) error
}

func (s *Session) randSdpId(n ...int) string {
	length := 8
	if len(n) > 0 {
		length = n[0]
	}
	hexes := make([]byte, length)
	for i := 0; i < length; i++ {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes)
}

func (s *Session) withGraphCheckCode(process func(string) (int, error), graphCodeFile string) error {
	graphCheckCodeEnable, err := process("")
	if err != nil {
		return err
	}

	for attempt := 1; graphCheckCodeEnable == 1 && attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			log.Printf("Captcha attempt %d/%d", attempt, maxAttempts)
		}

		imgData, err := s.checkCode()
		if err != nil {
			return err
		}

		_, _, err = s.authConfig(false, true)
		if err != nil {
			return err
		}

		captchaResponse, err := s.challengeHandler.HandleClickCaptcha(authchallenge.ClickCaptchaChallenge{
			Image:      imgData,
			OutputPath: graphCodeFile,
			Message:    "Please enter the graph check code JSON:",
		})
		if err != nil {
			return fmt.Errorf("complete aTrust captcha challenge: %w", err)
		}
		graphCheckCode, err := graphCheckCodeFromResponse(captchaResponse, imgData)
		if err != nil {
			return fmt.Errorf("encode aTrust captcha response: %w", err)
		}

		log.DebugPrintf("graphCheckCode submitted: %s", graphCheckCode)

		graphCheckCodeEnable, err = process(graphCheckCode)
		if err != nil {
			return err
		}

		if graphCheckCodeEnable == 0 {
			return nil
		}

		log.Printf("Captcha verification failed (attempt %d/%d), retrying with new captcha...", attempt, maxAttempts)
	}

	if graphCheckCodeEnable != 0 {
		return fmt.Errorf("captcha verification failed after %d attempts", maxAttempts)
	}
	return nil
}

func (s *Session) GetAuthInfoList() ([]AuthInfo, error) {
	_, list, err := s.authConfig(false, true)
	return list, err
}

func (s *Session) continueAuth(step authStep) error {
	for attempt := 0; attempt < maxAuthSteps; attempt++ {
		log.DebugPrintf("Continue authentication: service=%s smsMode=%d", step.Service, step.SMSMode)

		var err error
		switch step.Service {
		case "":
			return nil
		case "auth/authCheck":
			step, err = s.authCheck()
		case "auth/sms":
			step, err = s.completeSMS(step)
		case "auth/customSms":
			step, err = s.completeCustomSMS()
		case "auth/totp":
			step, err = s.completeTOTP()
		case "auth/radius":
			step, err = s.completeRadius("auth/token")
		case "auth/challenge":
			step, err = s.completeRadius("auth/challenge")
		case "auth/accessCheck":
			step, err = s.accessCheck()
		case "auth/preEnhancedAuth", "auth/enhancedConfirm", "auth/enhancedDone":
			step, err = s.completeEnhancedAuth(step)
		case "auth/bindAuthDevice":
			step, err = s.bindAuthDevice()
		case "auth/token":
			return fmt.Errorf("token authentication type is missing")
		default:
			return fmt.Errorf("unsupported next authentication service: %s", step.Service)
		}
		if err != nil {
			return err
		}
	}

	return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
}

func (s *Session) completeSMS(step authStep) (authStep, error) {
	switch step.SMSMode {
	case smsWithAuthID:
		// HITSZ-style gateways refresh the ticket-bearing auth config before
		// querying the phone number and sending the SMS.
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	case smsWithoutAuthID:
		// SARI-style gateways refresh auth config after sending the SMS.
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}

	phoneNumbers, err := s.phoneNumber(step.AuthID)
	if err != nil {
		log.Printf("Warning: failed to get phone number: %v", err)
	} else if len(phoneNumbers) > 0 {
		log.Printf("Phone number: %s", strings.Join(phoneNumbers, ", "))
	}

	if err := s.authSms(step); err != nil {
		return authStep{}, err
	}

	if step.SMSMode == smsWithoutAuthID {
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	}

	return s.smsCheckCode(step)
}

func (s *Session) Login(method LoginMethod, opts LoginOptions) (LoginResult, error) {
	if len(opts.Cookies) > 0 {
		for _, cookie := range opts.Cookies {
			c := &http.Cookie{
				Name:  cookie.Name,
				Value: cookie.Value,
			}
			s.client.Jar.SetCookies(&url.URL{Host: cookie.Host, Scheme: cookie.Scheme}, []*http.Cookie{c})
		}
	}

	s.deviceID = opts.DeviceID
	s.macAddresses = opts.MACAddresses
	s.totpSecret = opts.TOTPSecret
	s.challengeHandler = opts.ChallengeHandler
	if s.challengeHandler == nil {
		s.challengeHandler = authchallenge.NewCLIHandler(authchallenge.CLIOptions{})
	}
	s.env = resolveSDPEnv(opts.SDPEnv, opts.DeviceID)
	s.suppliedEnv = strings.TrimSpace(opts.SDPEnv) != ""
	s.mode = opts.Mode

	isLogin, authInfoList, err := s.authConfig(false, true)
	if err != nil {
		return LoginResult{}, err
	}

	if err := s.resolveLoginMode(); err != nil {
		return LoginResult{}, err
	}
	log.Printf("Presenting as %s client for this session", s.mode.String())
	if isLogin == 1 {
		log.Println("Already logged in")
		username, err := s.onlineInfo()
		if err != nil {
			return LoginResult{}, err
		}
		sid, cookies := sessionCookies(s)
		return LoginResult{
			Username: username,
			SID:      sid,
			Cookies:  cookies,
		}, nil
	}

	if method == nil {
		return LoginResult{}, fmt.Errorf("login method is nil, but user is not logged in")
	}
	var foundAuthInfo *AuthInfo
	for _, authInfo := range authInfoList {
		if authInfo.AuthType == method.AuthType() && authInfo.LoginDomain == method.LoginDomain() {
			foundAuthInfo = &authInfo
			break
		}
	}
	if foundAuthInfo == nil {
		log.Printf("Available authentication methods: %+v", authInfoList)
		return LoginResult{}, fmt.Errorf("auth type/login domain combination not found: auth type: %s, login domain: %s", method.AuthType(), method.LoginDomain())
	}

	log.Printf("Starting login with auth type: %s, login domain: %s", method.AuthType(), method.LoginDomain())
	err = method.login(s, *foundAuthInfo)
	if err != nil {
		return LoginResult{}, err
	}

	// The real aTrust client never posts /controller/v1/public/reportEnv; that
	// endpoint is the browser/web-portal path and it labels the endpoint with
	// device.type="browser". A client that presents a device-shaped x-sdp-env
	// (obtained from the local agent) must behave like the native client and
	// skip it, otherwise the two reports contradict each other.
	// The credential step may ask for a pre-login environment report. The native
	// client honours that request; skipping it leaves the session in a state the
	// gateway answers with a generic 75599999 at authCheck.
	if s.envNeed {
		if reportErr := s.reportEnvBeforeLogin(); reportErr != nil {
			log.Printf("Pre-login env report failed: %v", reportErr)
		}
	} else if !s.deviceEnv {
		if err = s.reportEnv(); err != nil {
			return LoginResult{}, err
		}
	}

	nextService := s.nextService
	if nextService == "" {
		nextService = "auth/authCheck"
	}
	err = s.continueAuth(authStep{Service: nextService})
	if err != nil {
		return LoginResult{}, err
	}

	username, err := s.onlineInfo()
	if err != nil {
		return LoginResult{}, err
	}

	sid, cookies := sessionCookies(s)
	return LoginResult{
		Username: username,
		SID:      sid,
		Cookies:  cookies,
	}, nil
}

func sessionCookies(s *Session) (string, []Cookie) {
	cookies := make([]Cookie, 0)
	sid := ""
	for _, cookie := range s.client.Jar.Cookies(&url.URL{Host: s.baseHost, Scheme: "https"}) {
		if cookie.Name == "sid" {
			sid = cookie.Value
		}
		cookies = append(cookies, Cookie{
			Host:   s.baseHost,
			Scheme: "https",
			Name:   cookie.Name,
			Value:  cookie.Value,
		})
	}
	return sid, cookies
}

// resolveSDPEnv picks the value sent in the x-sdp-env header.
//
// Real aTrust clients send a 256-byte AES blob (hex encoded, 512 chars) that
// they obtain from the local agent's /v1/service/getEnv endpoint. The base64
// JSON form is what the browser/web client sends, and gateways configured with
// a "client with virtual net component" login policy reject it with code
// 75500000 at authCheck.
func resolveSDPEnv(supplied, deviceID string) string {
	if env := strings.TrimSpace(supplied); env != "" {
		log.Printf("Using supplied x-sdp-env (%d chars)", len(env))
		return env
	}
	return base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + deviceID + `"}`))
}

// applyDeviceHeaders adds the request headers the native aTrust client sends on
// portal JSON calls. They are cosmetic for most gateways but gateways that
// distinguish "native client" from "web portal" can look at them, so in device
// mode we mirror them exactly.
func (s *Session) applyDeviceHeaders(req *http.Request) {
	if !s.deviceEnv {
		return
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
}

// envForLogin returns the x-sdp-env value to send on the credential call.
//
// Native-client identity: send the caller's value verbatim if one was supplied,
// otherwise derive a fresh payload from the challenge the server just issued.
// Browser identity: always send the legacy base64 JSON, so a gateway sees a
// consistent story.
func (s *Session) envForLogin() string {
	if !s.deviceEnv {
		return s.env
	}
	if s.suppliedEnv {
		return s.env
	}
	data := s.serverAntiMITM
	env, err := EncodeSDPEnvWithServerData(
		data.DevicePubKeyMod, data.DevicePubKeyExp, data.Challenge,
		CollectSDPEnvWithMACs(s.deviceID, ClientVersionForEnv(), s.macAddresses),
	)
	if err != nil {
		log.Printf("Failed to build x-sdp-env from server data: %v", err)
		return s.env
	}
	log.Printf("Built x-sdp-env from server challenge (%d hex chars)", len(env))
	return env
}

// resolveLoginMode decides the identity for this session, now that authConfig
// has supplied whatever challenge the key derivation needs.
func (s *Session) resolveLoginMode() error {
	canDevice := s.suppliedEnv || s.canBuildEnv()

	switch s.mode {
	case LoginModeDevice:
		if !canDevice {
			return fmt.Errorf("login mode device: cannot build x-sdp-env (no supplied env and server did not provide anti-MITM challenge data)")
		}
		s.deviceEnv = true
	case LoginModeBrowser:
		// Deliberately keep the legacy web-portal identity even though an env
		// may be available; useful for comparing behaviour against a gateway.
		s.deviceEnv = false
	default: // LoginModeAuto
		s.deviceEnv = canDevice
	}
	return nil
}

// canBuildEnv reports whether the server gave us enough data to derive
// x-sdp-env for this session.
func (s *Session) canBuildEnv() bool {
	d := s.serverAntiMITM
	return d.DevicePubKeyMod != "" && d.DevicePubKeyExp != "" && d.Challenge != ""
}
