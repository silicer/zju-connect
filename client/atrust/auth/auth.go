package auth

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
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
	// ctx lifecycle is guarded by ctxMu because SetLifetime may rebind it while
	// requests are in flight on other goroutines.
	ctxMu        sync.RWMutex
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
	// env is the effective x-sdp-env value for this session. It is resolved once
	// by resolveEnv after authConfig and then read verbatim by every request that
	// carries the header, so a gateway never sees two identities in one login.
	env string
	// suppliedEnv records that the caller provided x-sdp-env verbatim; such a
	// value must be used as-is rather than re-derived.
	suppliedEnv bool
	// suppliedEnvValue is the caller's x-sdp-env value, trimmed. It is only sent
	// when the session presents the native-client identity.
	suppliedEnvValue string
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

// SetLifetime rebinds the context that bounds this session's whole lifetime.
//
// NewSessionContext takes that context at construction time, which is right for
// a session that does not outlive its caller. A session that outlives the call
// that created it — SetupContext builds one and then keeps it for background
// refresh — needs to hand over a longer-lived context once setup succeeds,
// otherwise every later request fails with "context canceled" the moment
// setup's own context is cancelled on return.
//
// The replacement is deliberate rather than additive: the old context is
// normally the one being retired, so continuing to honour it would reintroduce
// the bug. Callers pass the context that should now bound the session, which
// for SetupContext is the client lifetime.
func (s *Session) SetLifetime(ctx context.Context) error {
	if ctx == nil {
		return errors.New("set session lifetime: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set session lifetime: %w", err)
	}
	s.ctxMu.Lock()
	s.ctx = ctx
	s.ctxMu.Unlock()
	return nil
}

func (s *Session) lifetime() context.Context {
	s.ctxMu.RLock()
	defer s.ctxMu.RUnlock()
	return s.ctx
}

func (s *Session) request(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.lifetime(), cancel)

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
	s.suppliedEnvValue = strings.TrimSpace(opts.SDPEnv)
	s.suppliedEnv = s.suppliedEnvValue != ""
	s.mode = opts.Mode

	isLogin, authInfoList, err := s.authConfig(false, true)
	if err != nil {
		return LoginResult{}, err
	}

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

	// Resolve the identity only once a login is actually required: an existing
	// session must not fail because the gateway offers no anti-MITM data.
	if err := s.resolveEnv(opts.DeviceID); err != nil {
		return LoginResult{}, err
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

	// The credential response may ask for a pre-login environment report. The
	// native aTrust client honours that request; skipping it leaves the session
	// half-registered and authCheck answers with a generic 75599999.
	//
	// With no such request and the browser identity, keep the legacy behaviour of
	// posting /controller/v1/public/reportEnv. The native client never posts it,
	// because it labels the endpoint device.type="browser"; a session presenting
	// a device-shaped x-sdp-env must not contradict itself that way.
	//
	// A browser session that the gateway nonetheless asks to report first has no
	// coherent answer (the portal wants device facts that only a device session
	// claims to have), so say so instead of failing later with an opaque code.
	if s.envNeed {
		if !s.deviceEnv {
			log.Printf("Warning: the gateway requires a pre-login environment report, but -login-mode browser cannot produce one; consider auto or device")
		}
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

// browserSDPEnv is the legacy web-portal x-sdp-env payload: base64 JSON carrying
// only the device ID. Browser clients send this; gateways configured with a
// "client with virtual net component" login policy reject it with 75500000 at
// authCheck, which is why the native identity exists.
//
// The payload is marshalled rather than concatenated so a device ID containing
// quotes or backslashes still yields valid JSON. Device IDs are random hex in
// practice, but a caller-supplied -device-id need not be.
func browserSDPEnv(deviceID string) string {
	env, _ := json.Marshal(map[string]string{"deviceId": deviceID})
	return base64.StdEncoding.EncodeToString(env)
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

// resolveEnv decides the identity for this session and settles the single
// x-sdp-env value every subsequent request will send.
//
// It runs after authConfig so the key derivation has the server's anti-MITM
// challenge. Deriving here rather than lazily in the request path means a
// failure surfaces as a login error instead of a silent downgrade to the
// browser payload, which is what the gateway rejects with an opaque 75599999.
func (s *Session) resolveEnv(deviceID string) error {
	canDevice := s.suppliedEnv || s.canBuildEnv()

	switch s.mode {
	case LoginModeDevice:
		if !canDevice {
			return fmt.Errorf("login mode device: cannot build x-sdp-env (no -sdp-env supplied and server did not provide an anti-MITM challenge)")
		}
		s.deviceEnv = true
	case LoginModeBrowser:
		// Deliberately keep the legacy web-portal identity even when an env is
		// available; useful for comparing behaviour against a gateway.
		s.deviceEnv = false
	default: // LoginModeAuto
		s.deviceEnv = canDevice
	}

	if s.deviceEnv {
		switch {
		case s.suppliedEnv:
			s.env = s.suppliedEnvValue
			log.Printf("Using supplied x-sdp-env (%d chars)", len(s.env))
		default:
			data := s.serverAntiMITM
			env, err := EncodeSDPEnvWithServerData(
				data.DevicePubKeyMod, data.DevicePubKeyExp, data.Challenge,
				CollectSDPEnvWithMACs(deviceID, ClientVersionForEnv(), s.macAddresses),
			)
			if err != nil {
				return fmt.Errorf("build x-sdp-env from server challenge: %w", err)
			}
			s.env = env
			log.Printf("Built x-sdp-env from server challenge (%d hex chars)", len(env))
		}
	} else {
		s.env = browserSDPEnv(deviceID)
	}

	log.Printf("Presenting as %s client for this session", s.identityName())
	return nil
}

// identityName reports the identity that was actually resolved, not the
// requested mode. In auto mode a fallback to the browser payload is exactly the
// case an operator needs to see, and reporting the mode would hide it.
func (s *Session) identityName() string {
	if s.deviceEnv {
		return "device"
	}
	return "browser"
}

// canBuildEnv reports whether the server gave us enough data to derive
// x-sdp-env for this session.
func (s *Session) canBuildEnv() bool {
	d := s.serverAntiMITM
	return d.DevicePubKeyMod != "" && d.DevicePubKeyExp != "" && d.Challenge != ""
}
