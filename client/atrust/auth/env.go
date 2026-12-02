package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
)

// sdpEnv is the plaintext payload the real aTrust client encrypts into the
// x-sdp-env header. Field names match the ones the client agent collects in
// sangfor::portal::get_env_resp::Data (see libaTrustEnvReportor.so).
//
// The real payload is a compact (no whitespace) JSON object; key order is
// preserved by using a struct rather than a map.
type sdpEnv struct {
	DeviceID        string   `json:"deviceId"`
	DeviceName      string   `json:"deviceName"`
	DeviceOs        string   `json:"deviceOs"`
	DeviceOsVersion string   `json:"deviceOsVersion"`
	MAC             []string `json:"mac"`
	ModelName       string   `json:"modelName"`
	SubOS           string   `json:"subOs"`
	EDRAgentID      string   `json:"edrAgentId"`
	ClientVersion   string   `json:"clientVersion"`
}

// EncodeSDPEnv builds the plaintext env JSON, encrypts it the way the real
// client does and returns the hex string to put in x-sdp-env.
//
// Recovered algorithm (verified against a live 2.5.16.20 client by comparing
// the produced ciphertext with the one the client actually sent):
//
//	plaintext = compact JSON of sdpEnv
//	cipher    = AES-256-CBC, IV = 16 zero bytes, PKCS#7 padding
//	header    = lower-case hex of cipher
//
// The key is a 32-byte value that the client derives internally from its
// signing salt plus session data; it is stable for a given device and server
// but is not yet reproduced here, so it is supplied by the caller.
func EncodeSDPEnv(keyHex string, env sdpEnv) (string, error) {
	key, err := hex.DecodeString(strings.TrimSpace(keyHex))
	if err != nil {
		return "", fmt.Errorf("decode sdp env key: %w", err)
	}
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return "", fmt.Errorf("sdp env key must be 16/24/32 bytes, got %d", len(key))
	}
	return encodeSDPEnvRaw(key, env)
}

// encodeSDPEnvRaw encrypts the env payload with an already-derived key.
func encodeSDPEnvRaw(key []byte, env sdpEnv) (string, error) {
	plain, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("marshal sdp env: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("new cipher: %w", err)
	}

	padded := pkcs7Pad(plain, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(out, padded)

	return hex.EncodeToString(out), nil
}

// CollectSDPEnv builds the env payload from the local machine, mirroring what
// the aTrust agent reports. Only the fields the native client always sends are
// filled; EDR fields are left empty because they require the aTrust agent.
func CollectSDPEnv(deviceID, clientVersion string) sdpEnv {
	return CollectSDPEnvWithMACs(deviceID, clientVersion, nil)
}

// CollectSDPEnvWithMACs is CollectSDPEnv with an explicit MAC address list.
//
// macs, when non-empty, is used verbatim instead of probing the interfaces.
// Callers pass the persisted MAC list from client data so the device identity
// stays stable across sessions even if the machine's NICs change (containers,
// VPN interfaces being created and removed, and so on).
func CollectSDPEnvWithMACs(deviceID, clientVersion string, macs []string) sdpEnv {
	host, _ := os.Hostname()

	family, version, subOS := osInfo()

	if len(macs) == 0 {
		macs = localMACs()
	}

	return sdpEnv{
		DeviceID:        deviceID,
		DeviceName:      host,
		DeviceOs:        family,
		DeviceOsVersion: version,
		MAC:             macs,
		ModelName:       dmiString("/sys/class/dmi/id/product_name"),
		SubOS:           subOS,
		EDRAgentID:      "",
		ClientVersion:   clientVersion,
	}
}

// localMACs returns non-loopback, non-virtual interface MAC addresses in the
// same "aa:bb:cc:dd:ee:ff" form the agent uses.
func localMACs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var macs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "tap") || strings.HasPrefix(name, "docker") {
			continue
		}
		macs = append(macs, iface.HardwareAddr.String())
	}
	sort.Strings(macs)
	return macs
}

func dmiString(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// osInfo mirrors the agent's endpoint.os.* triple. The agent reports the
// kernel version as deviceOsVersion on Linux.
func osInfo() (family, version, subOS string) {
	family = "Linux"
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		version = kernelVersion(strings.TrimSpace(string(raw)))
	}
	subOS = distroName()
	return family, version, subOS
}

// kernelVersion reduces a kernel release to the version the agent reports.
//
// libaTrustEnvChecker.so's os_version reads the utsname release and then
// splits it ("split OsVersion fail"); the split is on the first '-'. A live
// capture on kernel 7.2.11-arch1-1 produced "7.2.11", not the full release.
func kernelVersion(release string) string {
	if i := strings.IndexByte(release, '-'); i > 0 {
		return release[:i]
	}
	return release
}

func distroName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	return osReleaseName(string(raw))
}

// osReleaseName extracts the distribution name from os-release content.
//
// The agent reads the NAME= key ("NAME=" and "/etc/os-release" are both in
// libaTrustEnvChecker.so; PRETTY_NAME does not appear in it at all). That
// matters: Debian's NAME is "Debian GNU/Linux" while PRETTY_NAME is
// "Debian GNU/Linux 12 (bookworm)", and the live capture carried the bare
// "Debian GNU/Linux" — i.e. the NAME value.
func osReleaseName(content string) string {
	values := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	for _, key := range []string{"NAME", "NAME_EN", "PRETTY_NAME"} {
		if v := values[key]; v != "" {
			return v
		}
	}
	return ""
}

// DeriveSDPEnvKey reproduces the AES key the real aTrust client uses for
// x-sdp-env. Everything it needs comes from the server's authConfig response
// plus the constant signing salt, so no capture is required.
//
// The derivation is the same one sangforSignatureKey implements: the SDK uses
// one signing salt for both the MITM signature and the env blob.
//
// Recovered from sangfor::utilities::accordingSandCertGenerateSignKey
// (libSdpPcMITMAdapter.so+0xd0910), verified byte-exactly against two
// independent live captures with different challenges:
//
//	base = devicePubKeyMod + devicePubKeyExp
//	A    = sha256(base + salt)                        (32 raw bytes)
//	B    = sha256(UPPER_HEX(A) + challenge)           (32 raw bytes)
//	key  = A XOR B
func DeriveSDPEnvKey(devicePubKeyMod, devicePubKeyExp, challenge string) ([]byte, error) {
	if devicePubKeyMod == "" || devicePubKeyExp == "" {
		return nil, fmt.Errorf("derive x-sdp-env key: empty device public key")
	}
	return sangforSignatureKey(antiMITMAttackData{
		DevicePubKeyMod: devicePubKeyMod,
		DevicePubKeyExp: devicePubKeyExp,
		Challenge:       challenge,
	}), nil
}

// EncodeSDPEnvWithServerData builds x-sdp-env end to end from the server's
// authConfig antiMITMAttackData plus locally collected device facts.
func EncodeSDPEnvWithServerData(devicePubKeyMod, devicePubKeyExp, challenge string, env sdpEnv) (string, error) {
	key, err := DeriveSDPEnvKey(devicePubKeyMod, devicePubKeyExp, challenge)
	if err != nil {
		return "", err
	}
	return encodeSDPEnvRaw(key, env)
}

// ClientVersionForEnv reports the aTrust client version advertised in the env
// payload, parsed from UserAgent.
func ClientVersionForEnv() string {
	const marker = "aTrustTray/"
	i := strings.Index(UserAgent, marker)
	if i < 0 {
		return ""
	}
	rest := UserAgent[i+len(marker):]
	if j := strings.IndexAny(rest, " \t"); j >= 0 {
		return rest[:j]
	}
	return rest
}
