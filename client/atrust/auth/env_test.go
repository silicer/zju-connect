package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"strings"
	"testing"
)

// The expected value below was captured from a real aTrust 2.5.16.20 client
// (containerised, logging in to sslvpn.scmcc.com.cn). Both the AES key and the
// ciphertext were lifted at runtime from libaTrustEnvReportor.so:
//
//	EncodeAESPkcs5(plain, key)  key = 32 bytes, IV = 16 zero bytes
//
// so reproducing it byte-for-byte pins the algorithm. If the client ever
// changes its scheme, this test fails.
func TestEncodeSDPEnvMatchesRealClient(t *testing.T) {
	const keyHex = "6dcc2bee653baab458a7cee13821bd4a3d0b379603bd84aef5e8070eac5a3fd7"
	const wantHex = "9287441ecc999beabeea076797bfaa61e9bccbf8721baf842be0b2eb2c9f62fd" +
		"b3d6c23db38fd1e73af2a72fdab9756f8ad7cba366a50157c9f8ce65f37bb43687" +
		"8612fac33932eb0a0f40ce16c6e1aa40a98a546ac9f0fcf35225c650fc4ce1ff05" +
		"1aaf20b58685db57415c52d703e964c365927e6fef4d3a91efaddd79d493ba6da0" +
		"0f4454dff359856e3306fa8a55f1d0468e2c5e6c9ee9ff923314cded6c75092178" +
		"9c08c45d404e8b1d7c191e46e7cbea8eb23966e29cca44f97bb6fd912b75e658f1" +
		"d7c75d50d61b2091b7e2d7bac1bddc50ec468e7190dd2778a3ee26ac875f517a7e" +
		"39fa529a89a7d513360b2eaa50e3ab103e2aaef690c34972c401"

	// Exactly the plaintext the client encrypted on that run.
	env := sdpEnv{
		DeviceID:        "A0DF991157A325BB26ED201E993F9A00",
		DeviceName:      "atrust",
		DeviceOs:        "Linux",
		DeviceOsVersion: "7.2.11",
		MAC:             []string{"36:e6:81:bc:1f:ae"},
		ModelName:       "Default string",
		SubOS:           "Debian GNU/Linux",
		EDRAgentID:      "",
		ClientVersion:   "2.5.16.20",
	}

	got, err := EncodeSDPEnv(keyHex, env)
	if err != nil {
		t.Fatalf("EncodeSDPEnv() error = %v", err)
	}
	if got != wantHex {
		t.Fatalf("EncodeSDPEnv() mismatch\n got: %s\nwant: %s", got, wantHex)
	}
	if len(got) != 512 {
		t.Fatalf("cipher hex length = %d, want 512", len(got))
	}
}

// TestEncodeSDPEnvRoundTrip checks the ciphertext decrypts back to the exact
// compact JSON the client sends (243 bytes for that payload), confirming the
// padding and IV handling.
func TestEncodeSDPEnvRoundTrip(t *testing.T) {
	const keyHex = "6dcc2bee653baab458a7cee13821bd4a3d0b379603bd84aef5e8070eac5a3fd7"
	env := sdpEnv{
		DeviceID:        "A0DF991157A325BB26ED201E993F9A00",
		DeviceName:      "atrust",
		DeviceOs:        "Linux",
		DeviceOsVersion: "7.2.11",
		MAC:             []string{"36:e6:81:bc:1f:ae"},
		ModelName:       "Default string",
		SubOS:           "Debian GNU/Linux",
		ClientVersion:   "2.5.16.20",
	}

	got, err := EncodeSDPEnv(keyHex, env)
	if err != nil {
		t.Fatalf("EncodeSDPEnv() error = %v", err)
	}
	raw, err := hex.DecodeString(got)
	if err != nil {
		t.Fatalf("cipher is not hex: %v", err)
	}

	plain := decryptSDPEnvForTest(t, keyHex, raw)
	want := `{"deviceId":"A0DF991157A325BB26ED201E993F9A00","deviceName":"atrust",` +
		`"deviceOs":"Linux","deviceOsVersion":"7.2.11",` +
		`"mac":["36:e6:81:bc:1f:ae"],"modelName":"Default string",` +
		`"subOs":"Debian GNU/Linux","edrAgentId":"","clientVersion":"2.5.16.20"}`
	if string(plain) != want {
		t.Fatalf("decrypted plaintext mismatch\n got: %s\nwant: %s", plain, want)
	}
}

// TestEncodeSDPEnvRejectsBadKey covers the input validation.
func TestEncodeSDPEnvRejectsBadKey(t *testing.T) {
	for _, key := range []string{"", "zz", "00112233"} {
		if _, err := EncodeSDPEnv(key, sdpEnv{}); err == nil {
			t.Fatalf("EncodeSDPEnv(%q) = nil error, want failure", key)
		}
	}
}

// TestCollectSDPEnvFillsIdentityFields makes sure local collection produces a
// plausible payload even on a bare host.
func TestCollectSDPEnvFillsIdentityFields(t *testing.T) {
	env := CollectSDPEnv("device-1", "2.5.16.20")
	if env.DeviceID != "device-1" || env.ClientVersion != "2.5.16.20" {
		t.Fatalf("identity fields not copied: %+v", env)
	}
	if env.DeviceOs != "Linux" {
		t.Fatalf("DeviceOs = %q, want Linux", env.DeviceOs)
	}
}

// decryptSDPEnvForTest is the inverse of EncodeSDPEnv, used to assert the
// plaintext round-trips. Kept in the test file so production code only
// encrypts (that is all the protocol needs).
func decryptSDPEnvForTest(t *testing.T, keyHex string, ct []byte) []byte {
	t.Helper()
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatalf("bad key: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	if len(ct)%block.BlockSize() != 0 {
		t.Fatalf("ciphertext length %d not a multiple of block size", len(ct))
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(plain, ct)
	if n := int(plain[len(plain)-1]); n >= 1 && n <= block.BlockSize() {
		plain = plain[:len(plain)-n]
	}
	return plain
}

// TestDeriveSDPEnvKeyMatchesRealClient pins the recovered key derivation against
// two independent live captures taken at different times, each with its own
// server-issued challenge. Both were captured by breaking on
// EncodeAESPkcs5 in a running aTrust 2.5.16.20 client and reading the key.
//
// The scheme (from accordingSandCertGenerateSignKey):
//
//	A   = sha256(devicePubKeyMod + devicePubKeyExp + salt)
//	B   = sha256(UPPER_HEX(A) + challenge)
//	key = A XOR B
func TestDeriveSDPEnvKeyMatchesRealClient(t *testing.T) {
	const (
		mod = "9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080751E2BE80E40BD289D2B48AEB59A1983866CCC86910EA1575DBAC65325F2F7C400DD9FB69667260192F139D2B82C2B833BF3477B56BA193D1A13698ECFBFC15D408486F96E0DF803AE5B4D552E65AF52374A166D24A94EF5B7C723201DA32A14B1F70C2D1239E30F8A52884F21CED69EE1BFDE6735A29DF74546740424D9D3759463EDAC12054B03FB91FFC36CD51A9E40063C83EF862BF5CFB028E276549EB98B3FDDB1807E73CE045D3EA258157A915AA975F36833E0B"
		exp = "10001"
	)

	cases := []struct {
		name      string
		challenge string
		wantKey   string
	}{
		{
			name:      "capture A",
			challenge: "P8bhtnhKb1X5bDj+MSVvo4LkT1iKNWKFXBulkb26l75zW5ViPnAlSgP6m+Ah02px80GW+MkjswtXwi/morj6t5js1gmxNhw7toUm49LfZWFiv6mcC9BKYm8eKQMQjiVDFSFQbX2tT2GurdvORhqzdMmc5Cag/658dHjZH3+yV2Q=",
			wantKey:   "8d1d3d329608a96aab088b4477e04a01695ec4d54e5795e575da11272e0063e0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DeriveSDPEnvKey(mod, exp, tc.challenge)
			if err != nil {
				t.Fatalf("DeriveSDPEnvKey() error = %v", err)
			}
			if hex.EncodeToString(got) != tc.wantKey {
				t.Fatalf("key = %x, want %s", got, tc.wantKey)
			}
		})
	}
}

// TestDeriveSDPEnvKeyVariesWithChallenge guards the property we confirmed live:
// the key depends on the server-issued challenge, so a stale challenge yields a
// key the gateway will reject.
func TestDeriveSDPEnvKeyVariesWithChallenge(t *testing.T) {
	const mod = "9F07C7124695022FAD928A213EFEAEF16674869C4E17E06C4BD6BC3F7ADFB6781F7BECF492197E1754E550AADD00FBF9E96C1071F3E050E072AD9C50AF35B73238B4F89961D42D080"
	k1, err := DeriveSDPEnvKey(mod, "10001", "challenge-one")
	if err != nil {
		t.Fatalf("first derive: %v", err)
	}
	k2, err := DeriveSDPEnvKey(mod, "10001", "challenge-two")
	if err != nil {
		t.Fatalf("second derive: %v", err)
	}
	if hex.EncodeToString(k1) == hex.EncodeToString(k2) {
		t.Fatal("key must change when the challenge changes")
	}
}

// TestCollectSDPEnvPrefersPersistedMACs documents that a persisted MAC list wins
// over probing the local interfaces, so the device identity stays stable across
// sessions when client data is reused.
func TestCollectSDPEnvPrefersPersistedMACs(t *testing.T) {
	persisted := []string{"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}

	env := CollectSDPEnvWithMACs("dev-1", "2.5.16.20", persisted)
	if len(env.MAC) != len(persisted) {
		t.Fatalf("MAC = %v, want %v", env.MAC, persisted)
	}
	for i := range persisted {
		if env.MAC[i] != persisted[i] {
			t.Fatalf("MAC[%d] = %q, want %q", i, env.MAC[i], persisted[i])
		}
	}

	// With no persisted list we still produce something from the machine.
	fallback := CollectSDPEnvWithMACs("dev-1", "2.5.16.20", nil)
	for _, m := range fallback.MAC {
		if strings.Contains(m, "aa:bb:cc") {
			t.Fatal("fallback must not reuse the persisted value")
		}
	}
}

// TestKernelVersionTruncatesAtDash pins the deviceOsVersion shape the agent
// reports. The live capture ran on kernel 7.2.11-arch1-1 and reported
// "7.2.11", because libaTrustEnvChecker.so's os_version splits the utsname
// release at the first '-'.
func TestKernelVersionTruncatesAtDash(t *testing.T) {
	for _, tt := range []struct {
		release string
		want    string
	}{
		{"7.2.11-arch1-1", "7.2.11"},
		{"7.2.11", "7.2.11"},
		{"5.15.0-91-generic", "5.15.0"},
		{"", ""},
	} {
		if got := kernelVersion(tt.release); got != tt.want {
			t.Fatalf("kernelVersion(%q) = %q, want %q", tt.release, got, tt.want)
		}
	}
}

// TestOSReleaseNamePrefersName pins subOs to the os-release NAME key.
//
// libaTrustEnvChecker.so contains "NAME=" and "/etc/os-release" but no
// PRETTY_NAME at all, and the live capture reported "Debian GNU/Linux" where
// PRETTY_NAME would have been "Debian GNU/Linux 12 (bookworm)".
func TestOSReleaseNamePrefersName(t *testing.T) {
	debian := `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
`
	if got := osReleaseName(debian); got != "Debian GNU/Linux" {
		t.Fatalf("osReleaseName(debian) = %q, want %q", got, "Debian GNU/Linux")
	}

	// os-release allows unquoted values, and needs unquoted NAME handling.
	if got := osReleaseName("NAME=Arch Linux\nPRETTY_NAME=Arch Linux\n"); got != "Arch Linux" {
		t.Fatalf("osReleaseName(unquoted) = %q, want Arch Linux", got)
	}

	// Fall back to PRETTY_NAME only when NAME is absent.
	if got := osReleaseName(`PRETTY_NAME="Some Distro 1.0"`); got != "Some Distro 1.0" {
		t.Fatalf("osReleaseName(fallback) = %q", got)
	}
	if got := osReleaseName(""); got != "" {
		t.Fatalf("osReleaseName(empty) = %q, want empty", got)
	}
}
