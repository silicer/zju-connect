package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// sessionLifetimeStub serves just enough of the control plane for Refresh.
func sessionLifetimeStub(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if strings.Contains(r.URL.Path, "authConfig") {
			_, _ = w.Write([]byte(`{"code":0,"data":{"isLogin":1,"csrfToken":"c"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
	}))
	t.Cleanup(server.Close)
	return server
}

// TestSessionOutlivesSetupContext covers the production sequence: SetupContext
// builds a Session bound to setupCtx, then returns, which cancels setupCtx. The
// refresh goroutine keeps using that Session until Close, so a request after
// setup returns must still work.
func TestSessionOutlivesSetupContext(t *testing.T) {
	var hits atomic.Int32
	server := sessionLifetimeStub(t, &hits)

	setupCtx, cancelSetup := context.WithCancel(context.Background())
	session := NewSessionContext(setupCtx, strings.TrimPrefix(server.URL, "https://"), nil)
	session.Restore("device", "sid", nil)

	lifetime, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	if err := session.SetLifetime(lifetime); err != nil {
		t.Fatalf("SetLifetime: %v", err)
	}

	// SetupContext returns here, running its deferred cancelSetup().
	cancelSetup()

	if _, err := session.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh after setup returned: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatal("refresh never reached the gateway")
	}
}

// TestSessionLifetimeStillStopsOnCancel is the other half: rebinding must not
// make the session immortal. Cancelling the lifetime it was rebound to has to
// stop its requests, or Close would no longer shut the refresh goroutine down.
func TestSessionLifetimeStillStopsOnCancel(t *testing.T) {
	var hits atomic.Int32
	server := sessionLifetimeStub(t, &hits)

	setupCtx, cancelSetup := context.WithCancel(context.Background())
	defer cancelSetup()
	session := NewSessionContext(setupCtx, strings.TrimPrefix(server.URL, "https://"), nil)
	session.Restore("device", "sid", nil)

	lifetime, cancelLifetime := context.WithCancel(context.Background())
	if err := session.SetLifetime(lifetime); err != nil {
		t.Fatalf("SetLifetime: %v", err)
	}
	cancelLifetime()

	_, err := session.Refresh(context.Background())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("after lifetime cancel got %v, want context.Canceled", err)
	}
}

func TestSetLifetimeRejectsNilAndCancelledContext(t *testing.T) {
	session := NewSession("vpn.example", nil)

	//nolint:staticcheck // this asserts the nil guard explicitly
	if err := session.SetLifetime(nil); err == nil {
		t.Fatal("SetLifetime(nil) = nil, want error")
	}

	dead, cancel := context.WithCancel(context.Background())
	cancel()
	if err := session.SetLifetime(dead); !errors.Is(err, context.Canceled) {
		t.Fatalf("SetLifetime(cancelled) = %v, want context.Canceled", err)
	}
}
