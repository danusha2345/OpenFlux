package yandex

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/p1neappleXpress/OpenFlux/transport"
)

func TestVolgaFailedStartIsNotRunning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	tr := NewYandexVolgaTransport(srv.URL, transport.DefaultConfig())
	defer tr.Stop()
	for i := 0; i < 3; i++ {
		if err := tr.Start(); err == nil {
			t.Fatal("an unavailable document must fail to start")
		}
		if tr.IsRunning() || tr.IsConnected() {
			t.Fatal("failed authorization left a running or connected transport")
		}
		select {
		case <-tr.Done():
		default:
			t.Fatal("failed attempt did not release its lifecycle")
		}
	}
}

func TestVolgaCookieUpdatesKeepOneRelayAndStopWins(t *testing.T) {
	tr := NewYandexVolgaTransport("https://docs.yandex.ru/edit/test", transport.DefaultConfig())
	_ = tr.BaseTransport.Start()
	cfg := SlimVolgaConfig()
	cfg.WorkerCount = 2
	r := newRelayClient(&tr.auth, cfg, tr.stats)
	w := newWSListener(&tr.auth, nil, cfg, tr.stats, r, nil)
	tr.relay, tr.ws = r, w
	r.Start()
	t.Cleanup(func() { _ = tr.Stop() })
	for i := 0; i < 20; i++ {
		if err := tr.ApplyCookies(map[string]string{"session": "test"}); err != nil {
			t.Fatal(err)
		}
		if tr.relay != r || tr.ws != w || r.ctx.Err() != nil {
			t.Fatal("a cookie update replaced the live worker pool")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _ = tr.ApplyCookies(map[string]string{"session": "test"}) }()
		go func() { defer wg.Done(); _ = tr.Stop() }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop or cookie update blocked")
	}
	if tr.IsRunning() || tr.IsConnected() || tr.relay != nil || tr.ws != nil {
		t.Fatal("cookie update restarted the transport after Stop")
	}
	if r.ctx.Err() == nil || w.ctx.Err() == nil {
		t.Fatal("old links were not cancelled")
	}
}

func TestRelayConcurrentStartStop(t *testing.T) {
	tr := NewYandexVolgaTransport("", transport.DefaultConfig())
	cfg := SlimVolgaConfig()
	cfg.WorkerCount = 2
	for attempt := 0; attempt < 20; attempt++ {
		r := newRelayClient(&tr.auth, cfg, tr.stats)
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(2)
			go func() { defer wg.Done(); r.Start() }()
			go func() { defer wg.Done(); r.Stop() }()
		}
		wg.Wait()
		if err := r.Send([]byte("packet")); err == nil {
			t.Fatal("stopped relay accepted a packet")
		}
	}
}
