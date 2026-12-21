package transport

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type slowStartCarrier struct {
	*BaseTransport
	gate chan struct{}
	once sync.Once
}

func (c *slowStartCarrier) Start() error      { <-c.gate; return errors.New("provider unavailable") }
func (c *slowStartCarrier) Stop() error       { c.once.Do(func() { close(c.gate) }); return nil }
func (c *slowStartCarrier) Send([]byte) error { return errors.New("provider unavailable") }

func TestSlowProviderDoesNotBlockWorkingSession(t *testing.T) {
	client, exit, _, _ := linkedSessions(t, "direct")
	for _, s := range []*Session{client, exit} {
		carrier := &slowStartCarrier{BaseTransport: NewBaseTransport(DefaultConfig()), gate: make(chan struct{})}
		// Release the fake before linkedSessions' Stop cleanup: its Start
		// stands in for a provider's slow but bounded HTTP request.
		t.Cleanup(func() { _ = carrier.Stop() })
		if err := s.AddTransport("slow", carrier, testSessionSecret, testSessionCtx, 200); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		if err := exit.Start(); err != nil {
			done <- err
			return
		}
		done <- client.Start()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an unrelated provider blocked the working direct channel")
	}
	if !client.IsConnected() {
		t.Fatal("direct handshake did not finish")
	}
}
