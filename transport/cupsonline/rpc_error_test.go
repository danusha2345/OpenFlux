package cupsonline

import "testing"

func TestRoomCountCanBeSizedForSmallNodes(t *testing.T) {
	for _, c := range []struct {
		value string
		want  int
	}{{"", 8}, {"2", 2}, {"0", 2}, {"1000", 32}, {"invalid", 8}} {
		t.Setenv("CUPS_ROOMS", c.value)
		if got := DefaultCupsonlineConfig().NumRooms; got != c.want {
			t.Fatalf("CUPS_ROOMS=%q: got %d, want %d", c.value, got, c.want)
		}
	}
}

func TestRPCErrorDoesNotRequireAnObject(t *testing.T) {
	for _, raw := range []string{
		`{"error":"temporarily unavailable"}`,
		`{"error":true}`,
		`{"error":503}`,
		`{"error":["unavailable"]}`,
		`{"error":{"code":429}}`,
	} {
		t.Run(raw, func(t *testing.T) {
			w := &cupsWS{stats: &channelStats{}, budget: newRPCBudget(1)}
			w.handleReply([]byte(raw))
			if got := w.stats.rpcErrors.Load(); got != 1 {
				t.Fatalf("error count = %d, want 1", got)
			}
		})
	}
}

func TestRoomInfoRejectsMissingText(t *testing.T) {
	for _, rep := range []map[string]interface{}{
		nil,
		{"rpc": "unavailable"},
		{"rpc": map[string]interface{}{"data": "unavailable"}},
		{"rpc": map[string]interface{}{"data": map[string]interface{}{"code": 123}}},
	} {
		if _, err := decodeRoomCode(rep); err == nil {
			t.Fatal("an invalid reply was treated as an empty document")
		}
	}
	for _, text := range []string{"", "existing document"} {
		rep := map[string]interface{}{"rpc": map[string]interface{}{"data": map[string]interface{}{"code": text}}}
		if got, err := decodeRoomCode(rep); err != nil || got != text {
			t.Fatalf("valid room text: %q, %v", got, err)
		}
	}
}
