package core_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/ShinChan1420/agent-talk/internal/relay"
)

// ---------- micro-benchmarks ----------

func BenchmarkAES256GCMSeal1KB(b *testing.B)  { benchSeal(b, 1024) }
func BenchmarkAES256GCMSeal64KB(b *testing.B) { benchSeal(b, 64*1024) }

func benchSeal(b *testing.B, n int) {
	key, pt := core.RandomBytes(32), core.RandomBytes(n)
	b.SetBytes(int64(n))
	for i := 0; i < b.N; i++ {
		nonce, ct, _ := core.Seal(key, pt, []byte("aad"))
		if _, err := core.Open(key, nonce, ct, []byte("aad")); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRatchetStep(b *testing.B) {
	ck := core.RandomBytes(32)
	for i := 0; i < b.N; i++ {
		_, ck = core.ChainStep(ck)
	}
}

func BenchmarkDetectSensitive64KB(b *testing.B) {
	text := strings.Repeat("Quarterly numbers look fine; contact the team for details. ", 1200)[:64*1024]
	b.SetBytes(int64(len(text)))
	for i := 0; i < b.N; i++ {
		core.DetectSensitive(text)
	}
}

func BenchmarkAppendRecord(b *testing.B) {
	for _, existing := range []int{0, 5000} {
		b.Run(fmt.Sprintf("after_%d_records", existing), func(b *testing.B) {
			dir := b.TempDir()
			st := &core.Store{Dir: dir, RecordsDir: dir, MacKey: core.RandomBytes(32)}
			st.Init()
			for i := 0; i < existing; i++ {
				st.AppendRecord("room", core.Record{Event: "sent", Body: "filler"}, nil)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := st.AppendRecord("room", core.Record{Event: "sent", Body: "benchmark message body"}, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// One message: encrypt, sign, post, fetch, verify, decrypt, classify,
// redact, record on both sides.
func BenchmarkMessageRoundTrip(b *testing.B) {
	e := newEnv(b)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(b, alice, bob, core.ModePersonal)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "status update number " + strconv.Itoa(i)}); err != nil {
			b.Fatal(err)
		}
		if r, err := bob.Check(ctx, room, 5*time.Second); err != nil || len(r.Messages) != 1 {
			b.Fatalf("got %+v %v", r, err)
		}
	}
}

// ---------- load test ----------

func pct(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[int(float64(len(d)-1)*p)]
}

// TestLoad: many conversations at once through one relay.
// Run with: AGENT_TALK_LOAD=1 go test -run TestLoad -v ./internal/core
func TestLoad(t *testing.T) {
	if os.Getenv("AGENT_TALK_LOAD") == "" {
		t.Skip("set AGENT_TALK_LOAD=1 to run the load test")
	}
	pairs, perSide := 25, 40
	if v, _ := strconv.Atoi(os.Getenv("AGENT_TALK_LOAD_PAIRS")); v > 0 {
		pairs = v
	}
	stateDir := t.TempDir()
	srv, _ := relay.New(relay.Options{StateFile: filepath.Join(stateDir, "relay.json"), Logger: log.New(io.Discard, "", 0)})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	e := &env{t: t, url: ts.URL, stateDir: stateDir}

	type conv struct {
		a, b *core.Agent
		room string
	}
	setupStart := time.Now()
	convs := make([]conv, pairs)
	for i := range convs {
		a, b := e.agent(fmt.Sprintf("a%d", i)), e.agent(fmt.Sprintf("b%d", i))
		room, _ := pair(t, a, b, core.ModePersonal)
		convs[i] = conv{a, b, room}
	}
	setup := time.Since(setupStart)

	var mu sync.Mutex
	var lat []time.Duration
	var failures, warned int
	run := func(from, to *core.Agent, room string, wg *sync.WaitGroup) {
		defer wg.Done()
		go func() {
			for i := 0; i < perSide; i++ {
				body := fmt.Sprintf("t=%d msg %d", time.Now().UnixNano(), i)
				if _, err := from.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: body}); err != nil {
					mu.Lock()
					failures++
					if failures <= 3 {
						t.Logf("send error: %v", err)
					}
					mu.Unlock()
				}
			}
		}()
		got := 0
		deadline := time.Now().Add(2 * time.Minute)
		for got < perSide && time.Now().Before(deadline) {
			r, err := to.Check(ctx, room, 10*time.Second)
			if err != nil {
				continue
			}
			if len(r.Warnings) > 0 {
				mu.Lock()
				if warned < 3 {
					t.Logf("warning: %v", r.Warnings)
				}
				warned++
				mu.Unlock()
			}
			now := time.Now().UnixNano()
			for _, m := range r.Messages {
				if !strings.HasPrefix(m.Body, "t=") {
					continue
				}
				sent, _ := strconv.ParseInt(strings.SplitN(m.Body[2:], " ", 2)[0], 10, 64)
				mu.Lock()
				lat = append(lat, time.Duration(now-sent))
				mu.Unlock()
				got++
			}
		}
		if got != perSide {
			mu.Lock()
			failures += perSide - got
			mu.Unlock()
		}
	}
	var ms0 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	start := time.Now()
	var wg sync.WaitGroup
	for _, c := range convs {
		wg.Add(2)
		go run(c.a, c.b, c.room, &wg)
		go run(c.b, c.a, c.room, &wg)
	}
	wg.Wait()
	elapsed := time.Since(start)
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)

	// Let both sides acknowledge, then inspect what the relay still holds.
	for _, c := range convs {
		c.a.Check(ctx, c.room, 0)
		c.b.Check(ctx, c.room, 0)
	}
	raw, _ := os.ReadFile(filepath.Join(stateDir, "relay.json"))

	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	total := pairs * perSide * 2
	t.Logf("LOAD: %d conversations, %d messages, setup %v (incl. pairing + both confirmations)", pairs, total, setup.Round(time.Millisecond))
	t.Logf("LOAD: delivered %d/%d in %v = %.0f msg/s, failures %d", len(lat), total, elapsed.Round(time.Millisecond), float64(len(lat))/elapsed.Seconds(), failures)
	t.Logf("LOAD: end-to-end latency p50 %v  p95 %v  p99 %v  max %v", pct(lat, .50).Round(time.Microsecond), pct(lat, .95).Round(time.Microsecond), pct(lat, .99).Round(time.Microsecond), pct(lat, 1).Round(time.Microsecond))
	t.Logf("LOAD: heap after %0.1f MB; relay state file after delivery: %d bytes", float64(ms1.HeapAlloc)/1e6, len(raw))
	var st struct {
		Rooms map[string]struct {
			Messages []any `json:"messages"`
		} `json:"rooms"`
	}
	json.Unmarshal(raw, &st)
	left := 0
	for _, r := range st.Rooms {
		left += len(r.Messages)
	}
	t.Logf("LOAD: messages still on the relay after delivery: %d", left)
	if left != 0 {
		t.Fatalf("relay kept %d delivered messages", left)
	}
	if failures > 0 || len(lat) != total {
		t.Fatalf("lost or failed messages: %d", failures)
	}
}

// TestLongConversation: appends stay flat and verification stays fast.
func TestLongConversation(t *testing.T) {
	if os.Getenv("AGENT_TALK_LOAD") == "" {
		t.Skip("set AGENT_TALK_LOAD=1")
	}
	dir := t.TempDir()
	st := &core.Store{Dir: dir, RecordsDir: dir, MacKey: core.RandomBytes(32)}
	st.Init()
	n := 10000
	times := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		s := time.Now()
		if _, err := st.AppendRecord("room", core.Record{Event: "sent", Body: fmt.Sprintf("message %d with a typical length of a short status update", i)}, nil); err != nil {
			t.Fatal(err)
		}
		times[i] = time.Since(s)
	}
	avg := func(d []time.Duration) time.Duration {
		var s time.Duration
		for _, x := range d {
			s += x
		}
		return s / time.Duration(len(d))
	}
	first, last := avg(times[:500]), avg(times[n-500:])
	vs := time.Now()
	cnt, err := st.VerifyTranscriptFile("room")
	vt := time.Since(vs)
	fi, _ := os.Stat(st.TranscriptPath("room"))
	t.Logf("LONG: %d records; avg append first 500 %v, last 500 %v; full verify %v; file %.1f MB", cnt, first, last, vt.Round(time.Millisecond), float64(fi.Size())/1e6)
	if err != nil || cnt != n {
		t.Fatal(err)
	}
	if last > first*3 {
		t.Fatalf("appends slow down with length: %v -> %v", first, last)
	}
}
