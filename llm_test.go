package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The prompts are llm-review's (checked with llm-review -dry on the same
// findings), so the two share segscan-llm.cache.
func TestLLMPromptMatchesLLMReview(t *testing.T) {
	short := llmPrompt("a.conf", Finding{Col: 9, Text: "Zx81kq9PmW3vT7bRq2Lp", Bits: 5.7841}, []byte("token = Zx81kq9PmW3vT7bRq2Lp"))
	if want := "file: a.conf\nstring: 20 bytes, 5.78 bits per char\nline: token = <candidate>Zx81kq9PmW3vT7bRq2Lp</candidate>"; short[1].Content != want {
		t.Errorf("short line:\n%q\nwant\n%q", short[1].Content, want)
	}
	if short[0].Role != "system" || short[0].Content != llmSystem {
		t.Errorf("system message")
	}
	line := "long = " + strings.Repeat("a", 150) + " Qm7vX2pLk9Rt4wZnB8xx " + strings.Repeat("b", 150)
	long := llmPrompt("a.conf", Finding{Col: 159, Text: "Qm7vX2pLk9Rt4wZnB8xx", Bits: 5.96}, []byte(line))
	want := "file: a.conf\nstring: 20 bytes, 5.96 bits per char\nline: …" + strings.Repeat("a", 59) +
		" <candidate>Qm7vX2pLk9Rt4wZnB8xx</candidate> " + strings.Repeat("b", 59) + "…"
	if long[1].Content != want {
		t.Errorf("long line:\n%q\nwant\n%q", long[1].Content, want)
	}
	// The line no longer holds the text: the text alone.
	gone := llmPrompt("a.conf", Finding{Col: 9, Text: "Zx81kq9PmW3vT7bRq2Lp", Bits: 5.78}, []byte("token = other"))
	if !strings.Contains(gone[1].Content, "line: (not available)\ncandidate: <candidate>Zx81kq9PmW3vT7bRq2Lp</candidate>") {
		t.Errorf("changed line: %q", gone[1].Content)
	}
}

// fakeLLM answers yes with p for every prompt whose user message holds
// "yes", no otherwise, and counts the questions.
func fakeLLM(t *testing.T, asked *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Write([]byte(`{"data":[{"id":"fake"}]}`))
		case "/v1/chat/completions":
			atomic.AddInt32(asked, 1)
			var req struct {
				Messages []llmMessage `json:"messages"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			yes, no := -0.1, -2.5
			if !strings.Contains(req.Messages[len(req.Messages)-1].Content, "yes") {
				yes, no = no, yes
			}
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"logprobs": map[string]any{"content": []any{
				map[string]any{"token": "yes", "logprob": yes, "top_logprobs": []any{
					map[string]any{"token": "yes", "logprob": yes}, map[string]any{"token": "no", "logprob": no}}}}}}}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func collect(t *testing.T, ch chan llmResult, n int) map[int]llmResult {
	t.Helper()
	got := map[int]llmResult{}
	for len(got) < n {
		select {
		case r := <-ch:
			got[r.index] = r
		case <-time.After(5 * time.Second):
			t.Fatalf("%d of %d results", len(got), n)
		}
	}
	return got
}

func TestRunLLM(t *testing.T) {
	var asked int32
	srv := fakeLLM(t, &asked)
	defer srv.Close()
	cachePath := filepath.Join(t.TempDir(), "segscan-llm.cache")
	prompts := [][]llmMessage{
		{{"system", llmSystem}, {"user", "a yes one"}},
		nil, // a private key: not asked
		{{"system", llmSystem}, {"user", "a no one"}},
	}
	cache, err := openLLMCache(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan llmResult, 8)
	runLLM(context.Background(), srv.URL, 2, 7, prompts, cache, ch)
	cache.close()
	got := collect(t, ch, 2)
	if r := got[0]; r.gen != 7 || r.err != nil || r.score < 0.8 {
		t.Errorf("yes: %+v", r)
	}
	if r := got[2]; r.err != nil || r.score > 0.2 {
		t.Errorf("no: %+v", r)
	}
	if _, ok := got[1]; ok || asked != 2 {
		t.Errorf("asked %d times, results %v", asked, got)
	}
	// The cache holds scores, never the text.
	data, _ := os.ReadFile(cachePath)
	if strings.Contains(string(data), "yes one") || strings.Count(string(data), "\n") != 2 {
		t.Errorf("cache:\n%s", data)
	}
	if st, _ := os.Stat(cachePath); st.Mode().Perm() != 0o600 {
		t.Errorf("cache mode %v", st.Mode().Perm())
	}
	// A second run: from the cache, the model is not asked again.
	cache, _ = openLLMCache(cachePath)
	runLLM(context.Background(), srv.URL, 2, 8, prompts, cache, ch)
	cache.close()
	if got := collect(t, ch, 2); got[0].score < 0.8 || got[2].score > 0.2 || asked != 2 {
		t.Errorf("second run: asked %d, %v", asked, got)
	}
}

func TestRunLLMNoServer(t *testing.T) {
	ch := make(chan llmResult, 1)
	runLLM(context.Background(), "http://127.0.0.1:1", 1, 3, [][]llmMessage{{{"user", "x"}}}, cacheOf(""), ch)
	r := <-ch
	if r.index != -1 || r.gen != 3 || r.err == nil || !strings.Contains(r.err.Error(), "llama-server") {
		t.Errorf("%+v", r)
	}
}

// Cancelled (a rescan, or quit): runLLM returns and sends nothing more.
func TestRunLLMCancel(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Write([]byte(`{"data":[{"id":"fake"}]}`))
			return
		}
		<-block
	}))
	defer srv.Close()
	defer close(block)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ch := make(chan llmResult)
	go func() {
		runLLM(ctx, srv.URL, 1, 1, [][]llmMessage{{{"user", "x"}}, {{"user", "y"}}}, cacheOf(""), ch)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runLLM did not return after cancel")
	}
}

// The TUI's side: scores fill the rows of the current scan only, the
// header counts them, sorting by llm follows.
func TestTUILLMApply(t *testing.T) {
	a := &tuiApp{p: tuiParams{llm: true}, s: newTUIState(testRows())}
	a.llmGen, a.llmTotal = 2, 3
	a.s.sortMode = sortLLM
	a.llmApply(llmResult{gen: 1, index: 3, score: 0.9}) // an older scan
	if a.s.rows[3].hasLLM {
		t.Fatal("a result of the scan before was applied")
	}
	a.llmApply(llmResult{gen: 2, index: 3, score: 0.9})
	a.llmApply(llmResult{gen: 2, index: 0, err: os.ErrDeadlineExceeded})
	if !a.s.rows[3].hasLLM || a.s.view[0].row != 3 || a.s.llmStatus != "llm 1/3 (1 failed)" {
		t.Errorf("status %q, first row %d", a.s.llmStatus, a.s.view[0].row)
	}
	if !strings.Contains(plain(a.s.render()), "llm 1/3") || !strings.Contains(plain(a.s.render()), " 0.90 ") {
		t.Errorf("render:\n%s", plain(a.s.render()))
	}
	a.llmApply(llmResult{gen: 2, index: -1, err: os.ErrNotExist})
	if !strings.HasPrefix(a.s.llmStatus, "llm: ") {
		t.Errorf("fatal: %q", a.s.llmStatus)
	}
}

func cacheOf(path string) *llmCache { c, _ := openLLMCache(path); return c }

// A cache that cannot be written still works in memory, and says why.
func TestLLMCacheNotKept(t *testing.T) {
	dir := t.TempDir() // a directory where the file should be
	c, err := openLLMCache(dir)
	if err == nil || c == nil {
		t.Fatalf("cache over a directory: %v", err)
	}
	c.put("k", 0.5)
	if s, ok := c.get("k"); !ok || s != 0.5 {
		t.Errorf("in memory: %v %v", s, ok)
	}
	a := &tuiApp{p: tuiParams{llm: true}, s: newTUIState(testRows()), llmCacheErr: "cache not kept: " + err.Error()}
	a.llmGen, a.llmTotal = 1, 2
	a.llmStatus()
	if !strings.Contains(a.s.llmStatus, "cache not kept") {
		t.Errorf("status %q", a.s.llmStatus)
	}
}
