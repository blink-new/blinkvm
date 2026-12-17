package secretproxy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// maxJSONUsageBytes bounds how much of a non-streaming JSON AI response is buffered for token parsing.
	maxJSONUsageBytes = 4 << 20
	// maxSSELineBytes bounds a single SSE data line buffer to prevent OOM on oversized events.
	maxSSELineBytes = 1 << 20
	// maxModelNameLen caps recorded AI model labels in host memory.
	maxModelNameLen = 128
	// maxModelsPerSandbox caps distinct byModel map entries per sandbox (overflow rolls into overflowModelBucket).
	maxModelsPerSandbox = 64
	overflowModelBucket = "other"
)

// aiTracker maintains thread-safe per-sandbox AI-provider usage counters.
type aiTracker struct {
	mu              sync.Mutex
	requests        int64
	blockedRequests int64
	inputTokens     int64
	outputTokens    int64
	byProvider      map[string]ProviderUsage
	byModel         map[string]ModelUsage
	updatedAt       time.Time
}

func newAITracker() *aiTracker {
	return &aiTracker{
		byProvider: make(map[string]ProviderUsage),
		byModel:    make(map[string]ModelUsage),
	}
}

func (t *aiTracker) recordBlocked(provider string, now time.Time) {
	if provider == "" {
		provider = "unknown"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.blockedRequests++
	pu := t.byProvider[provider]
	pu.Provider = provider
	pu.BlockedRequests++
	t.byProvider[provider] = pu
	t.updatedAt = now.UTC()
}

func truncateModelName(model string) string {
	model = strings.TrimSpace(model)
	if len(model) <= maxModelNameLen {
		return model
	}
	cut := maxModelNameLen
	for cut > 0 && !utf8.RuneStart(model[cut]) {
		cut--
	}
	return model[:cut]
}

func (t *aiTracker) recordRequest(provider, model string, inputTokens, outputTokens int64, recordModel bool, now time.Time) {
	if provider == "" {
		provider = "unknown"
	}
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.requests++
	t.inputTokens += inputTokens
	t.outputTokens += outputTokens

	pu := t.byProvider[provider]
	pu.Provider = provider
	pu.Requests++
	pu.InputTokens += inputTokens
	pu.OutputTokens += outputTokens
	pu.TotalTokens = pu.InputTokens + pu.OutputTokens
	t.byProvider[provider] = pu

	if recordModel {
		model = truncateModelName(model)
	} else {
		model = ""
	}
	if model != "" {
		key := provider + ":" + model
		if _, exists := t.byModel[key]; !exists && len(t.byModel) >= maxModelsPerSandbox-1 {
			model = overflowModelBucket
			key = overflowModelBucket
		}
		mu := t.byModel[key]
		if key == overflowModelBucket {
			if mu.Requests == 0 {
				mu.Provider = provider
			} else if mu.Provider != provider {
				mu.Provider = ""
			}
		} else {
			mu.Provider = provider
		}
		mu.Model = model
		mu.Requests++
		mu.InputTokens += inputTokens
		mu.OutputTokens += outputTokens
		mu.TotalTokens = mu.InputTokens + mu.OutputTokens
		t.byModel[key] = mu
	}
	t.updatedAt = now.UTC()
}

func (t *aiTracker) snapshot(sandboxID string, aiEnabled bool) AIUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := AIUsage{
		SandboxID:       sandboxID,
		AIEnabled:       aiEnabled,
		Requests:        t.requests,
		BlockedRequests: t.blockedRequests,
		InputTokens:     t.inputTokens,
		OutputTokens:    t.outputTokens,
		TotalTokens:     t.inputTokens + t.outputTokens,
		ByProvider:      make(map[string]ProviderUsage, len(t.byProvider)),
	}
	for k, v := range t.byProvider {
		out.ByProvider[k] = v
	}
	if len(t.byModel) > 0 {
		out.ByModel = make(map[string]ModelUsage, len(t.byModel))
		for k, v := range t.byModel {
			out.ByModel[k] = v
		}
	}
	if !t.updatedAt.IsZero() {
		ts := t.updatedAt
		out.UpdatedAt = &ts
	}
	return out
}

// usageTapReader wraps an upstream AI-provider HTTP response body, passing bytes through
// immediately while extracting token usage from JSON or streaming SSE responses.
type usageTapReader struct {
	rc          io.ReadCloser
	isSSE       bool
	isJSON      bool
	provider    string
	modelHint   string
	onComplete  func(provider, model string, inputTokens, outputTokens int64)
	closed      bool
	jsonBuf     bytes.Buffer
	jsonCapped  bool
	sseLineBuf  bytes.Buffer
	sseSkipping bool
	lastCR      bool

	model        string
	inputTokens  int64
	outputTokens int64
}

func newUsageTapReader(rc io.ReadCloser, contentType, provider, modelHint string, onComplete func(provider, model string, in, out int64)) *usageTapReader {
	ct := strings.ToLower(contentType)
	isSSE := strings.Contains(ct, "text/event-stream")
	isJSON := !isSSE && (strings.Contains(ct, "application/json") || strings.Contains(ct, "+json"))
	return &usageTapReader{
		rc:         rc,
		isSSE:      isSSE,
		isJSON:     isJSON,
		provider:   provider,
		modelHint:  modelHint,
		model:      modelHint,
		onComplete: onComplete,
	}
}

func (u *usageTapReader) Read(p []byte) (int, error) {
	n, err := u.rc.Read(p)
	if n > 0 {
		chunk := p[:n]
		switch {
		case u.isSSE:
			u.feedSSE(chunk)
		case u.isJSON && !u.jsonCapped:
			if u.jsonBuf.Len()+n <= maxJSONUsageBytes {
				_, _ = u.jsonBuf.Write(chunk)
			} else {
				u.jsonCapped = true
				u.jsonBuf = bytes.Buffer{}
			}
		}
	}
	return n, err
}

func (u *usageTapReader) Close() error {
	err := u.rc.Close()
	if !u.closed {
		u.closed = true
		if u.isSSE && u.sseLineBuf.Len() > 0 && !u.sseSkipping {
			u.handleSSELine(u.sseLineBuf.Bytes())
		}
		u.sseLineBuf = bytes.Buffer{}
		if u.isJSON && !u.jsonCapped && u.jsonBuf.Len() > 0 {
			u.parseJSONPayload(u.jsonBuf.Bytes())
		}
		u.jsonBuf = bytes.Buffer{}
		if u.onComplete != nil {
			u.onComplete(u.provider, u.model, u.inputTokens, u.outputTokens)
		}
	}
	return err
}

func (u *usageTapReader) feedSSE(chunk []byte) {
	if u.lastCR && len(chunk) > 0 {
		u.lastCR = false
		if chunk[0] == '\n' {
			chunk = chunk[1:]
		}
	}
	for len(chunk) > 0 {
		idx := bytes.IndexAny(chunk, "\r\n")
		if idx < 0 {
			if !u.sseSkipping {
				if u.sseLineBuf.Len()+len(chunk) > maxSSELineBytes {
					u.sseSkipping = true
					u.sseLineBuf = bytes.Buffer{}
				} else {
					_, _ = u.sseLineBuf.Write(chunk)
				}
			}
			return
		}
		sep := chunk[idx]
		part := chunk[:idx]
		chunk = chunk[idx+1:]
		if sep == '\r' {
			if len(chunk) > 0 {
				if chunk[0] == '\n' {
					chunk = chunk[1:]
				}
			} else {
				u.lastCR = true
			}
		}
		if u.sseSkipping {
			u.sseSkipping = false
			continue
		}
		if u.sseLineBuf.Len()+len(part) > maxSSELineBytes {
			u.sseLineBuf = bytes.Buffer{}
			continue
		}
		_, _ = u.sseLineBuf.Write(part)
		u.handleSSELine(u.sseLineBuf.Bytes())
		u.sseLineBuf.Reset()
	}
}

func (u *usageTapReader) handleSSELine(line []byte) {
	line = bytes.TrimSpace(line)
	if !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(line[len("data:"):])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) || payload[0] != '{' {
		return
	}
	u.parseJSONPayload(payload)
}

// aiPayloadEnvelope decodes token usage fields across OpenAI (Chat Completions & Responses API),
// Anthropic Messages API, and Google Gemini payloads.
type aiPayloadEnvelope struct {
	Model         string              `json:"model"`
	ModelVersion  string              `json:"modelVersion"`
	Usage         *aiUsageBlock       `json:"usage"`
	UsageMetadata *geminiUsageBlock   `json:"usageMetadata"`
	Message       *aiMessageEnvelope  `json:"message"`
	Response      *aiResponseEnvelope `json:"response"`
}

type aiMessageEnvelope struct {
	Model string        `json:"model"`
	Usage *aiUsageBlock `json:"usage"`
}

type aiResponseEnvelope struct {
	Model string        `json:"model"`
	Usage *aiUsageBlock `json:"usage"`
}

type aiUsageBlock struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
}

type geminiUsageBlock struct {
	PromptTokenCount     int64 `json:"promptTokenCount"`
	CandidatesTokenCount int64 `json:"candidatesTokenCount"`
}

func (u *usageTapReader) parseJSONPayload(data []byte) {
	var env aiPayloadEnvelope
	if json.Unmarshal(data, &env) != nil {
		return
	}
	switch {
	case env.Model != "":
		u.model = env.Model
	case env.ModelVersion != "":
		u.model = env.ModelVersion
	case env.Message != nil && env.Message.Model != "":
		u.model = env.Message.Model
	case env.Response != nil && env.Response.Model != "":
		u.model = env.Response.Model
	}
	if env.Usage != nil {
		u.mergeUsageBlock(env.Usage)
	}
	if env.Message != nil && env.Message.Usage != nil {
		u.mergeUsageBlock(env.Message.Usage)
	}
	if env.Response != nil && env.Response.Usage != nil {
		u.mergeUsageBlock(env.Response.Usage)
	}
	if env.UsageMetadata != nil {
		if env.UsageMetadata.PromptTokenCount > u.inputTokens {
			u.inputTokens = env.UsageMetadata.PromptTokenCount
		}
		if env.UsageMetadata.CandidatesTokenCount > u.outputTokens {
			u.outputTokens = env.UsageMetadata.CandidatesTokenCount
		}
	}
}

func (u *usageTapReader) mergeUsageBlock(b *aiUsageBlock) {
	in := b.InputTokens
	if b.PromptTokens > in {
		in = b.PromptTokens
	}
	out := b.OutputTokens
	if b.CompletionTokens > out {
		out = b.CompletionTokens
	}
	// Take per-request maximums so cumulative SSE events (e.g. Anthropic message_start + message_delta)
	// never double-count tokens.
	if in > u.inputTokens {
		u.inputTokens = in
	}
	if out > u.outputTokens {
		u.outputTokens = out
	}
}

// modelFromRequestPath extracts a model hint from Gemini-style paths (/models/<model>:generateContent).
func modelFromRequestPath(p string) string {
	idx := strings.Index(p, "/models/")
	if idx < 0 {
		return ""
	}
	rest := p[idx+len("/models/"):]
	if end := strings.IndexAny(rest, ":/"); end > 0 {
		return rest[:end]
	}
	return rest
}
