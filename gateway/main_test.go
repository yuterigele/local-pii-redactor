package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStreamRestorerSplitChunksAndCode(t *testing.T) {
	rev := map[string]string{
		"<PERSON_1>": "张伟",
		"<PHONE_1>":  "13800138000",
	}
	sr := NewStreamRestorer(rev)
	chunks := []string{
		"你好 <PER",
		"SON_1>，当 a < b 时请打 <PHO",
		"NE_1",
		"> 或看 <div>ok</div>，再联系 <PER",
		"SON_1>。",
	}
	var got strings.Builder
	for _, c := range chunks {
		got.WriteString(sr.Write(c))
	}
	got.WriteString(sr.Flush())

	want := "你好 张伟，当 a < b 时请打 13800138000 或看 <div>ok</div>，再联系 张伟。"
	if got.String() != want {
		t.Fatalf("StreamRestorer mismatch:\ngot : %q\nwant: %q", got.String(), want)
	}
}

func TestRegexFallbackAndPolicyControls(t *testing.T) {
	cfg := Config{
		Redaction: RedactionConfig{
			RegexFallbackEnabled: true,
			EnabledTypes:         []string{"API_KEY", "DB_URI", "PHONE", "ID_CARD", "IP_ADDRESS"},
			Allowlist:            []string{"127.0.0.1", "Alan Turing"},
		},
	}
	gw := NewGateway(cfg)

	text := "AK=LTAI5t8xKp9mN2qR4vW7yZ1a key=sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56 " +
		"db=postgres://admin:Pass!2026@10.0.12.8:5432/prod ip=127.0.0.1 " +
		"id=11010519900307232X phone=13800138000"
	spans := gw.DetectSpans("user", text, nil, nil)
	session := NewRedactionSession()
	redacted, _ := session.ApplySpans(text, spans)

	for _, secret := range []string{
		"LTAI5t8xKp9mN2qR4vW7yZ1a",
		"sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56",
		"postgres://admin:Pass!2026@10.0.12.8:5432/prod",
		"11010519900307232X",
		"13800138000",
	} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("expected secret %q to be redacted in %q", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "127.0.0.1") {
		t.Fatalf("expected allowlisted 127.0.0.1 to remain in %q", redacted)
	}
	if got := session.RestoreText(redacted); got != text {
		t.Fatalf("restore mismatch:\ngot : %q\nwant: %q", got, text)
	}
}

func TestChatCompletionsMultiTurnCacheAndSSERestore(t *testing.T) {
	var localCalls int32
	localLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&localCalls, 1)
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userMsg := body.Messages[len(body.Messages)-1].Content
		annotated := strings.ReplaceAll(userMsg, "张伟", `<PII type="PERSON">张伟</PII>`)
		annotated = strings.ReplaceAll(annotated, "13800138000", `<PII type="PHONE">13800138000</PII>`)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": annotated}}},
		})
	}))
	defer localLLM.Close()

	var lastUpstreamAuth string
	var lastUpstreamBody string
	deepseekUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastUpstreamAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		lastUpstreamBody = string(b)

		var req map[string]any
		_ = json.Unmarshal(b, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			// Intentionally split <PERSON_1> and <PHONE_1> across SSE frames
			frames := []string{
				`data: {"id":"1","choices":[{"index":0,"delta":{"content":"收到 <PER"}}]}`,
				`data: {"id":"1","choices":[{"index":0,"delta":{"content":"SON_1> 的电话 <PHO"}}]}`,
				`data: {"id":"1","choices":[{"index":0,"delta":{"content":"NE_1>！"}}]}`,
				`data: [DONE]`,
			}
			for _, f := range frames {
				fmt.Fprintf(w, "%s\n\n", f)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "cmpl-1",
			"choices": []map[string]any{{
				"index":   0,
				"message": map[string]any{"role": "assistant", "content": "已为 <PERSON_1> 拨打 <PHONE_1>。"},
			}},
		})
	}))
	defer deepseekUpstream.Close()

	openaiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-openai",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "ok-openai"}}},
		})
	}))
	defer openaiUpstream.Close()

	cfg := Config{
		LocalLLM: LocalLLMConfig{
			BaseURL:         localLLM.URL,
			Model:           "local-pii-redactor-0.5b-q4_k_m",
			TimeoutSec:      10,
			MaxTokens:       256,
			CacheMaxEntries: 128,
		},
		Upstreams: []UpstreamConfig{
			{Name: "deepseek", ModelPrefixes: []string{"deepseek-"}, BaseURL: deepseekUpstream.URL, APIKey: "ds-test-key"},
			{Name: "openai", ModelPrefixes: []string{"*"}, BaseURL: openaiUpstream.URL, APIKey: "oai-test-key"},
		},
		Redaction: RedactionConfig{
			RegexFallbackEnabled: true,
			EnabledTypes:         []string{"PERSON", "PHONE", "API_KEY"},
		},
	}
	gw := NewGateway(cfg)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Turn 1: Non-streaming DeepSeek request
	turn1Payload := `{"model":"deepseek-chat","messages":[{"role":"system","content":"be helpful"},{"role":"user","content":"联系张伟 13800138000"}]}`
	resp1, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(turn1Payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp1.Body.Close()
	body1, _ := io.ReadAll(resp1.Body)
	if !strings.Contains(string(body1), "已为 张伟 拨打 13800138000。") {
		t.Fatalf("Turn 1 non-streaming restore failed: %s", string(body1))
	}
	if strings.Contains(lastUpstreamBody, "张伟") || strings.Contains(lastUpstreamBody, "13800138000") {
		t.Fatalf("PII leaked to upstream: %s", lastUpstreamBody)
	}
	if lastUpstreamAuth != "Bearer ds-test-key" {
		t.Fatalf("expected DeepSeek auth header, got %q", lastUpstreamAuth)
	}
	if got := atomic.LoadInt32(&localCalls); got != 1 {
		t.Fatalf("expected 1 local LLM call on Turn 1, got %d", got)
	}

	// Turn 2: Streaming SSE with cached historical user message + 1 new user message
	turn2Payload := `{"model":"deepseek-reasoner","stream":true,"messages":[{"role":"user","content":"联系张伟 13800138000"},{"role":"assistant","content":"好的"},{"role":"user","content":"再确认张伟"}]}`
	resp2, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(turn2Payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	sseBytes, _ := io.ReadAll(resp2.Body)
	sseText := string(sseBytes)
	if strings.Contains(sseText, "<PERSON_1>") || strings.Contains(sseText, "<PHONE_1>") {
		t.Fatalf("Unrestored placeholder leaked in SSE stream: %s", sseText)
	}
	if !strings.Contains(sseText, "张伟") || !strings.Contains(sseText, "13800138000") {
		t.Fatalf("Restored PII missing in SSE stream: %s", sseText)
	}
	// Historical message 1 hit cache; only new message 2 called local LLM -> total 2 calls!
	if got := atomic.LoadInt32(&localCalls); got != 2 {
		t.Fatalf("expected 2 total local LLM calls (1 cached hit), got %d", got)
	}

	// Standalone /v1/redact and /v1/restore
	redactReq := `{"text":"Key sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"}`
	rResp, err := http.Post(srv.URL+"/v1/redact", "application/json", strings.NewReader(redactReq))
	if err != nil {
		t.Fatal(err)
	}
	defer rResp.Body.Close()
	var rOut struct {
		RedactedText string            `json:"redacted_text"`
		Mapping      map[string]string `json:"mapping"`
	}
	_ = json.NewDecoder(rResp.Body).Decode(&rOut)
	if rOut.RedactedText != "Key <API_KEY_1>" {
		t.Fatalf("unexpected /v1/redact output: %+v", rOut)
	}

	restoreReq, _ := json.Marshal(map[string]any{"text": rOut.RedactedText, "mapping": rOut.Mapping})
	rsResp, err := http.Post(srv.URL+"/v1/restore", "application/json", bytes.NewReader(restoreReq))
	if err != nil {
		t.Fatal(err)
	}
	defer rsResp.Body.Close()
	var rsOut struct {
		RestoredText string `json:"restored_text"`
	}
	_ = json.NewDecoder(rsResp.Body).Decode(&rsOut)
	if rsOut.RestoredText != "Key sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56" {
		t.Fatalf("unexpected /v1/restore output: %+v", rsOut)
	}
}

func TestCompactJSONPreprocessingAndOffsetMapping(t *testing.T) {
	// Mock local LLM that ONLY tags PII when input JSON has been formatted with newlines/indentation.
	localLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userMsg := body.Messages[len(body.Messages)-1].Content
		annotated := userMsg
		if strings.Contains(userMsg, "\n  ") {
			annotated = strings.ReplaceAll(annotated, "刘洋", `<PII type="PERSON">刘洋</PII>`)
			annotated = strings.ReplaceAll(annotated, "310115198811224512", `<PII type="ID_CARD">310115198811224512</PII>`)
			annotated = strings.ReplaceAll(annotated, "杭州市西湖区文三路478号华星时代广场B座9楼", `<PII type="ADDRESS">杭州市西湖区文三路478号华星时代广场B座9楼</PII>`)
			annotated = strings.ReplaceAll(annotated, "陈浩", `<PII type="PERSON">陈浩</PII>`)
			annotated = strings.ReplaceAll(annotated, "13766554433", `<PII type="PHONE">13766554433</PII>`)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": annotated}}},
		})
	}))
	defer localLLM.Close()

	gw := NewGateway(Config{
		LocalLLM: LocalLLMConfig{
			BaseURL:   localLLM.URL,
			Model:     "local-pii-redactor-0.5b-q4_k_m",
			MaxTokens: 1024,
		},
		Redaction: RedactionConfig{
			RegexFallbackEnabled: true,
			EnabledTypes:         []string{"PERSON", "PHONE", "ID_CARD", "ADDRESS"},
		},
	})

	// 1. Standalone compact JSON (must preserve exact compact format + 299.00 float literal)
	compactJSON := `{"order_id":"ORD-2026-8841","schema_version":"2.4.1","amount":299.00,"customer":{"full_name":"刘洋","id_card":"310115198811224512","shipping_address":"杭州市西湖区文三路478号华星时代广场B座9楼"}}`
	spans := gw.DetectSpans("user", compactJSON, nil, nil)
	session := NewRedactionSession()
	redacted, _ := session.ApplySpans(compactJSON, spans)

	want := `{"order_id":"ORD-2026-8841","schema_version":"2.4.1","amount":299.00,"customer":{"full_name":"<PERSON_1>","id_card":"<ID_CARD_1>","shipping_address":"<ADDRESS_1>"}}`
	if redacted != want {
		t.Fatalf("compact JSON redaction mismatch:\ngot : %s\nwant: %s", redacted, want)
	}
	if !json.Valid([]byte(redacted)) {
		t.Fatalf("redacted compact JSON is invalid: %s", redacted)
	}
	if restored := session.RestoreText(redacted); restored != compactJSON {
		t.Fatalf("compact JSON restore mismatch:\ngot : %s\nwant: %s", restored, compactJSON)
	}

	// 2. Embedded compact JSON inside surrounding log text
	logLine := `Webhook payload={"user":{"name":"陈浩","phone":"13766554433"}} status=200`
	spans2 := gw.DetectSpans("user", logLine, nil, nil)
	session2 := NewRedactionSession()
	redacted2, _ := session2.ApplySpans(logLine, spans2)
	want2 := `Webhook payload={"user":{"name":"<PERSON_1>","phone":"<PHONE_1>"}} status=200`
	if redacted2 != want2 {
		t.Fatalf("embedded compact JSON redaction mismatch:\ngot : %s\nwant: %s", redacted2, want2)
	}
	if restored2 := session2.RestoreText(redacted2); restored2 != logLine {
		t.Fatalf("embedded compact JSON restore mismatch:\ngot : %s\nwant: %s", restored2, logLine)
	}

	// 3. Unclosed tag + minor punctuation drift must never corrupt rawText
	unclosedOut := `Bearer <PII type="API_KEY">eyJhbGci.eyJzdWI.sig1234567890123456 body={username=<PII type="EMAIL">ops_admin</PII>, password=<PII type="PASSWORD">Sup3r$ecret99</PII>}`
	rawCase := `Bearer eyJhbGci.eyJzdWI.sig1234567890123456 body={username=ops_admin, password=Sup3r$ecret99}`
	if _, ok := ParseXMLTagsStrict(rawCase, unclosedOut); ok {
		t.Fatalf("expected ParseXMLTagsStrict to reject unclosed <PII> tag")
	}
	safeSpans := ParseXMLTagsSafe(rawCase, unclosedOut)
	if len(safeSpans) != 1 || safeSpans[0].Type != "PASSWORD" || safeSpans[0].Text != "Sup3r$ecret99" {
		t.Fatalf("unexpected ParseXMLTagsSafe spans: %+v", safeSpans)
	}
}

func TestCORSPreflight(t *testing.T) {
	gw := NewGateway(Config{})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	req, err := http.NewRequest(http.MethodOptions, srv.URL+"/v1/redact", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "null")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on OPTIONS preflight, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected ACAO '*', got %q", got)
	}
}

func TestResponsesAPIForCodexCLI(t *testing.T) {
	var seenUpstream string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		seenUpstream = string(b)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			frames := []string{
				`event: response.output_text.delta`,
				`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"收到 <PHO"}`,
				``,
				`event: response.output_text.delta`,
				`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"NE_1> 和 <API_"}`,
				``,
				`event: response.output_text.delta`,
				`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"KEY_1>！"}`,
				``,
				`event: response.output_text.done`,
				`data: {"type":"response.output_text.done","item_id":"msg_1","text":"收到 <PHONE_1> 和 <API_KEY_1>！"}`,
				``,
			}
			for _, f := range frames {
				fmt.Fprintf(w, "%s\n", f)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":          "resp_1",
			"output_text": "已处理 <PHONE_1> 与 <API_KEY_1>",
			"output": []map[string]any{{
				"type": "message",
				"role": "assistant",
				"content": []map[string]any{{
					"type": "output_text",
					"text": "已处理 <PHONE_1> 与 <API_KEY_1>",
				}},
			}},
		})
	}))
	defer upstream.Close()

	gw := NewGateway(Config{
		Upstreams: []UpstreamConfig{{Name: "openai", ModelPrefixes: []string{"*"}, BaseURL: upstream.URL + "/v1", APIKey: "test-oai"}},
		Redaction: RedactionConfig{RegexFallbackEnabled: true, EnabledTypes: []string{"PHONE", "API_KEY"}},
	})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Non-streaming with array input + function_call_output
	payload := `{"model":"gpt-5-codex","input":[{"role":"user","content":[{"type":"input_text","text":"手机 13800138000"}]},{"type":"function_call_output","output":"key=sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"}]}`
	resp, err := http.Post(srv.URL+"/v1/responses", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(seenUpstream, "13800138000") || strings.Contains(seenUpstream, "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56") {
		t.Fatalf("PII leaked to /v1/responses upstream: %s", seenUpstream)
	}
	if !strings.Contains(string(body), "13800138000") || !strings.Contains(string(body), "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56") {
		t.Fatalf("failed to restore /v1/responses non-stream: %s", string(body))
	}

	// Streaming SSE split placeholder restore
	sPayload := `{"model":"gpt-5-codex","stream":true,"input":"联系 13800138000 key=sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"}`
	sResp, err := http.Post(srv.URL+"/v1/responses", "application/json", strings.NewReader(sPayload))
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	sseBytes, _ := io.ReadAll(sResp.Body)
	sse := string(sseBytes)
	if strings.Contains(sse, "<PHONE_1>") || strings.Contains(sse, "<API_KEY_1>") {
		t.Fatalf("placeholder leaked in /v1/responses SSE: %s", sse)
	}
	if !strings.Contains(sse, "13800138000") || !strings.Contains(sse, "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56") {
		t.Fatalf("restored PII missing in /v1/responses SSE: %s", sse)
	}
}

func TestAnthropicMessagesForClaudeCode(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	var seenUpstream, seenKey, seenVer string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		seenKey = r.Header.Get("x-api-key")
		seenVer = r.Header.Get("anthropic-version")
		b, _ := io.ReadAll(r.Body)
		seenUpstream = string(b)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			frames := []string{
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"收到 <EM"}}`,
				``,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"AIL_1> 的日志"}}`,
				``,
				`event: content_block_stop`,
				`data: {"type":"content_block_stop","index":0}`,
				``,
			}
			for _, f := range frames {
				fmt.Fprintf(w, "%s\n", f)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_1",
			"content": []map[string]any{
				{"type": "text", "text": "已检查 <EMAIL_1> 与 <DB_URI_1>"},
				{"type": "tool_use", "id": "tu_1", "name": "notify", "input": map[string]any{"to": "<EMAIL_1>"}},
			},
		})
	}))
	defer upstream.Close()

	gw := NewGateway(Config{
		ProtocolUpstreams: ProtocolConfig{AnthropicBaseURL: upstream.URL},
		Redaction:         RedactionConfig{RegexFallbackEnabled: true, EnabledTypes: []string{"EMAIL", "DB_URI"}},
	})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	payload := `{"model":"claude-sonnet-4","max_tokens":128,"messages":[{"role":"user","content":[{"type":"text","text":"邮箱 alice@corp.io"},{"type":"tool_result","content":"postgres://adm:Pw123@10.0.0.1:5432/app"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "sk-ant-client-key")
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if seenKey != "sk-ant-client-key" || seenVer != "2023-06-01" {
		t.Fatalf("Anthropic headers not forwarded: key=%q ver=%q", seenKey, seenVer)
	}
	if strings.Contains(seenUpstream, "alice@corp.io") || strings.Contains(seenUpstream, "postgres://adm:Pw123@10.0.0.1:5432/app") {
		t.Fatalf("PII leaked to /v1/messages upstream: %s", seenUpstream)
	}
	if !strings.Contains(string(body), "alice@corp.io") || !strings.Contains(string(body), "postgres://adm:Pw123@10.0.0.1:5432/app") {
		t.Fatalf("failed to restore /v1/messages non-stream: %s", string(body))
	}

	sPayload := `{"model":"claude-sonnet-4","stream":true,"messages":[{"role":"user","content":"邮箱 alice@corp.io"}]}`
	sResp, err := http.Post(srv.URL+"/v1/messages", "application/json", strings.NewReader(sPayload))
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	sseBytes, _ := io.ReadAll(sResp.Body)
	sse := string(sseBytes)
	if strings.Contains(sse, "<EMAIL_1>") || !strings.Contains(sse, "alice@corp.io") {
		t.Fatalf("SSE restore failed on /v1/messages: %s", sse)
	}
}

func TestGeminiNativeAPIForGeminiCLI(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "")
	var seenUpstream, seenKey, seenQuery string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenKey = r.Header.Get("x-goog-api-key")
		seenQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		seenUpstream = string(b)
		if strings.Contains(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			frames := []string{
				`data: {"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"号码 <PHO"}]}}]}`,
				``,
				`data: {"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"NE_1> 已记录"}]}}]}`,
				``,
			}
			for _, f := range frames {
				fmt.Fprintf(w, "%s\n", f)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{
				"content": map[string]any{
					"role":  "model",
					"parts": []map[string]any{{"text": "已脱敏还原 <PHONE_1>"}},
				},
			}},
		})
	}))
	defer upstream.Close()

	gw := NewGateway(Config{
		ProtocolUpstreams: ProtocolConfig{GeminiBaseURL: upstream.URL},
		Redaction:         RedactionConfig{RegexFallbackEnabled: true, EnabledTypes: []string{"PHONE"}},
	})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	payload := `{"contents":[{"role":"user","parts":[{"text":"联系 13912345678"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1beta/models/gemini-2.5-flash:generateContent?key=test-q", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", "goog-client-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if seenKey != "goog-client-key" || seenQuery != "key=test-q" {
		t.Fatalf("Gemini header/query not forwarded: key=%q query=%q", seenKey, seenQuery)
	}
	if strings.Contains(seenUpstream, "13912345678") {
		t.Fatalf("PII leaked to Gemini upstream: %s", seenUpstream)
	}
	if !strings.Contains(string(body), "13912345678") {
		t.Fatalf("failed to restore Gemini non-stream: %s", string(body))
	}

	sResp, err := http.Post(srv.URL+"/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	sseBytes, _ := io.ReadAll(sResp.Body)
	sse := string(sseBytes)
	if strings.Contains(sse, "<PHONE_1>") || !strings.Contains(sse, "13912345678") {
		t.Fatalf("SSE restore failed on Gemini streamGenerateContent: %s", sse)
	}
}
