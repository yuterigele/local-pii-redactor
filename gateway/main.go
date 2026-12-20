package main

import (
	"bufio"
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const piiSystemPrompt = `You are a precise local PII redaction expert. Wrap every sensitive span in the input text using inline XML tags of the form <PII type="TYPE">...</PII>, for example <PII type="PHONE">13800138000</PII>.
Allowed types: PERSON, PHONE, EMAIL, WECHAT, ID_CARD, BANK_CARD, ADDRESS, IP_ADDRESS, API_KEY, PASSWORD, DB_URI, USERNAME.
Strict rules:
1. Preserve every non-sensitive character, whitespace, newline, and JSON syntax character verbatim.
2. Do NOT tag localhost/loopback IPs (127.0.0.1, 0.0.0.0), software versions (v2.14.3), UUIDs, commit hashes, historical/public figures, or non-sensitive metadata.
3. Output ONLY the annotated text without any explanation.`

// Config models gateway/config.yaml.
type Config struct {
	Server    ServerConfig     `yaml:"server"`
	LocalLLM  LocalLLMConfig   `yaml:"local_llm"`
	Upstreams         []UpstreamConfig `yaml:"upstreams"`
	ProtocolUpstreams ProtocolConfig   `yaml:"protocols"`
	Redaction         RedactionConfig  `yaml:"redaction"`
}

type ProtocolConfig struct {
	AnthropicBaseURL string `yaml:"anthropic_base_url"`
	GeminiBaseURL    string `yaml:"gemini_base_url"`
}

type ServerConfig struct {
	Listen          string `yaml:"listen"`
	ReadTimeoutSec  int    `yaml:"read_timeout_sec"`
	WriteTimeoutSec int    `yaml:"write_timeout_sec"`
}

type LocalLLMConfig struct {
	BaseURL         string `yaml:"base_url"`
	Model           string `yaml:"model"`
	TimeoutSec      int    `yaml:"timeout_sec"`
	MaxTokens       int    `yaml:"max_tokens"`
	CacheMaxEntries int    `yaml:"cache_max_entries"`
}

type UpstreamConfig struct {
	Name          string   `yaml:"name"`
	ModelPrefixes []string `yaml:"model_prefixes"`
	BaseURL       string   `yaml:"base_url"`
	APIKeyEnv     string   `yaml:"api_key_env"`
	APIKey        string   `yaml:"api_key"`
}

type RedactionConfig struct {
	RegexFallbackEnabled bool     `yaml:"regex_fallback_enabled"`
	EnabledTypes         []string `yaml:"enabled_types"`
	Allowlist            []string `yaml:"allowlist"`
}

// DetectedSpan represents a single PII character span [Start, End) in source text.
type DetectedSpan struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Type   string `json:"type"`
	Text   string `json:"text"`
	Source string `json:"source,omitempty"`
}

// RedactEntity is returned by POST /v1/redact.
type RedactEntity struct {
	Type        string `json:"type"`
	Text        string `json:"text"`
	Placeholder string `json:"placeholder"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
}

// SpanCache is a thread-safe bounded LRU cache mapping message hash -> []DetectedSpan.
type SpanCache struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*list.Element
	order   *list.List
}

type cacheEntry struct {
	key   string
	spans []DetectedSpan
}

func NewSpanCache(maxSize int) *SpanCache {
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &SpanCache{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, maxSize),
		order:   list.New(),
	}
}

func (c *SpanCache) Get(key string) ([]DetectedSpan, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.order.MoveToFront(elem)
		src := elem.Value.(*cacheEntry).spans
		out := make([]DetectedSpan, len(src))
		copy(out, src)
		return out, true
	}
	return nil, false
}

func (c *SpanCache) Set(key string, spans []DetectedSpan) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]DetectedSpan, len(spans))
	copy(cp, spans)
	if elem, ok := c.items[key]; ok {
		c.order.MoveToFront(elem)
		elem.Value.(*cacheEntry).spans = cp
		return
	}
	if c.order.Len() >= c.maxSize {
		oldest := c.order.Back()
		if oldest != nil {
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*cacheEntry).key)
		}
	}
	elem := c.order.PushFront(&cacheEntry{key: key, spans: cp})
	c.items[key] = elem
}

// RedactionSession holds the ephemeral request-scoped mapping dictionary in RAM only.
type RedactionSession struct {
	counters map[string]int
	forward  map[string]string // type + "\x00" + original -> <TYPE_N>
	reverse  map[string]string // <TYPE_N> -> original
}

func NewRedactionSession() *RedactionSession {
	return &RedactionSession{
		counters: make(map[string]int),
		forward:  make(map[string]string),
		reverse:  make(map[string]string),
	}
}

func (s *RedactionSession) PlaceholderFor(entityType, original string) string {
	k := entityType + "\x00" + original
	if ph, ok := s.forward[k]; ok {
		return ph
	}
	s.counters[entityType]++
	ph := fmt.Sprintf("<%s_%d>", entityType, s.counters[entityType])
	s.forward[k] = ph
	s.reverse[ph] = original
	return ph
}

func (s *RedactionSession) ApplySpans(text string, spans []DetectedSpan) (string, []RedactEntity) {
	if len(spans) == 0 {
		return text, nil
	}
	var out strings.Builder
	entities := make([]RedactEntity, 0, len(spans))
	cursor := 0
	for _, sp := range spans {
		if sp.Start < cursor || sp.End > len(text) || sp.Start >= sp.End {
			continue
		}
		out.WriteString(text[cursor:sp.Start])
		ph := s.PlaceholderFor(sp.Type, sp.Text)
		out.WriteString(ph)
		entities = append(entities, RedactEntity{
			Type:        sp.Type,
			Text:        sp.Text,
			Placeholder: ph,
			Start:       sp.Start,
			End:         sp.End,
		})
		cursor = sp.End
	}
	out.WriteString(text[cursor:])
	return out.String(), entities
}

func (s *RedactionSession) MappingCopy() map[string]string {
	m := make(map[string]string, len(s.reverse))
	for k, v := range s.reverse {
		m[k] = v
	}
	return m
}

func (s *RedactionSession) RestoreText(text string) string {
	if len(s.reverse) == 0 || !strings.ContainsRune(text, '<') {
		return text
	}
	sr := NewStreamRestorer(s.reverse)
	return sr.Write(text) + sr.Flush()
}

// StreamRestorer buffers partial '<' tokens across SSE chunks and restores placeholders before flushing.
type StreamRestorer struct {
	reverse map[string]string
	buf     strings.Builder
}

const maxPlaceholderLen = 36

func NewStreamRestorer(reverse map[string]string) *StreamRestorer {
	return &StreamRestorer{reverse: reverse}
}

func isPlaceholderBodyByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func (sr *StreamRestorer) Write(chunk string) string {
	if len(sr.reverse) == 0 {
		return chunk
	}
	var out strings.Builder
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		if sr.buf.Len() == 0 {
			if b == '<' {
				sr.buf.WriteByte(b)
			} else {
				out.WriteByte(b)
			}
			continue
		}

		// Inside a candidate '<...' buffer.
		if b == '<' {
			out.WriteString(sr.buf.String())
			sr.buf.Reset()
			sr.buf.WriteByte(b)
		} else if b == '>' {
			cand := sr.buf.String() + ">"
			sr.buf.Reset()
			if orig, ok := sr.reverse[cand]; ok {
				out.WriteString(orig)
			} else {
				out.WriteString(cand)
			}
		} else if isPlaceholderBodyByte(b) && sr.buf.Len() < maxPlaceholderLen {
			sr.buf.WriteByte(b)
		} else {
			out.WriteString(sr.buf.String())
			out.WriteByte(b)
			sr.buf.Reset()
		}
	}
	return out.String()
}

func (sr *StreamRestorer) Flush() string {
	if sr.buf.Len() == 0 {
		return ""
	}
	rem := sr.buf.String()
	sr.buf.Reset()
	return rem
}

// Compiled regex detectors (RE2-safe).
var (
	xmlTagPairRe   = reCompile(`<PII type="([A-Z_]+)">([\s\S]*?)</PII>`)
	xmlTagSimpleRe = reCompile(`<PII type="([A-Z_]+)">([^<]+)</PII>`)
	xmlTagStripRe  = reCompile(`<PII type="[A-Z_]+">|</PII>`)

	dbURIRe   = reCompile(`(?:postgres|postgresql|mysql|redis|mongodb)://[^\s'"<>]+`)
	skKeyRe   = reCompile(`sk-(?:proj|live|svcacct|ant)-[A-Za-z0-9_-]{16,}|\bsk-[A-Za-z0-9_-]{20,}`)
	aliAKRe   = reCompile(`\bLTAI5t[A-Za-z0-9]{16,}\b`)
	awsAKRe   = reCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	ghPatRe   = reCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)
	jwtRe     = reCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b`)
	emailRe   = reCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	phoneRe   = reCompile(`(?:\+86[-\s]?)?1[3-9]\d{9}`)
	idCardRe  = reCompile(`\b[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	ipAddrRe  = reCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	idWeights = []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	idChecks  = "10X98765432"
)

func reCompile(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}

func isValidCNIDCard(s string) bool {
	if len(s) != 18 {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		sum += int(s[i]-'0') * idWeights[i]
	}
	expected := idChecks[sum%11]
	last := s[17]
	if last == 'x' {
		last = 'X'
	}
	return last == expected
}

func isWordOrDigitByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func detectRegexSpans(text string) []DetectedSpan {
	var spans []DetectedSpan
	addMatches := func(re *regexp.Regexp, etype string, filter func(s string, start, end int) bool) {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			s, e := loc[0], loc[1]
			val := text[s:e]
			if filter != nil && !filter(val, s, e) {
				continue
			}
			spans = append(spans, DetectedSpan{Start: s, End: e, Type: etype, Text: val, Source: "regex"})
		}
	}

	addMatches(dbURIRe, "DB_URI", func(val string, _, _ int) bool {
		// Trim trailing punctuation commonly attached in logs/JSON
		return strings.Contains(val, "@")
	})
	addMatches(skKeyRe, "API_KEY", nil)
	addMatches(aliAKRe, "API_KEY", nil)
	addMatches(awsAKRe, "API_KEY", nil)
	addMatches(ghPatRe, "API_KEY", nil)
	addMatches(jwtRe, "API_KEY", nil)
	addMatches(emailRe, "EMAIL", func(_ string, s, e int) bool {
		if s > 0 && isWordOrDigitByte(text[s-1]) {
			return false
		}
		if e < len(text) && isWordOrDigitByte(text[e]) {
			return false
		}
		return true
	})
	addMatches(phoneRe, "PHONE", func(val string, s, e int) bool {
		if s > 0 && !strings.HasPrefix(val, "+") && (isWordOrDigitByte(text[s-1]) || (text[s-1] == '.' && s >= 2 && text[s-2] >= '0' && text[s-2] <= '9')) {
			return false
		}
		if e < len(text) && (isWordOrDigitByte(text[e]) || (text[e] == '.' && e+1 < len(text) && text[e+1] >= '0' && text[e+1] <= '9')) {
			return false
		}
		return true
	})
	addMatches(idCardRe, "ID_CARD", func(val string, _, _ int) bool {
		return isValidCNIDCard(val)
	})
	addMatches(ipAddrRe, "IP_ADDRESS", func(val string, s, e int) bool {
		if val == "127.0.0.1" || val == "0.0.0.0" || val == "255.255.255.255" {
			return false
		}
		// Skip version numbers prefixed with v/V (e.g. v1.24.10.3)
		if s > 0 && (text[s-1] == 'v' || text[s-1] == 'V') {
			return false
		}
		return true
	})

	// Trim trailing punctuation from DB_URI if present (e.g. trailing ';' or ',')
	for i := range spans {
		if spans[i].Type == "DB_URI" {
			trimmed := strings.TrimRight(spans[i].Text, ";,.)]}\"'")
			if len(trimmed) < len(spans[i].Text) {
				spans[i].End -= len(spans[i].Text) - len(trimmed)
				spans[i].Text = trimmed
			}
		}
	}
	return spans
}

// ParseXMLTagsStrict parses <PII type="TYPE">...</PII> only when stripped text matches rawText verbatim.
func ParseXMLTagsStrict(rawText, modelOutput string) ([]DetectedSpan, bool) {
	stripped := xmlTagStripRe.ReplaceAllString(modelOutput, "")
	if stripped != rawText {
		if strings.TrimRight(stripped, " \t\r\n") != strings.TrimRight(rawText, " \t\r\n") {
			return nil, false
		}
		modelOutput = strings.TrimRight(modelOutput, " \t\r\n")
	}
	if strings.Contains(xmlTagPairRe.ReplaceAllString(modelOutput, ""), "<PII") ||
		strings.Contains(xmlTagPairRe.ReplaceAllString(modelOutput, ""), "</PII>") {
		return nil, false
	}

	var spans []DetectedSpan
	rawCursor := 0
	outCursor := 0
	for _, loc := range xmlTagPairRe.FindAllStringSubmatchIndex(modelOutput, -1) {
		mStart, mEnd := loc[0], loc[1]
		tStart, tEnd := loc[2], loc[3]
		vStart, vEnd := loc[4], loc[5]

		prefix := xmlTagStripRe.ReplaceAllString(modelOutput[outCursor:mStart], "")
		rawCursor += len(prefix)

		etype := modelOutput[tStart:tEnd]
		val := modelOutput[vStart:vEnd]
		if strings.Contains(val, "<PII") || strings.Contains(val, "</PII>") {
			return nil, false
		}
		if val != "" && rawCursor+len(val) <= len(rawText) {
			if etype == "EMAIL" && !strings.Contains(val, "@") {
				rawCursor += len(val)
				outCursor = mEnd
				continue
			}
			spans = append(spans, DetectedSpan{
				Start:  rawCursor,
				End:    rawCursor + len(val),
				Type:   etype,
				Text:   val,
				Source: "llm",
			})
		}
		rawCursor += len(val)
		outCursor = mEnd
	}
	return spans, true
}

// ParseXMLTagsSafe falls back to sequential verbatim matching on balanced non-nested tags
// when the LLM introduces minor punctuation/whitespace drift outside tagged entities.
func ParseXMLTagsSafe(rawText, modelOutput string) []DetectedSpan {
	if spans, ok := ParseXMLTagsStrict(rawText, modelOutput); ok {
		return spans
	}
	var spans []DetectedSpan
	cursor := 0
	for _, m := range xmlTagSimpleRe.FindAllStringSubmatch(modelOutput, -1) {
		etype, val := m[1], m[2]
		if val == "" || strings.Contains(val, "</PII>") {
			continue
		}
		if etype == "EMAIL" && !strings.Contains(val, "@") {
			continue
		}
		idx := strings.Index(rawText[cursor:], val)
		if idx < 0 {
			continue
		}
		start := cursor + idx
		end := start + len(val)
		spans = append(spans, DetectedSpan{
			Start:  start,
			End:    end,
			Type:   etype,
			Text:   val,
			Source: "llm",
		})
		cursor = end
	}
	return spans
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isCompactJSONSegment(seg string) bool {
	if len(seg) < 16 || strings.Contains(seg, "\n") {
		return false
	}
	return strings.Contains(seg, `":"`) || strings.Contains(seg, `","`) ||
		strings.Contains(seg, `":{`) || strings.Contains(seg, `":[`)
}

func findBalancedJSONEnd(s string, start int) (int, bool) {
	openCh := s[start]
	closeCh := byte('}')
	if openCh == '[' {
		closeCh = ']'
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		if ch == '"' {
			inStr = true
		} else if ch == openCh {
			depth++
		} else if ch == closeCh {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func alignFormattedJSONToRaw(rawSeg, prettySeg string, rawBaseOffset int) ([]int, bool) {
	mapping := make([]int, len(prettySeg))
	for i := range mapping {
		mapping[i] = -1
	}
	rIdx, pIdx := 0, 0
	inStr, esc := false, false
	for pIdx < len(prettySeg) {
		if inStr {
			if rIdx >= len(rawSeg) || rawSeg[rIdx] != prettySeg[pIdx] {
				return nil, false
			}
			mapping[pIdx] = rawBaseOffset + rIdx
			if esc {
				esc = false
			} else if prettySeg[pIdx] == '\\' {
				esc = true
			} else if prettySeg[pIdx] == '"' {
				inStr = false
			}
			rIdx++
			pIdx++
			continue
		}

		if isJSONWhitespace(prettySeg[pIdx]) {
			pIdx++
			continue
		}
		for rIdx < len(rawSeg) && isJSONWhitespace(rawSeg[rIdx]) {
			rIdx++
		}
		if rIdx >= len(rawSeg) || rawSeg[rIdx] != prettySeg[pIdx] {
			return nil, false
		}
		mapping[pIdx] = rawBaseOffset + rIdx
		if prettySeg[pIdx] == '"' {
			inStr = true
		}
		rIdx++
		pIdx++
	}
	return mapping, true
}

// preprocessCompactJSON formats compact JSON segments with json.Indent for higher LLM recall
// and returns a projection function that maps detected spans back to exact rawText byte offsets.
func preprocessCompactJSON(rawText string) (string, func(DetectedSpan) (DetectedSpan, bool), bool) {
	var out strings.Builder
	var prettyToRaw []int
	formattedAny := false

	i := 0
	for i < len(rawText) {
		ch := rawText[i]
		if ch == '{' || ch == '[' {
			if end, ok := findBalancedJSONEnd(rawText, i); ok {
				seg := rawText[i:end]
				if isCompactJSONSegment(seg) && json.Valid([]byte(seg)) {
					var prettyBuf bytes.Buffer
					if err := json.Indent(&prettyBuf, []byte(seg), "", "  "); err == nil {
						prettySeg := prettyBuf.String()
						if segMap, ok := alignFormattedJSONToRaw(seg, prettySeg, i); ok {
							out.WriteString(prettySeg)
							prettyToRaw = append(prettyToRaw, segMap...)
							formattedAny = true
							i = end
							continue
						}
					}
				}
			}
		}
		out.WriteByte(ch)
		prettyToRaw = append(prettyToRaw, i)
		i++
	}

	if !formattedAny {
		return rawText, func(sp DetectedSpan) (DetectedSpan, bool) { return sp, true }, false
	}

	project := func(sp DetectedSpan) (DetectedSpan, bool) {
		if sp.Start < 0 || sp.End > len(prettyToRaw) || sp.Start >= sp.End {
			return DetectedSpan{}, false
		}
		rawStart := prettyToRaw[sp.Start]
		rawEndLast := prettyToRaw[sp.End-1]
		if rawStart < 0 || rawEndLast < 0 || rawStart > rawEndLast {
			return DetectedSpan{}, false
		}
		rawEnd := rawEndLast + 1
		if rawEnd > len(rawText) || rawText[rawStart:rawEnd] != sp.Text {
			return DetectedSpan{}, false
		}
		sp.Start = rawStart
		sp.End = rawEnd
		return sp, true
	}
	return out.String(), project, true
}

// Gateway encapsulates local PII detection, caching, policy filtering, and upstream proxying.
type Gateway struct {
	cfg           Config
	demoPath      string
	localClient   *http.Client
	upstreamHTTP  *http.Client
	cache         *SpanCache
	localLLMCalls int64
	muStats       sync.Mutex
}

func NewGateway(cfg Config) *Gateway {
	if envURL := strings.TrimSpace(os.Getenv("LOCAL_LLM_BASE_URL")); envURL != "" {
		cfg.LocalLLM.BaseURL = envURL
	}
	localTimeout := time.Duration(cfg.LocalLLM.TimeoutSec) * time.Second
	if localTimeout <= 0 {
		localTimeout = 30 * time.Second
	}
	upTimeout := time.Duration(cfg.Server.WriteTimeoutSec) * time.Second
	if upTimeout <= 0 {
		upTimeout = 300 * time.Second
	}
	return &Gateway{
		cfg:          cfg,
		localClient:  &http.Client{Timeout: localTimeout},
		upstreamHTTP: &http.Client{Timeout: upTimeout},
		cache:        NewSpanCache(cfg.LocalLLM.CacheMaxEntries),
	}
}

func (g *Gateway) LocalLLMCallCount() int64 {
	g.muStats.Lock()
	defer g.muStats.Unlock()
	return g.localLLMCalls
}

func (g *Gateway) callLocalLLM(text string) ([]DetectedSpan, error) {
	g.muStats.Lock()
	g.localLLMCalls++
	g.muStats.Unlock()

	maxTok := g.cfg.LocalLLM.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	reqBody := map[string]any{
		"model": g.cfg.LocalLLM.Model,
		"messages": []map[string]string{
			{"role": "system", "content": piiSystemPrompt},
			{"role": "user", "content": text},
		},
		"temperature": 0.0,
		"max_tokens":  maxTok,
		"stream":      false,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(g.cfg.LocalLLM.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := g.localClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("local LLM returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, nil
	}
	return ParseXMLTagsSafe(text, parsed.Choices[0].Message.Content), nil
}

func policySetAndList(cfg RedactionConfig, overrideTypes, overrideAllow []string) (map[string]bool, map[string]bool, string) {
	typesList := cfg.EnabledTypes
	if len(overrideTypes) > 0 {
		typesList = overrideTypes
	}
	allowList := cfg.Allowlist
	if len(overrideAllow) > 0 {
		allowList = overrideAllow
	}
	enabled := make(map[string]bool, len(typesList))
	sortedTypes := make([]string, 0, len(typesList))
	for _, t := range typesList {
		up := strings.ToUpper(strings.TrimSpace(t))
		if up != "" {
			enabled[up] = true
			sortedTypes = append(sortedTypes, up)
		}
	}
	sort.Strings(sortedTypes)

	allow := make(map[string]bool, len(allowList))
	sortedAllow := make([]string, 0, len(allowList))
	for _, a := range allowList {
		low := strings.ToLower(strings.TrimSpace(a))
		if low != "" {
			allow[low] = true
			sortedAllow = append(sortedAllow, low)
		}
	}
	sort.Strings(sortedAllow)

	fp := fmt.Sprintf("r=%v|t=%s|a=%s", cfg.RegexFallbackEnabled, strings.Join(sortedTypes, ","), strings.Join(sortedAllow, ","))
	return enabled, allow, fp
}

func mergeAndFilterSpans(spans []DetectedSpan, enabled map[string]bool, allow map[string]bool) []DetectedSpan {
	filtered := make([]DetectedSpan, 0, len(spans))
	for _, sp := range spans {
		if len(enabled) > 0 && !enabled[sp.Type] {
			continue
		}
		if allow[strings.ToLower(strings.TrimSpace(sp.Text))] {
			continue
		}
		filtered = append(filtered, sp)
	}
	// Prefer longer spans first; on equal length prefer regex over llm (more specific type like DB_URI) or earlier start.
	sort.Slice(filtered, func(i, j int) bool {
		li := filtered[i].End - filtered[i].Start
		lj := filtered[j].End - filtered[j].Start
		if li != lj {
			return li > lj
		}
		if filtered[i].Start != filtered[j].Start {
			return filtered[i].Start < filtered[j].Start
		}
		return filtered[i].Source == "regex" && filtered[j].Source != "regex"
	})

	var nonOverlapping []DetectedSpan
	for _, cand := range filtered {
		overlaps := false
		for _, kept := range nonOverlapping {
			if cand.Start < kept.End && cand.End > kept.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			nonOverlapping = append(nonOverlapping, cand)
		}
	}
	sort.Slice(nonOverlapping, func(i, j int) bool {
		return nonOverlapping[i].Start < nonOverlapping[j].Start
	})
	return nonOverlapping
}

func (g *Gateway) DetectSpans(role, text string, overrideTypes, overrideAllow []string) []DetectedSpan {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	enabled, allow, fp := policySetAndList(g.cfg.Redaction, overrideTypes, overrideAllow)
	h := sha256.Sum256([]byte(role + "\x00" + text + "\x00" + fp))
	cacheKey := hex.EncodeToString(h[:])

	if cached, ok := g.cache.Get(cacheKey); ok {
		return cached
	}

	var combined []DetectedSpan
	if strings.TrimSpace(g.cfg.LocalLLM.BaseURL) != "" {
		llmInput, projectSpan, wasFormatted := preprocessCompactJSON(text)
		llmSpans, err := g.callLocalLLM(llmInput)
		if err != nil {
			log.Printf("[warn] local LLM detection failed (using regex fallback): %v", err)
		} else if wasFormatted {
			for _, sp := range llmSpans {
				if mapped, ok := projectSpan(sp); ok {
					combined = append(combined, mapped)
				}
			}
		} else {
			combined = append(combined, llmSpans...)
		}
	}
	if g.cfg.Redaction.RegexFallbackEnabled {
		combined = append(combined, detectRegexSpans(text)...)
	}

	merged := mergeAndFilterSpans(combined, enabled, allow)
	g.cache.Set(cacheKey, merged)
	return merged
}

func (g *Gateway) resolveUpstream(model string) (UpstreamConfig, error) {
	for _, up := range g.cfg.Upstreams {
		for _, prefix := range up.ModelPrefixes {
			if prefix == "*" || strings.HasPrefix(model, prefix) {
				return up, nil
			}
		}
	}
	return UpstreamConfig{}, fmt.Errorf("no upstream matched model %q", model)
}

func (g *Gateway) redactChatMessages(bodyMap map[string]any, session *RedactionSession) {
	rawMsgs, ok := bodyMap["messages"].([]any)
	if !ok {
		return
	}
	for _, item := range rawMsgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		if role != "user" && role != "tool" {
			continue
		}
		switch content := msg["content"].(type) {
		case string:
			spans := g.DetectSpans(role, content, nil, nil)
			redacted, _ := session.ApplySpans(content, spans)
			msg["content"] = redacted
		case []any:
			for _, partRaw := range content {
				part, ok := partRaw.(map[string]any)
				if !ok {
					continue
				}
				if ptype, _ := part["type"].(string); ptype == "text" {
					if txt, ok := part["text"].(string); ok {
						spans := g.DetectSpans(role, txt, nil, nil)
						redacted, _ := session.ApplySpans(txt, spans)
						part["text"] = redacted
					}
				}
			}
		}
	}
}

func restoreNonStreamingJSON(raw []byte, session *RedactionSession) ([]byte, error) {
	var respObj map[string]any
	if err := json.Unmarshal(raw, &respObj); err != nil {
		return nil, err
	}
	choices, ok := respObj["choices"].([]any)
	if !ok {
		return raw, nil
	}
	for _, chRaw := range choices {
		ch, ok := chRaw.(map[string]any)
		if !ok {
			continue
		}
		msg, ok := ch["message"].(map[string]any)
		if !ok {
			continue
		}
		if txt, ok := msg["content"].(string); ok {
			msg["content"] = session.RestoreText(txt)
		}
		if rtxt, ok := msg["reasoning_content"].(string); ok {
			msg["reasoning_content"] = session.RestoreText(rtxt)
		}
		if tcs, ok := msg["tool_calls"].([]any); ok {
			for _, tcRaw := range tcs {
				tc, ok := tcRaw.(map[string]any)
				if !ok {
					continue
				}
				if fn, ok := tc["function"].(map[string]any); ok {
					if args, ok := fn["arguments"].(string); ok {
						fn["arguments"] = session.RestoreText(args)
					}
				}
			}
		}
	}
	return json.Marshal(respObj)
}

func (g *Gateway) streamAndRestoreSSE(w http.ResponseWriter, body io.Reader, session *RedactionSession) {
	flusher, canFlush := w.(http.Flusher)
	reverse := session.MappingCopy()
	restorers := make(map[string]*StreamRestorer)
	getRestorer := func(key string) *StreamRestorer {
		if sr, ok := restorers[key]; ok {
			return sr
		}
		sr := NewStreamRestorer(reverse)
		restorers[key] = sr
		return sr
	}

	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			fmt.Fprintf(w, "%s\n", line)
			if line == "" && canFlush {
				flusher.Flush()
			}
			continue
		}

		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			// Flush any buffered '<...' fragments before [DONE].
			for key, sr := range restorers {
				if tail := sr.Flush(); tail != "" {
					if strings.HasSuffix(key, ":content") {
						var idx int
						_, _ = fmt.Sscanf(key, "c%d:content", &idx)
						tailChunk := map[string]any{
							"id":      "pii-gateway-flush",
							"object":  "chat.completion.chunk",
							"choices": []map[string]any{{"index": idx, "delta": map[string]any{"content": tail}}},
						}
						if b, err := json.Marshal(tailChunk); err == nil {
							fmt.Fprintf(w, "data: %s\n\n", string(b))
						}
					}
				}
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
			if canFlush {
				flusher.Flush()
			}
			continue
		}

		var chunkObj map[string]any
		if err := json.Unmarshal([]byte(payload), &chunkObj); err != nil {
			fmt.Fprintf(w, "%s\n", line)
			continue
		}
		if choices, ok := chunkObj["choices"].([]any); ok {
			for idx, chRaw := range choices {
				ch, ok := chRaw.(map[string]any)
				if !ok {
					continue
				}
				delta, ok := ch["delta"].(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := delta["content"].(string); ok {
					delta["content"] = getRestorer(fmt.Sprintf("c%d:content", idx)).Write(txt)
				}
				if rtxt, ok := delta["reasoning_content"].(string); ok {
					delta["reasoning_content"] = getRestorer(fmt.Sprintf("c%d:reasoning", idx)).Write(rtxt)
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for tcIdx, tcRaw := range tcs {
						tc, ok := tcRaw.(map[string]any)
						if !ok {
							continue
						}
						if fn, ok := tc["function"].(map[string]any); ok {
							if args, ok := fn["arguments"].(string); ok {
								fn["arguments"] = getRestorer(fmt.Sprintf("c%d:tc%d", idx, tcIdx)).Write(args)
							}
						}
					}
				}
			}
		}
		outBytes, err := marshalJSONNoEscape(chunkObj)
		if err != nil {
			fmt.Fprintf(w, "%s\n", line)
		} else {
			fmt.Fprintf(w, "data: %s\n", string(outBytes))
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func (g *Gateway) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	var bodyMap map[string]any
	if err := json.Unmarshal(rawBody, &bodyMap); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	model, _ := bodyMap["model"].(string)
	upstream, err := g.resolveUpstream(model)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	// Request-scoped ephemeral dictionary; garbage-collected when this handler returns.
	session := NewRedactionSession()
	g.redactChatMessages(bodyMap, session)

	outPayload, err := json.Marshal(bodyMap)
	if err != nil {
		http.Error(w, "failed to serialize redacted request", http.StatusInternalServerError)
		return
	}

	upURL := strings.TrimRight(upstream.BaseURL, "/") + "/chat/completions"
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upURL, bytes.NewReader(outPayload))
	if err != nil {
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		upReq.Header.Set("Accept", accept)
	}

	apiKey := strings.TrimSpace(upstream.APIKey)
	if apiKey == "" && upstream.APIKeyEnv != "" {
		apiKey = strings.TrimSpace(os.Getenv(upstream.APIKeyEnv))
	}
	if apiKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+apiKey)
	} else if auth := r.Header.Get("Authorization"); auth != "" {
		upReq.Header.Set("Authorization", auth)
	}

	upResp, err := g.upstreamHTTP.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream error (%s): %v", upstream.Name, err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
		w.Header().Set("Content-Type", upResp.Header.Get("Content-Type"))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(errBody)
		return
	}

	isStream, _ := bodyMap["stream"].(bool)
	ct := upResp.Header.Get("Content-Type")
	if isStream || strings.Contains(ct, "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		g.streamAndRestoreSSE(w, upResp.Body, session)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	restoredBytes, err := restoreNonStreamingJSON(respBytes, session)
	if err != nil {
		// Pass through raw if non-standard JSON
		restoredBytes = respBytes
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(restoredBytes)
}

func (g *Gateway) handleRedact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Text         string   `json:"text"`
		EnabledTypes []string `json:"enabled_types"`
		Allowlist    []string `json:"allowlist"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	session := NewRedactionSession()
	spans := g.DetectSpans("user", req.Text, req.EnabledTypes, req.Allowlist)
	redacted, entities := session.ApplySpans(req.Text, spans)
	if entities == nil {
		entities = []RedactEntity{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"redacted_text": redacted,
		"mapping":       session.MappingCopy(),
		"entities":      entities,
	})
}

func (g *Gateway) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Text    string            `json:"text"`
		Mapping map[string]string `json:"mapping"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	sr := NewStreamRestorer(req.Mapping)
	restored := sr.Write(req.Text) + sr.Flush()
	writeJSON(w, http.StatusOK, map[string]any{
		"restored_text": restored,
	})
}

func (g *Gateway) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"local_llm_url":   g.cfg.LocalLLM.BaseURL,
		"local_llm_model": g.cfg.LocalLLM.Model,
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) redactAnyStringLeaves(v any, session *RedactionSession) any {
	switch x := v.(type) {
	case string:
		spans := g.DetectSpans("tool", x, nil, nil)
		redacted, _ := session.ApplySpans(x, spans)
		return redacted
	case []any:
		for i, elem := range x {
			x[i] = g.redactAnyStringLeaves(elem, session)
		}
		return x
	case map[string]any:
		for k, val := range x {
			x[k] = g.redactAnyStringLeaves(val, session)
		}
		return x
	default:
		return v
	}
}

func restoreAnyStringLeaves(v any, session *RedactionSession) any {
	switch x := v.(type) {
	case string:
		return session.RestoreText(x)
	case []any:
		for i, elem := range x {
			x[i] = restoreAnyStringLeaves(elem, session)
		}
		return x
	case map[string]any:
		for k, val := range x {
			x[k] = restoreAnyStringLeaves(val, session)
		}
		return x
	default:
		return v
	}
}

func (g *Gateway) resolveAnthropicBaseURL() string {
	if env := strings.TrimSpace(os.Getenv("ANTHROPIC_UPSTREAM_URL")); env != "" {
		return strings.TrimRight(env, "/")
	}
	if u := strings.TrimSpace(g.cfg.ProtocolUpstreams.AnthropicBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	if up, err := g.resolveUpstream("claude-"); err == nil && strings.TrimSpace(up.BaseURL) != "" {
		return strings.TrimSuffix(strings.TrimRight(up.BaseURL, "/"), "/v1")
	}
	return "https://api.anthropic.com"
}

func (g *Gateway) resolveGeminiBaseURL() string {
	if env := strings.TrimSpace(os.Getenv("GEMINI_UPSTREAM_URL")); env != "" {
		return strings.TrimRight(env, "/")
	}
	if u := strings.TrimSpace(g.cfg.ProtocolUpstreams.GeminiBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "https://generativelanguage.googleapis.com"
}

func (g *Gateway) redactResponsesInput(bodyMap map[string]any, session *RedactionSession) {
	switch input := bodyMap["input"].(type) {
	case string:
		spans := g.DetectSpans("user", input, nil, nil)
		redacted, _ := session.ApplySpans(input, spans)
		bodyMap["input"] = redacted
	case []any:
		for _, itemRaw := range input {
			item, ok := itemRaw.(map[string]any)
			if !ok {
				continue
			}
			itemType, _ := item["type"].(string)
			role, _ := item["role"].(string)
			if itemType == "function_call_output" {
				switch outVal := item["output"].(type) {
				case string:
					spans := g.DetectSpans("tool", outVal, nil, nil)
					redacted, _ := session.ApplySpans(outVal, spans)
					item["output"] = redacted
				case []any:
					for _, partRaw := range outVal {
						part, ok := partRaw.(map[string]any)
						if !ok {
							continue
						}
						if pt, _ := part["type"].(string); pt == "input_text" || pt == "text" {
							if txt, ok := part["text"].(string); ok {
								spans := g.DetectSpans("tool", txt, nil, nil)
								redacted, _ := session.ApplySpans(txt, spans)
								part["text"] = redacted
							}
						}
					}
				}
				continue
			}
			if role != "user" {
				continue
			}
			switch content := item["content"].(type) {
			case string:
				spans := g.DetectSpans("user", content, nil, nil)
				redacted, _ := session.ApplySpans(content, spans)
				item["content"] = redacted
			case []any:
				for _, partRaw := range content {
					part, ok := partRaw.(map[string]any)
					if !ok {
						continue
					}
					if pt, _ := part["type"].(string); pt == "input_text" || pt == "text" {
						if txt, ok := part["text"].(string); ok {
							spans := g.DetectSpans("user", txt, nil, nil)
							redacted, _ := session.ApplySpans(txt, spans)
							part["text"] = redacted
						}
					}
				}
			}
		}
	}
}

func restoreResponsesJSON(raw []byte, session *RedactionSession) ([]byte, error) {
	var respObj map[string]any
	if err := json.Unmarshal(raw, &respObj); err != nil {
		return nil, err
	}
	if txt, ok := respObj["output_text"].(string); ok {
		respObj["output_text"] = session.RestoreText(txt)
	}
	if outputs, ok := respObj["output"].([]any); ok {
		for _, itemRaw := range outputs {
			item, ok := itemRaw.(map[string]any)
			if !ok {
				continue
			}
			if args, ok := item["arguments"].(string); ok {
				item["arguments"] = session.RestoreText(args)
			}
			if contents, ok := item["content"].([]any); ok {
				for _, cRaw := range contents {
					c, ok := cRaw.(map[string]any)
					if !ok {
						continue
					}
					if txt, ok := c["text"].(string); ok {
						c["text"] = session.RestoreText(txt)
					}
				}
			}
		}
	}
	return marshalJSONNoEscape(respObj)
}

func (g *Gateway) streamAndRestoreResponsesSSE(w http.ResponseWriter, body io.Reader, session *RedactionSession) {
	flusher, canFlush := w.(http.Flusher)
	reverse := session.MappingCopy()
	restorers := make(map[string]*StreamRestorer)
	getRestorer := func(key string) *StreamRestorer {
		if sr, ok := restorers[key]; ok {
			return sr
		}
		sr := NewStreamRestorer(reverse)
		restorers[key] = sr
		return sr
	}

	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			fmt.Fprintf(w, "%s\n", line)
			if line == "" && canFlush {
				flusher.Flush()
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			fmt.Fprint(w, "data: [DONE]\n\n")
			if canFlush {
				flusher.Flush()
			}
			continue
		}
		var evt map[string]any
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			fmt.Fprintf(w, "%s\n", line)
			continue
		}
		evtType, _ := evt["type"].(string)
		key := "default"
		if id, ok := evt["item_id"].(string); ok && id != "" {
			key = id
		} else if idx, ok := evt["output_index"].(float64); ok {
			key = fmt.Sprintf("idx_%d", int(idx))
		}
		switch evtType {
		case "response.output_text.delta":
			if delta, ok := evt["delta"].(string); ok {
				evt["delta"] = getRestorer(key+":text").Write(delta)
			}
		case "response.output_text.done":
			tail := getRestorer(key + ":text").Flush()
			if txt, ok := evt["text"].(string); ok {
				evt["text"] = session.RestoreText(txt)
			} else if tail != "" {
				evt["text"] = tail
			}
		case "response.function_call_arguments.delta":
			if delta, ok := evt["delta"].(string); ok {
				evt["delta"] = getRestorer(key+":args").Write(delta)
			}
		case "response.function_call_arguments.done":
			_ = getRestorer(key + ":args").Flush()
			if args, ok := evt["arguments"].(string); ok {
				evt["arguments"] = session.RestoreText(args)
			}
		case "response.completed":
			if respVal, ok := evt["response"]; ok {
				if rb, err := json.Marshal(respVal); err == nil {
					if rr, err := restoreResponsesJSON(rb, session); err == nil {
						var restored any
						if json.Unmarshal(rr, &restored) == nil {
							evt["response"] = restored
						}
					}
				}
			}
		}
		if outBytes, err := marshalJSONNoEscape(evt); err == nil {
			fmt.Fprintf(w, "data: %s\n", string(outBytes))
		} else {
			fmt.Fprintf(w, "%s\n", line)
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func (g *Gateway) handleResponses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	var bodyMap map[string]any
	if err := json.Unmarshal(rawBody, &bodyMap); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	model, _ := bodyMap["model"].(string)
	upstream, err := g.resolveUpstream(model)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	session := NewRedactionSession()
	g.redactResponsesInput(bodyMap, session)
	outPayload, err := json.Marshal(bodyMap)
	if err != nil {
		http.Error(w, "failed to serialize redacted request", http.StatusInternalServerError)
		return
	}

	upURL := strings.TrimRight(upstream.BaseURL, "/") + "/responses"
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upURL, bytes.NewReader(outPayload))
	if err != nil {
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		upReq.Header.Set("Accept", accept)
	}
	apiKey := strings.TrimSpace(upstream.APIKey)
	if apiKey == "" && upstream.APIKeyEnv != "" {
		apiKey = strings.TrimSpace(os.Getenv(upstream.APIKeyEnv))
	}
	if apiKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+apiKey)
	} else if auth := r.Header.Get("Authorization"); auth != "" {
		upReq.Header.Set("Authorization", auth)
	}

	upResp, err := g.upstreamHTTP.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream error (%s): %v", upstream.Name, err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
		w.Header().Set("Content-Type", upResp.Header.Get("Content-Type"))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(errBody)
		return
	}

	isStream, _ := bodyMap["stream"].(bool)
	if isStream || strings.Contains(upResp.Header.Get("Content-Type"), "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		g.streamAndRestoreResponsesSSE(w, upResp.Body, session)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	restoredBytes, err := restoreResponsesJSON(respBytes, session)
	if err != nil {
		restoredBytes = respBytes
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(restoredBytes)
}

func (g *Gateway) redactAnthropicMessages(bodyMap map[string]any, session *RedactionSession) {
	rawMsgs, ok := bodyMap["messages"].([]any)
	if !ok {
		return
	}
	for _, item := range rawMsgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); role != "user" {
			continue
		}
		switch content := msg["content"].(type) {
		case string:
			spans := g.DetectSpans("user", content, nil, nil)
			redacted, _ := session.ApplySpans(content, spans)
			msg["content"] = redacted
		case []any:
			for _, blockRaw := range content {
				block, ok := blockRaw.(map[string]any)
				if !ok {
					continue
				}
				btype, _ := block["type"].(string)
				switch btype {
				case "text":
					if txt, ok := block["text"].(string); ok {
						spans := g.DetectSpans("user", txt, nil, nil)
						redacted, _ := session.ApplySpans(txt, spans)
						block["text"] = redacted
					}
				case "tool_result":
					switch trc := block["content"].(type) {
					case string:
						spans := g.DetectSpans("tool", trc, nil, nil)
						redacted, _ := session.ApplySpans(trc, spans)
						block["content"] = redacted
					case []any:
						for _, partRaw := range trc {
							part, ok := partRaw.(map[string]any)
							if !ok {
								continue
							}
							if pt, _ := part["type"].(string); pt == "text" {
								if txt, ok := part["text"].(string); ok {
									spans := g.DetectSpans("tool", txt, nil, nil)
									redacted, _ := session.ApplySpans(txt, spans)
									part["text"] = redacted
								}
							}
						}
					}
				}
			}
		}
	}
}

func restoreAnthropicJSON(raw []byte, session *RedactionSession) ([]byte, error) {
	var respObj map[string]any
	if err := json.Unmarshal(raw, &respObj); err != nil {
		return nil, err
	}
	if blocks, ok := respObj["content"].([]any); ok {
		for _, bRaw := range blocks {
			b, ok := bRaw.(map[string]any)
			if !ok {
				continue
			}
			switch b["type"] {
			case "text":
				if txt, ok := b["text"].(string); ok {
					b["text"] = session.RestoreText(txt)
				}
			case "thinking":
				if th, ok := b["thinking"].(string); ok {
					b["thinking"] = session.RestoreText(th)
				}
			case "tool_use":
				if inp, ok := b["input"]; ok {
					b["input"] = restoreAnyStringLeaves(inp, session)
				}
			}
		}
	}
	return marshalJSONNoEscape(respObj)
}

func (g *Gateway) streamAndRestoreAnthropicSSE(w http.ResponseWriter, body io.Reader, session *RedactionSession) {
	flusher, canFlush := w.(http.Flusher)
	reverse := session.MappingCopy()
	restorers := make(map[string]*StreamRestorer)
	getRestorer := func(key string) *StreamRestorer {
		if sr, ok := restorers[key]; ok {
			return sr
		}
		sr := NewStreamRestorer(reverse)
		restorers[key] = sr
		return sr
	}

	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			fmt.Fprintf(w, "%s\n", line)
			if line == "" && canFlush {
				flusher.Flush()
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var evt map[string]any
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			fmt.Fprintf(w, "%s\n", line)
			continue
		}
		idx := 0
		if f, ok := evt["index"].(float64); ok {
			idx = int(f)
		}
		evtType, _ := evt["type"].(string)
		switch evtType {
		case "content_block_delta":
			if delta, ok := evt["delta"].(map[string]any); ok {
				switch delta["type"] {
				case "text_delta":
					if txt, ok := delta["text"].(string); ok {
						delta["text"] = getRestorer(fmt.Sprintf("b%d:text", idx)).Write(txt)
					}
				case "thinking_delta":
					if txt, ok := delta["thinking"].(string); ok {
						delta["thinking"] = getRestorer(fmt.Sprintf("b%d:thinking", idx)).Write(txt)
					}
				case "input_json_delta":
					if pj, ok := delta["partial_json"].(string); ok {
						delta["partial_json"] = getRestorer(fmt.Sprintf("b%d:json", idx)).Write(pj)
					}
				}
			}
		case "content_block_stop":
			for _, kind := range []struct {
				suffix    string
				deltaType string
				field     string
			}{
				{":text", "text_delta", "text"},
				{":thinking", "thinking_delta", "thinking"},
				{":json", "input_json_delta", "partial_json"},
			} {
				k := fmt.Sprintf("b%d%s", idx, kind.suffix)
				if sr, ok := restorers[k]; ok {
					if tail := sr.Flush(); tail != "" {
						flushEvt := map[string]any{
							"type":  "content_block_delta",
							"index": idx,
							"delta": map[string]any{"type": kind.deltaType, kind.field: tail},
						}
						if fb, err := marshalJSONNoEscape(flushEvt); err == nil {
							fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", string(fb))
						}
					}
				}
			}
		}
		if outBytes, err := marshalJSONNoEscape(evt); err == nil {
			fmt.Fprintf(w, "data: %s\n", string(outBytes))
		} else {
			fmt.Fprintf(w, "%s\n", line)
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func (g *Gateway) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	var bodyMap map[string]any
	if err := json.Unmarshal(rawBody, &bodyMap); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	session := NewRedactionSession()
	g.redactAnthropicMessages(bodyMap, session)
	outPayload, err := json.Marshal(bodyMap)
	if err != nil {
		http.Error(w, "failed to serialize redacted request", http.StatusInternalServerError)
		return
	}

	upURL := g.resolveAnthropicBaseURL() + "/v1/messages"
	if r.URL.RawQuery != "" {
		upURL += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upURL, bytes.NewReader(outPayload))
	if err != nil {
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if v := r.Header.Get("anthropic-version"); v != "" {
		upReq.Header.Set("anthropic-version", v)
	} else {
		upReq.Header.Set("anthropic-version", "2023-06-01")
	}
	if b := r.Header.Get("anthropic-beta"); b != "" {
		upReq.Header.Set("anthropic-beta", b)
	}
	if apiKey := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); apiKey != "" {
		upReq.Header.Set("x-api-key", apiKey)
	} else if xk := r.Header.Get("x-api-key"); xk != "" {
		upReq.Header.Set("x-api-key", xk)
	} else if auth := r.Header.Get("Authorization"); auth != "" {
		upReq.Header.Set("Authorization", auth)
	}

	upResp, err := g.upstreamHTTP.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream error (anthropic): %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
		w.Header().Set("Content-Type", upResp.Header.Get("Content-Type"))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(errBody)
		return
	}

	isStream, _ := bodyMap["stream"].(bool)
	if isStream || strings.Contains(upResp.Header.Get("Content-Type"), "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		g.streamAndRestoreAnthropicSSE(w, upResp.Body, session)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	restoredBytes, err := restoreAnthropicJSON(respBytes, session)
	if err != nil {
		restoredBytes = respBytes
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(restoredBytes)
}

func (g *Gateway) redactGeminiContents(bodyMap map[string]any, session *RedactionSession) {
	contents, ok := bodyMap["contents"].([]any)
	if !ok {
		return
	}
	for _, cRaw := range contents {
		c, ok := cRaw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := c["role"].(string)
		if role != "" && role != "user" && role != "function" {
			continue
		}
		parts, ok := c["parts"].([]any)
		if !ok {
			continue
		}
		for _, pRaw := range parts {
			p, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := p["text"].(string); ok {
				spans := g.DetectSpans("user", txt, nil, nil)
				redacted, _ := session.ApplySpans(txt, spans)
				p["text"] = redacted
			}
			if fr, ok := p["functionResponse"].(map[string]any); ok {
				if respVal, ok := fr["response"]; ok {
					fr["response"] = g.redactAnyStringLeaves(respVal, session)
				}
			}
		}
	}
}

func restoreGeminiObject(obj map[string]any, session *RedactionSession, getRestorer func(string) *StreamRestorer) {
	cands, ok := obj["candidates"].([]any)
	if !ok {
		return
	}
	for cIdx, cRaw := range cands {
		c, ok := cRaw.(map[string]any)
		if !ok {
			continue
		}
		content, ok := c["content"].(map[string]any)
		if !ok {
			continue
		}
		parts, ok := content["parts"].([]any)
		if !ok {
			continue
		}
		for pIdx, pRaw := range parts {
			p, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := p["text"].(string); ok {
				if getRestorer != nil {
					p["text"] = getRestorer(fmt.Sprintf("c%d:p%d", cIdx, pIdx)).Write(txt)
				} else {
					p["text"] = session.RestoreText(txt)
				}
			}
			if fc, ok := p["functionCall"].(map[string]any); ok {
				if args, ok := fc["args"]; ok {
					fc["args"] = restoreAnyStringLeaves(args, session)
				}
			}
		}
	}
}

func (g *Gateway) streamAndRestoreGeminiSSE(w http.ResponseWriter, body io.Reader, session *RedactionSession) {
	flusher, canFlush := w.(http.Flusher)
	reverse := session.MappingCopy()
	restorers := make(map[string]*StreamRestorer)
	getRestorer := func(key string) *StreamRestorer {
		if sr, ok := restorers[key]; ok {
			return sr
		}
		sr := NewStreamRestorer(reverse)
		restorers[key] = sr
		return sr
	}

	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			fmt.Fprintf(w, "%s\n", line)
			if line == "" && canFlush {
				flusher.Flush()
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			fmt.Fprintf(w, "%s\n", line)
			continue
		}
		restoreGeminiObject(obj, session, getRestorer)
		if outBytes, err := marshalJSONNoEscape(obj); err == nil {
			fmt.Fprintf(w, "data: %s\n", string(outBytes))
		} else {
			fmt.Fprintf(w, "%s\n", line)
		}
		if canFlush {
			flusher.Flush()
		}
	}
	// Drain any trailing buffered characters before closing stream.
	for key, sr := range restorers {
		if tail := sr.Flush(); tail != "" {
			var cIdx, pIdx int
			_, _ = fmt.Sscanf(key, "c%d:p%d", &cIdx, &pIdx)
			flushObj := map[string]any{
				"candidates": []map[string]any{{
					"index":   cIdx,
					"content": map[string]any{"role": "model", "parts": []map[string]any{{"text": tail}}},
				}},
			}
			if fb, err := marshalJSONNoEscape(flushObj); err == nil {
				fmt.Fprintf(w, "data: %s\n\n", string(fb))
				if canFlush {
					flusher.Flush()
				}
			}
		}
	}
}

func (g *Gateway) handleGeminiNative(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	var bodyMap map[string]any
	if err := json.Unmarshal(rawBody, &bodyMap); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	session := NewRedactionSession()
	g.redactGeminiContents(bodyMap, session)
	outPayload, err := json.Marshal(bodyMap)
	if err != nil {
		http.Error(w, "failed to serialize redacted request", http.StatusInternalServerError)
		return
	}

	upURL := g.resolveGeminiBaseURL() + r.URL.Path
	if r.URL.RawQuery != "" {
		upURL += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upURL, bytes.NewReader(outPayload))
	if err != nil {
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if apiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); apiKey != "" {
		upReq.Header.Set("x-goog-api-key", apiKey)
	} else if gk := r.Header.Get("x-goog-api-key"); gk != "" {
		upReq.Header.Set("x-goog-api-key", gk)
	} else if auth := r.Header.Get("Authorization"); auth != "" {
		upReq.Header.Set("Authorization", auth)
	}

	upResp, err := g.upstreamHTTP.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream error (gemini): %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
		w.Header().Set("Content-Type", upResp.Header.Get("Content-Type"))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(errBody)
		return
	}

	ct := upResp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") || strings.Contains(r.URL.Path, ":streamGenerateContent") && strings.Contains(r.URL.RawQuery, "alt=sse") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		g.streamAndRestoreGeminiSSE(w, upResp.Body, session)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 16<<20))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(respBytes, &obj); err == nil {
		restoreGeminiObject(obj, session, nil)
		if rb, err := marshalJSONNoEscape(obj); err == nil {
			respBytes = rb
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || g.demoPath == "" {
			http.NotFound(w, r)
			return
		}
		if info, err := os.Stat(g.demoPath); err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, g.demoPath)
	})
	mux.HandleFunc("/v1/chat/completions", g.handleChatCompletions)
	mux.HandleFunc("/v1/responses", g.handleResponses)
	mux.HandleFunc("/v1/messages", g.handleAnthropicMessages)
	mux.HandleFunc("/v1beta/", g.handleGeminiNative)
	mux.HandleFunc("/v1/redact", g.handleRedact)
	mux.HandleFunc("/v1/restore", g.handleRestore)
	mux.HandleFunc("/healthz", g.handleHealthz)
	return withCORS(mux)
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func loadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = ":8080"
	}
	if cfg.Server.ReadTimeoutSec <= 0 {
		cfg.Server.ReadTimeoutSec = 60
	}
	if cfg.Server.WriteTimeoutSec <= 0 {
		cfg.Server.WriteTimeoutSec = 300
	}
	return cfg, nil
}

func main() {
	cfgPath := flag.String("config", "config.yaml", "Path to YAML configuration file")
	demoPath := flag.String("demo", "../demo/index.html", "Path to demo HTML file served at /")
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config %q: %v", *cfgPath, err)
	}
	gw := NewGateway(cfg)
	gw.demoPath = *demoPath

	srv := &http.Server{
		Addr:         cfg.Server.Listen,
		Handler:      gw.Handler(),
		ReadTimeout:  time.Duration(cfg.Server.ReadTimeoutSec) * time.Second,
		WriteTimeout: time.Duration(cfg.Server.WriteTimeoutSec) * time.Second,
	}
	log.Printf("pii-gateway listening on %s (local_llm=%s, upstreams=%d)", cfg.Server.Listen, gw.cfg.LocalLLM.BaseURL, len(cfg.Upstreams))
	log.Fatal(srv.ListenAndServe())
}
