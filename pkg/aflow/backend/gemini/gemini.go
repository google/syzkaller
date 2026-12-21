// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package gemini implements an AI backend interfacing with the Gemini API.
package gemini

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/log"
	"google.golang.org/genai"
)

type Provider struct {
	mu              sync.Mutex
	clients         []*genai.Client
	nextClient      atomic.Uint64
	models          map[string]*modelInfo
	modelPathPrefix string
	modelOverride   string
	noSafetyFilters bool
	err             error
}

type modelInfo struct {
	Thinking         bool
	MinThinkingLevel backend.ThinkingLevel
	InputTokenLimit  int
	OutputTokenLimit int
}

type Config struct {
	ModelOverride   string
	NoSafetyFilters bool
	// APIKeys are Gemini API keys.
	// Each workflow run sticks to a single key (to benefit from per-project implicit caching),
	// and the keys are distributed across runs in a round-robin manner.
	// Note that the keys only help with rate limits if they belong to different projects.
	APIKeys []string
	// VertexProject, if set, makes the provider use Vertex AI instead of Gemini API.
	VertexProject  string
	VertexLocation string
}

// ParseAPIKeys splits a newline-separated list of API keys.
func ParseAPIKeys(keys string) []string {
	var ret []string
	for key := range strings.Lines(keys) {
		if key = strings.TrimSpace(key); key != "" {
			ret = append(ret, key)
		}
	}
	return ret
}

func NewProvider(ctx context.Context, cfg Config) (*Provider, error) {
	p := &Provider{
		modelOverride: cfg.ModelOverride,
	}
	if err := p.init(ctx, cfg); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Provider) init(ctx context.Context, cfg Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.clients) != 0 || p.err != nil {
		return p.err
	}

	p.noSafetyFilters = cfg.NoSafetyFilters

	p.models = map[string]*modelInfo{
		"gemini-3.8-flash": {
			Thinking: true,
			// Gemini 3.8 Flash does not support MINIMAL thinking.
			MinThinkingLevel: backend.ThinkingLevelLow,
			InputTokenLimit:  1048576,
			OutputTokenLimit: 65536,
		},
		"gemini-3.7-flash": {
			Thinking: true,
			// Gemini 3.7 Flash does not support MINIMAL thinking.
			MinThinkingLevel: backend.ThinkingLevelLow,
			InputTokenLimit:  1048576,
			OutputTokenLimit: 65536,
		},
		"gemini-4-hydrogen": {
			Thinking: true,
			// Gemini 4 Hydrogen does not support MINIMAL thinking.
			MinThinkingLevel: backend.ThinkingLevelLow,
			InputTokenLimit:  1048576,
			OutputTokenLimit: 65536,
		},
		"gemini-4-carbon": {
			Thinking: true,
			// Gemini 4 Carbon does not support MINIMAL thinking.
			MinThinkingLevel: backend.ThinkingLevelLow,
			InputTokenLimit:  1048576,
			OutputTokenLimit: 65536,
		},
		"gemini-4-argon": {
			Thinking: true,
			// Gemini 4 Argon does not support MINIMAL thinking.
			MinThinkingLevel: backend.ThinkingLevelLow,
			InputTokenLimit:  1048576,
			OutputTokenLimit: 65536,
		},
	}
	// Gemini API expects model names prefixed with "models/" (e.g. "models/gemini-1.5-pro"),
	// while Vertex AI expects bare model names.
	p.modelPathPrefix = "models/"
	var clientConfigs []*genai.ClientConfig
	switch {
	case cfg.VertexProject != "" && len(cfg.APIKeys) != 0:
		return fmt.Errorf("APIKeys and VertexProject are mutually exclusive")
	case cfg.VertexProject != "":
		p.modelPathPrefix = ""
		clientConfigs = append(clientConfigs, &genai.ClientConfig{
			Backend:  genai.BackendVertexAI,
			Project:  cfg.VertexProject,
			Location: cfg.VertexLocation,
		})
	case len(cfg.APIKeys) != 0:
		for _, key := range cfg.APIKeys {
			clientConfigs = append(clientConfigs, &genai.ClientConfig{APIKey: key})
		}
	default:
		// Let genai take the configuration from the environment variables.
		clientConfigs = append(clientConfigs, nil)
	}
	for _, clientConfig := range clientConfigs {
		client, err := genai.NewClient(ctx, clientConfig)
		if err != nil {
			p.err = err
			return err
		}
		p.clients = append(p.clients, client)
	}
	// Start from a random key, so that short-lived providers don't all use the first key.
	p.nextClient.Store(rand.Uint64())
	return nil
}

func (p *Provider) Client(ctx context.Context) (backend.Client, error) {
	idx := p.nextClient.Add(1) % uint64(len(p.clients))
	return &client{p: p, client: p.clients[idx]}, nil
}

func (p *Provider) Models(ctx context.Context) ([]string, error) {
	return slices.Sorted(maps.Keys(p.models)), nil
}

func (p *Provider) ResolveModels(category backend.ModelCategory) []string {
	if p.modelOverride != "" {
		return []string{p.modelOverride}
	}
	switch category {
	case backend.DeepReasoningModel:
		return []string{"gemini-4-carbon", "gemini-4-argon"}
	case backend.CoreModel:
		return []string{"gemini-4-hydrogen", "gemini-3.8-flash"}
	case backend.LightweightModel:
		return []string{"gemini-3.8-flash", "gemini-3.7-flash"}
	default:
		return nil
	}
}

func (p *Provider) Close() error {
	return nil
}

type client struct {
	p      *Provider
	client *genai.Client
}

func (c *client) GenerateContent(ctx context.Context, model string, cfg *backend.GenerateConfig,
	history []*backend.Message) (*backend.GenerateResponse, error) {
	info := c.p.models[model]
	if info == nil {
		return nil, fmt.Errorf("model %q does not exist (models: %v)", model, slices.Sorted(maps.Keys(c.p.models)))
	}

	genaiCfg := &genai.GenerateContentConfig{}
	if cfg != nil {
		if cfg.SystemInstruction != nil {
			genaiCfg.SystemInstruction = toGenaiContent(cfg.SystemInstruction)
		}
		if len(cfg.Tools) > 0 {
			for _, t := range cfg.Tools {
				genaiTool := &genai.Tool{}
				for _, fd := range t.FunctionDeclarations {
					genaiTool.FunctionDeclarations = append(genaiTool.FunctionDeclarations, &genai.FunctionDeclaration{
						Name:                 fd.Name,
						Description:          fd.Description,
						ParametersJsonSchema: fd.ParametersJSONSchema,
						ResponseJsonSchema:   fd.ResponseJSONSchema,
					})
				}
				genaiCfg.Tools = append(genaiCfg.Tools, genaiTool)
			}
		}
		thinkingLevel := max(cfg.ThinkingLevel, info.MinThinkingLevel)
		if info.Thinking {
			// Always set the level explicitly: a thinking model that gets no ThinkingConfig
			// uses its default level, which is far from the minimal one.
			genaiCfg.ThinkingConfig = &genai.ThinkingConfig{}
			genaiCfg.ThinkingConfig.IncludeThoughts = cfg.IncludeThoughts
			switch thinkingLevel {
			case backend.ThinkingLevelMinimal:
				genaiCfg.ThinkingConfig.ThinkingLevel = genai.ThinkingLevelMinimal
			case backend.ThinkingLevelLow:
				genaiCfg.ThinkingConfig.ThinkingLevel = genai.ThinkingLevelLow
			case backend.ThinkingLevelMedium:
				genaiCfg.ThinkingConfig.ThinkingLevel = genai.ThinkingLevelMedium
			case backend.ThinkingLevelHigh:
				genaiCfg.ThinkingConfig.ThinkingLevel = genai.ThinkingLevelHigh
			default:
				return nil, fmt.Errorf("unexpected thinking level %v", thinkingLevel)
			}
		}
	}

	if c.p.noSafetyFilters {
		genaiCfg.SafetySettings = noSafetySettings
	}

	var req []*genai.Content
	for _, msg := range history {
		req = append(req, toGenaiContent(msg))
	}

	// Sometimes LLM requests just hang dead for tens of minutes,
	// abort them after 10 minutes and retry. We don't stream reply tokens,
	// so some large requests can take several minutes.
	timedCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	resp, err := c.client.Models.GenerateContent(timedCtx, c.p.modelPathPrefix+model, req, genaiCfg)
	if err != nil {
		if timedCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			// The internal 10-minute timeout expired, but the parent context is still alive.
			// This means the LLM request hung, or the model needs more time than that to reply.
			// The caller retries such requests with less thinking.
			return nil, &backend.TimeoutError{Err: err}
		}
		return nil, parseLLMError(err, model)
	}

	if err := parseLLMResp(resp); err != nil {
		return nil, err
	}

	return fromGenaiResponse(resp), nil
}

var rePleaseRetry = regexp.MustCompile(`Please retry in (\d+)[.s]`)

func parseLLMError(err error, model string) error {
	var apiErr genai.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	// 499 has server-dependent meaning, but for genapi we observed these
	// when a request was cancelled on some internal error.
	if apiErr.Code == 503 || apiErr.Code == 502 || apiErr.Code == 504 || apiErr.Code == 499 {
		return &backend.RetryError{Delay: time.Second, IsExponential: true, Err: err}
	}
	if apiErr.Code == 429 && strings.Contains(apiErr.Message, "Quota exceeded for metric") {
		if match := rePleaseRetry.FindStringSubmatch(apiErr.Message); match != nil {
			sec, _ := strconv.Atoi(match[1])
			return &backend.RetryError{Delay: time.Duration(sec+1) * time.Second, Err: err}
		}
		if strings.Contains(apiErr.Message, "generate_requests_per_model_per_day") {
			// We can't return modelQuotaError here directly, so we just return a generic error.
			// In aflow, we can check for this specific error string if needed.
			return fmt.Errorf("model %q is over daily quota: %w", model, err)
		}
		return &backend.RetryError{Delay: time.Second, IsExponential: true, Err: err}
	}
	if apiErr.Code == 429 && strings.Contains(apiErr.Message, "You exceeded your current quota") {
		// Unclear what this is, the error does not contain details
		// (see the test for exact error message). But presumably this is some per-minute quota.
		return &backend.RetryError{Delay: time.Minute, Err: err}
	}
	if apiErr.Code == 429 && (strings.Contains(apiErr.Message, "Resource exhausted. Please try again later.") ||
		strings.Contains(apiErr.Message, "Resource has been exhausted") ||
		strings.Contains(apiErr.Message, "TPM quota exhausted")) {
		// Vertex AI specific rate limit error (e.g. RPM/TPM exhausted).
		return &backend.RetryError{Delay: 30 * time.Second, IsExponential: true, Err: err}
	}
	if apiErr.Code == 400 && strings.Contains(apiErr.Message, "The input token count exceeds the maximum") {
		return &backend.InputTokenOverflowError{Err: err}
	}
	if apiErr.Code == 500 {
		// Let's assume ISE is just something temporal on the server side.
		return &backend.RetryError{Delay: time.Second, IsExponential: true, Err: err}
	}
	return err
}

func parseLLMResp(resp *genai.GenerateContentResponse) error {
	if len(resp.Candidates) == 0 || resp.Candidates[0] == nil {
		if resp.PromptFeedback != nil {
			reason := resp.PromptFeedback.BlockReasonMessage
			if reason == "" {
				reason = string(resp.PromptFeedback.BlockReason)
			}
			return &backend.BlockedError{Err: fmt.Errorf("request blocked: %v", reason)}
		}
		return fmt.Errorf("empty model response")
	}
	candidate := resp.Candidates[0]
	if candidate.FinishReason == genai.FinishReasonMaxTokens {
		return &backend.OutputTokenOverflowError{Err: errors.New(string(candidate.FinishReason))}
	}
	hasOutput := candidate.Content != nil && slices.ContainsFunc(candidate.Content.Parts, func(p *genai.Part) bool {
		return p != nil && !p.Thought
	})
	if !hasOutput {
		if candidate.FinishReason == genai.FinishReasonMalformedFunctionCall ||
			candidate.FinishReason == genai.FinishReasonStop ||
			candidate.FinishReason == genai.FinishReasonRecitation {
			// Let's consider this as a temp error, and that the next time it won't
			// generate the same buggy output. In either case we have maxLLMRetryIters.
			return &backend.RetryError{Delay: 0, IsExponential: false, Err: errors.New(string(candidate.FinishReason))}
		}
		err := errors.New(string(candidate.FinishReason))
		if candidate.FinishMessage != "" {
			err = fmt.Errorf("%v (%v)", candidate.FinishMessage, candidate.FinishReason)
		}
		// Only wrap safety and guardrail block reasons in BlockedError, rather than
		// other failure reasons like UNEXPECTED_TOOL_CALL or FINISH_REASON_UNSPECIFIED.
		switch candidate.FinishReason {
		case genai.FinishReasonSafety,
			genai.FinishReasonProhibitedContent,
			genai.FinishReasonBlocklist,
			genai.FinishReasonSPII,
			genai.FinishReasonOther:
			return &backend.BlockedError{Err: err}
		}
		return err
	}
	// We don't expect to receive these fields now.
	// Note: CitationMetadata may be present sometimes, but we don't have uses for it.
	if candidate.GroundingMetadata != nil || candidate.LogprobsResult != nil {
		return fmt.Errorf("unexpected reply fields (%+v)", *candidate)
	}
	for _, part := range candidate.Content.Parts {
		if part == nil {
			return fmt.Errorf("unexpected nil reply part")
		}
		if part.VideoMetadata != nil || part.InlineData != nil ||
			part.FileData != nil || part.FunctionResponse != nil ||
			part.CodeExecutionResult != nil || part.ExecutableCode != nil {
			return fmt.Errorf("unexpected reply part (%+v)", *part)
		}
	}
	return nil
}

const skipThoughtSignatureValidator = "skip_thought_signature_validator"

func toGenaiContent(msg *backend.Message) *genai.Content {
	c := &genai.Content{
		Role: string(msg.Role),
	}
	for _, p := range msg.Parts {
		if p.FunctionCall != nil {
			sig := p.ThoughtSignature
			if len(sig) == 0 {
				sig = []byte(skipThoughtSignatureValidator)
			}
			c.Parts = append(c.Parts, &genai.Part{
				FunctionCall: &genai.FunctionCall{
					ID:   p.FunctionCall.ID,
					Name: p.FunctionCall.Name,
					Args: p.FunctionCall.Args,
				},
				ThoughtSignature: sig,
			})
		} else if p.FunctionResponse != nil {
			c.Parts = append(c.Parts, &genai.Part{
				FunctionResponse: &genai.FunctionResponse{
					ID:       p.FunctionResponse.ID,
					Name:     p.FunctionResponse.Name,
					Response: p.FunctionResponse.Response,
				},
			})
		} else {
			if p.Text == "" && !p.Thought && len(p.ThoughtSignature) == 0 {
				log.Logf(2, "aflow/gemini: skipping empty text part without thought metadata")
				continue
			}
			text := p.Text
			if text == "" {
				log.Logf(2, "aflow/gemini: replacing empty text part with fallback to initialize proto oneof field")
				text = "<no text generated>"
			}
			c.Parts = append(c.Parts, &genai.Part{
				Text:             text,
				Thought:          p.Thought,
				ThoughtSignature: p.ThoughtSignature,
			})
		}
	}
	return c
}

func fromGenaiResponse(resp *genai.GenerateContentResponse) *backend.GenerateResponse {
	res := &backend.GenerateResponse{}
	if resp.UsageMetadata != nil {
		res.UsageMetadata = &backend.UsageMetadata{
			// We add ToolUsePromptTokenCount just in case, but Gemini does not use/set it.
			InputTokens:          int(resp.UsageMetadata.PromptTokenCount) + int(resp.UsageMetadata.ToolUsePromptTokenCount),
			OutputTokens:         int(resp.UsageMetadata.CandidatesTokenCount),
			OutputThoughtsTokens: int(resp.UsageMetadata.ThoughtsTokenCount),
		}
	}
	if len(resp.Candidates) > 0 && resp.Candidates[0].Content != nil {
		for _, p := range resp.Candidates[0].Content.Parts {
			if p.FunctionCall != nil {
				res.Parts = append(res.Parts, backend.Part{
					FunctionCall: &backend.FunctionCall{
						ID:   p.FunctionCall.ID,
						Name: p.FunctionCall.Name,
						Args: p.FunctionCall.Args,
					},
					ThoughtSignature: p.ThoughtSignature,
				})
			} else {
				res.Parts = append(res.Parts, backend.Part{
					Text:             p.Text,
					Thought:          p.Thought,
					ThoughtSignature: p.ThoughtSignature,
				})
			}
		}
	}
	return res
}

var noSafetySettings = []*genai.SafetySetting{
	{Category: genai.HarmCategoryDangerousContent, Threshold: genai.HarmBlockThresholdBlockNone},
}
