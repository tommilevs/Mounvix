package ai

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	maxSelectionFrameBytes = 256 << 10
	maxSelectionFrameSide  = 256
)

// SelectFrame asks the configured vision model to choose one of two supplied real JPEG frames.
func (c *Client) SelectFrame(ctx context.Context, candidates [][]byte) (int, error) {
	if c == nil || c.BaseURL == "" || c.Model == "" {
		return 0, errors.New("AI backend not configured")
	}
	if len(candidates) != 2 {
		return 0, errors.New("exactly two candidate frames required")
	}
	images := make([]string, len(candidates))
	for i, frame := range candidates {
		if len(frame) == 0 || len(frame) > maxSelectionFrameBytes {
			return 0, fmt.Errorf("candidate %d size out of range", i)
		}
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(frame))
		if err != nil {
			return 0, fmt.Errorf("candidate %d is not JPEG", i)
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxSelectionFrameSide || cfg.Height > maxSelectionFrameSide {
			return 0, fmt.Errorf("candidate %d dimensions out of range", i)
		}
		if _, err := jpeg.Decode(bytes.NewReader(frame)); err != nil {
			return 0, fmt.Errorf("candidate %d is incomplete JPEG", i)
		}
		images[i] = "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(frame)
	}

	prompt := `Choose the clearer, more representative frame from this video. The images are candidates 0 and 1. Return only a JSON object with one integer field: {"index":0} or {"index":1}. Do not describe the images or return any other text.`
	request := chatRequest{
		Model: c.Model,
		Messages: []message{{Role: "user", Content: []content{
			{Type: "text", Text: prompt},
			{Type: "image_url", ImageURL: &imageURL{URL: images[0]}},
			{Type: "image_url", ImageURL: &imageURL{URL: images[1]}},
		}}},
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return 0, fmt.Errorf("marshal AI selection: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	httpc := c.HTTP
	if httpc == nil {
		httpc = &http.Client{Timeout: 90 * time.Second}
	}
	// Never replay the JPEG request body or bearer credential to a redirect target.
	boundedClient := *httpc
	boundedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := strings.TrimRight(c.BaseURL, "/")
	if !strings.HasSuffix(base, "/v1") {
		base += "/v1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("create AI selection request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		req.Header.Set("Authorization", "Bearer "+c.Key)
	}
	resp, err := boundedClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("AI selection request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, fmt.Errorf("read AI selection response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return 0, fmt.Errorf("AI selection HTTP %d", resp.StatusCode)
	}
	var parsed chatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, errors.New("invalid AI selection response")
	}
	if len(parsed.Choices) != 1 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return 0, errors.New("AI selection returned no choice")
	}
	answer := strings.TrimSpace(parsed.Choices[0].Message.Content)
	decoder := json.NewDecoder(strings.NewReader(answer))
	decoder.DisallowUnknownFields()
	var choice struct {
		Index *int `json:"index"`
	}
	if err := decoder.Decode(&choice); err != nil || choice.Index == nil {
		return 0, errors.New("AI selection must be a strict JSON candidate index")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return 0, errors.New("AI selection contains trailing content")
	}
	if *choice.Index < 0 || *choice.Index >= len(candidates) {
		return 0, errors.New("AI selection index out of range")
	}
	return *choice.Index, nil
}
