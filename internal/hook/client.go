package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// Client talks to `agentgate serve`.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:7777
	HTTP    *http.Client
}

type ingestResponse struct {
	Verdict event.Verdict `json:"verdict"`
}

// Submit posts ev and returns the server's verdict. Any failure, including a
// non-200 status, is an error so the caller falls back.
func (c *Client) Submit(ctx context.Context, ev event.Event) (event.Verdict, error) {
	body, err := json.Marshal(ev)
	if err != nil {
		return event.Verdict{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/v1/events", bytes.NewReader(body))
	if err != nil {
		return event.Verdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return event.Verdict{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return event.Verdict{}, fmt.Errorf("server returned %s", resp.Status)
	}
	var out ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return event.Verdict{}, fmt.Errorf("decode server response: %w", err)
	}
	return out.Verdict, nil
}
