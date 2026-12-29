package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

// ErrUnauthorized means the center explicitly revoked the node credential.
var ErrUnauthorized = errors.New("center authorization invalid")

// HTTPError represents a non-2xx HTTP response from the center server.
type HTTPError struct {
	Status int
	Code   string
	Msg    string
}

func (e *HTTPError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("center HTTP %d: %s", e.Status, e.Msg)
	}
	return fmt.Sprintf("center HTTP %d", e.Status)
}

// A proxy or an authentication gateway can also return 401.
func (e *HTTPError) Is(target error) bool {
	return target == ErrUnauthorized && e.Status == http.StatusUnauthorized && e.Code == "auth_invalid"
}

// Client sends protocol v2 JSON requests to the center server without proxies or redirects.
type Client struct {
	Origin     string
	HTTPClient *http.Client
}

// NewClient constructs a Client validated against HTTPS (or loopback HTTP in test mode).
func NewClient(origin string, allowLoopbackHTTP bool) (*Client, error) {
	clean, err := ValidateOrigin(origin, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy: nil,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{Origin: clean, HTTPClient: hc}, nil
}

// Join calls POST /api/agent/join.
func (c *Client) Join(ctx context.Context, req model.JoinRequest) (model.JoinResponse, error) {
	var resp model.JoinResponse
	if err := c.post(ctx, "/api/agent/join", "", req, &resp); err != nil {
		return model.JoinResponse{}, err
	}
	if resp.Protocol != model.ProtocolVersion || resp.NodeID == "" || resp.NodeToken == "" {
		return model.JoinResponse{}, errors.New("invalid join response from center")
	}
	return resp, nil
}

// Sync calls POST /api/agent/sync with Bearer authentication.
func (c *Client) Sync(ctx context.Context, token string, req model.SyncRequest) (model.SyncResponse, error) {
	var resp model.SyncResponse
	if err := c.post(ctx, "/api/agent/sync", token, req, &resp); err != nil {
		return model.SyncResponse{}, err
	}
	if resp.Protocol != model.ProtocolVersion || resp.NodeID != req.NodeID {
		return model.SyncResponse{}, errors.New("invalid sync response from center")
	}
	return resp, nil
}

func (c *Client) post(ctx context.Context, path, token string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if len(body) > paths.DefaultMaxBody {
		return errors.New("request payload exceeds 2 MiB limit")
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Origin+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(paths.DefaultMaxBody)+1))
	if err != nil {
		return err
	}
	if len(raw) > paths.DefaultMaxBody {
		return errors.New("center response exceeds 2 MiB limit")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &HTTPError{Status: resp.StatusCode, Msg: "unexpected redirect from center"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(raw, &errBody) != nil {
			errBody.Code = ""
		}
		msg := errBody.Error
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return &HTTPError{Status: resp.StatusCode, Code: errBody.Code, Msg: msg}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode center response: %w", err)
	}
	return nil
}
