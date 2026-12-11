package selfupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const SocketPath = "/run/gonetik-updater.sock"

type Settings struct {
	Kind       string `json:"kind"`
	URL        string `json:"url"`
	Token      string `json:"token,omitempty"`
	ClearToken bool   `json:"clear_token,omitempty"`
	Revision   int64  `json:"revision"`
}

type Preview struct {
	ID        string    `json:"id"`
	Installed string    `json:"installed"`
	Candidate Candidate `json:"candidate"`
}

type Status struct {
	Configured bool       `json:"configured"`
	Kind       string     `json:"kind"`
	URL        string     `json:"url"`
	HasToken   bool       `json:"has_token"`
	Revision   int64      `json:"revision"`
	Busy       bool       `json:"busy"`
	Phase      string     `json:"phase"`
	Error      string     `json:"error,omitempty"`
	Preview    *Preview   `json:"preview,omitempty"`
	Operation  *Operation `json:"operation,omitempty"`
}

// LocalCall can reach only the fixed root-owned Unix socket. It cannot execute
// a shell or select a service, file destination or verification key.
func LocalCall(ctx context.Context, method, endpoint string, input any) (Status, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", SocketPath)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return Status{}, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://updater"+endpoint, body)
	if err != nil {
		return Status{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return Status{}, errors.New("local updater is unavailable; an administrator must enable it on the host")
	}
	defer response.Body.Close()
	var result Status
	if err = json.NewDecoder(io.LimitReader(response.Body, 128<<10)).Decode(&result); err != nil {
		return Status{}, errors.New("local updater returned an invalid response")
	}
	if response.StatusCode >= 400 {
		if result.Error != "" {
			return result, errors.New(result.Error)
		}
		return result, fmt.Errorf("local updater returned status %d", response.StatusCode)
	}
	return result, nil
}
