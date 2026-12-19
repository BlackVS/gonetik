package routeros

import (
	"context"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/deps/gotik-core/roscmd"
)

// Use a dedicated channel so the normal command logger never sees private
// paths. Issue only the fixed example.com A question against the selected URL.
func (s *session) FetchDoH(ctx context.Context, endpoint string) string {
	if s.client == nil || len(endpoint) > 768 || !strings.HasPrefix(endpoint, "https://") {
		return ""
	}
	quoted, err := roscmd.Quote(endpoint)
	if err != nil {
		return ""
	}
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	cmd := `:local u [/ip dns get use-doh-server]; :if ($u=` + quoted + `) do={:onerror e in={:local r [/tool fetch url=($u."` + sep + `dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE") http-header-field="Accept: application/dns-message" check-certificate=yes http-max-redirect-count=0 duration=8s output=user as-value]; :if ((($r->"status")="finished") && ([:len ($r->"data")]<=2048)) do={:put [:convert ($r->"data") to=hex]}} do={:if ([:find $e "failure: SSL: ssl: no trusted CA certificate found "]=0) do={:put "missing-ca"}}}`
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := s.client.DialSSH(ctx)
	if err != nil {
		return ""
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ch, err := conn.NewSession()
	if err != nil {
		return ""
	}
	defer ch.Close()
	out := &certificateBuffer{cancel: cancel}
	ch.Stdout, ch.Stderr = out, out
	if ch.Run(cmd) != nil || ctx.Err() != nil {
		return ""
	}
	return strings.TrimSpace(out.String())
}
