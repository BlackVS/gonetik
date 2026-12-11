package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// heartbeatInterval keeps idle SSE connections alive through proxies and
// lets the server notice dead clients; comments are ignored by EventSource.
const heartbeatInterval = 20 * time.Second

// events streams engine events (runs, campaigns, change plans, device
// status, snapshots) as Server-Sent Events. Fire-and-forget with no replay:
// events carry ids for reference but Last-Event-ID is ignored — consumers
// treat each event as "refetch the truth", and a `lagged` event (subscriber
// buffer overflow) means refetch everything of interest. Browsers
// authenticate via the session cookie (EventSource cannot set headers);
// programmatic clients use the bearer token as anywhere else.
func (s *Server) eventStream(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil || s.Engine.Events == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "event stream not available")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		s.writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no") // reverse proxies: do not buffer
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	sub := s.Engine.Events.Subscribe(r.Context())
	heartbeat := time.NewTicker(heartbeatInterval)
	defer heartbeat.Stop()
	var id uint64
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			fl.Flush()
		case ev, open := <-sub:
			if !open {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			id++
			fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", strconv.FormatUint(id, 10), ev.Type, data)
			fl.Flush()
		}
	}
}
