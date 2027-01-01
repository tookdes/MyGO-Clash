package corehost

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/log"
)

// Adapt only the upgrade handshake; the controller still owns the connection.
type logUpgrade struct {
	mhttp.ResponseWriter
	*mhttp.ResponseController
}

func (w logUpgrade) Header() http.Header { return http.Header(w.ResponseWriter.Header()) }

// Unlike mihomo's /logs, stop even if no more events reach the requested level.
func streamLogs(w mhttp.ResponseWriter, r *mhttp.Request) {
	q := r.URL.Query()
	name := q.Get("level")
	if name == "" {
		name = "info"
	}
	level, ok := log.LogLevelMapping[name]
	if !ok {
		writeJSON(w, http.StatusBadRequest, route.ErrBadRequest)
		return
	}
	ctx := r.Context()
	rc := mhttp.NewResponseController(w)
	var ws *websocket.Conn
	if r.Header.Get("Upgrade") == "websocket" {
		req := &http.Request{Method: r.Method, Host: r.Host, Header: http.Header(r.Header), Proto: r.Proto, ProtoMajor: r.ProtoMajor, ProtoMinor: r.ProtoMinor}
		// The dashboard's CORS middleware has already matched configured origins.
		allow := w.Header().Get("Access-Control-Allow-Origin")
		var err error
		ws, err = websocket.Accept(logUpgrade{w, rc}, req, &websocket.AcceptOptions{
			InsecureSkipVerify: allow == "*" || (allow != "" && allow == r.Header.Get("Origin")),
		})
		if err != nil {
			return
		}
		defer ws.CloseNow()
	}

	// Observable emits under its lock. Keep draining until UnSubscribe closes
	// sub, even while a slow reader stalls or teardown waits for that lock.
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	events := make(chan log.Event, 256)
	go func() {
		defer close(events)
		for e := range sub {
			if e.LogLevel >= level {
				select {
				case events <- e:
				default:
				}
			}
		}
	}()
	if ws != nil {
		ctx = ws.CloseRead(ctx)
	} else {
		w.Header().Set("Content-Type", "application/json")
		if rc.Flush() != nil {
			return
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-events:
			if !ok {
				return
			}
			var line any = route.Log{Type: e.Type(), Payload: e.Payload}
			if q.Get("format") == "structured" {
				kind := e.Type()
				if kind == "warning" {
					kind = "warn"
				}
				line = route.LogStructured{Time: time.Now().Format(time.TimeOnly), Level: kind, Message: e.Payload, Fields: []route.LogStructuredField{}}
			}
			data, err := json.Marshal(line)
			if err != nil {
				return
			}
			data = append(data, '\n')
			const timeout = 10 * time.Second
			if ws != nil {
				writeCtx, cancel := context.WithTimeout(ctx, timeout)
				err = ws.Write(writeCtx, websocket.MessageText, data)
				cancel()
				if err != nil {
					return
				}
			} else {
				_ = rc.SetWriteDeadline(time.Now().Add(timeout))
				if _, err := w.Write(data); err != nil || rc.Flush() != nil {
					return
				}
				_ = rc.SetWriteDeadline(time.Time{})
			}
		}
	}
}
