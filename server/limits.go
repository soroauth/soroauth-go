package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// newHTTPServer applies every connection-level bound to one listener. main
// uses it for both listeners and the hostile-client tests serve through it, so
// what is tested is what runs.
func newHTTPServer(cfg config, addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
}

// readBody reads a request body under the size and time bounds. status is the
// response code to use when err is not nil.
//
// A body whose declared length is over the cap is refused without reading any
// of it. A body of undeclared length is cut off at the cap. The upload as a
// whole has BodyReadTimeout to arrive, which bounds how long a slow client can
// hold one of the concurrency slots.
func (s *server) readBody(w http.ResponseWriter, r *http.Request) (body []byte, status int, err error) {
	tooLarge := fmt.Errorf("request body exceeds the %d-byte limit", s.cfg.MaxBodyBytes)
	if r.ContentLength > s.cfg.MaxBodyBytes {
		s.metrics.recordLimitRejection(limitBody)
		// Do not wait for what the client has yet to send.
		w.Header().Set("Connection", "close")
		return nil, http.StatusRequestEntityTooLarge, tooLarge
	}

	// A ResponseWriter with no connection behind it (a recorder) does not
	// support deadlines; there is no slow client to bound there either.
	control := http.NewResponseController(w)
	deadlineSet := false
	if s.cfg.BodyReadTimeout > 0 {
		deadlineSet = control.SetReadDeadline(time.Now().Add(s.cfg.BodyReadTimeout)) == nil
	}

	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	if err != nil {
		var maxBytes *http.MaxBytesError
		if errors.As(err, &maxBytes) {
			s.metrics.recordLimitRejection(limitBody)
			return nil, http.StatusRequestEntityTooLarge, tooLarge
		}
		var netErr net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			w.Header().Set("Connection", "close")
			return nil, http.StatusRequestTimeout, errors.New("request body was not received in time")
		}
		return nil, http.StatusBadRequest, fmt.Errorf("reading request body: %w", err)
	}
	if deadlineSet {
		_ = control.SetReadDeadline(time.Time{})
	}
	return body, http.StatusOK, nil
}
