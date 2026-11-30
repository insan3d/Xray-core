package splithttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/signal/done"
)

type enteredWriter struct {
	http.ResponseWriter
	entered chan struct{}
}

func (w enteredWriter) Write(p []byte) (int, error) {
	close(w.entered)
	return w.ResponseWriter.Write(p)
}
func (w enteredWriter) Flush()                      { w.ResponseWriter.(http.Flusher).Flush() }
func (w enteredWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestCloseUnblocksFlowControlledStreamOnSharedHTTP2(t *testing.T) {
	opened := make(chan *httpServerConn, 1)
	entered := make(chan struct{})
	completed := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Peer", r.RemoteAddr)
		if r.URL.Path == "/echo" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			var b [1]byte
			for {
				if _, err := io.ReadFull(r.Body, b[:]); err != nil {
					return
				}
				if _, err := w.Write(b[:]); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		c := &httpServerConn{Instance: done.New(), Reader: r.Body, ResponseWriter: enteredWriter{w, entered}}
		opened <- c
		go func() { _, err := c.Write(make([]byte, 16<<20)); completed <- err }()
		select {
		case <-c.Wait():
		case <-r.Context().Done():
		}
		c.Close()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 8 * time.Second
	resp, err := client.Get(srv.URL + "/target")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatal("expected HTTP/2")
	}
	c := <-opened
	<-entered
	source, sink := io.Pipe()
	defer sink.Close()
	survivor, err := client.Post(srv.URL+"/echo", "application/octet-stream", source)
	if err != nil {
		t.Fatal(err)
	}
	defer survivor.Body.Close()
	if survivor.Header.Get("Peer") != resp.Header.Get("Peer") {
		t.Fatal("distinct HTTP/2 connections")
	}
	sibling := func(value byte) {
		t.Helper()
		if _, err := sink.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(survivor.Body, b[:]); err != nil || b[0] != value {
			t.Fatal("same surviving HTTP/2 stream lost a nonce", err)
		}
	}
	sibling(19)
	go c.Close()
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("blocked write unexpectedly delivered")
		}
	case <-time.After(time.Second):
		t.Fatal("closing logical stream did not interrupt its blocked write")
	}
	sibling(37)
}
