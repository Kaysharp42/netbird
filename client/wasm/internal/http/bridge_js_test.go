package http

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func await(t *testing.T, p any, want code) js.Value {
	t.Helper()
	done := make(chan js.Value, 1)
	pass := js.FuncOf(func(_ js.Value, args []js.Value) any { done <- args[0]; return nil })
	defer pass.Release()
	fail := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if object.Call("keys", args[0]).Length() != 2 || args[0].Get("code").String() != string(want) || args[0].Get("phase").Type() != js.TypeString {
			t.Errorf("unexpected rejection: %v", args[0].Get("code"))
		}
		done <- js.Undefined()
		return nil
	})
	defer fail.Release()
	p.(js.Value).Call("then", pass, fail)
	select {
	case v := <-done:
		require.Equal(t, want != "", v.IsUndefined(), "promise settlement")
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("unsettled promise")
		return js.Undefined()
	}
}

func input(data js.Value) []js.Value {
	return []js.Value{js.ValueOf(map[string]any{
		"id": 1, "method": "POST", "url": "http://app.test/", "timeoutMs": 3000,
		"headers": []any{[]any{"accept", "application/octet-stream"}}, "body": data,
	})}
}

func TestBridge(t *testing.T) {
	s := fixture(t, func(conn net.Conn, req *http.Request) {
		payload, err := io.ReadAll(req.Body)
		if err != nil || req.Header.Get("Accept") != "application/octet-stream" {
			t.Error("invalid request")
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nX-Repeat: a\r\nX-Repeat: b\r\n\r\n"); err != nil {
			t.Error(err)
		}
		if _, err := conn.Write(payload); err != nil {
			t.Error(err)
		}
	})
	data := uint8Array.New(3)
	js.CopyBytesToJS(data, []byte{0, 255, 128})
	args := input(data)
	p := s.openJS(js.Undefined(), args)
	data.Call("fill", 1)
	head := await(t, p, "")
	require.Equal(t, 200, head.Get("status").Int())
	require.Equal(t, `[["x-repeat","a"],["x-repeat","b"]]`, js.Global().Get("JSON").Call("stringify", head.Get("headers")).String())
	id := []js.Value{js.ValueOf(1)}
	chunk := await(t, s.readJS(js.Undefined(), id), "")
	got := make([]byte, 3)
	require.Equal(t, 3, js.CopyBytesToGo(got, chunk.Get("bytes")))
	require.Equal(t, []byte{0, 255, 128}, got)
	end := await(t, s.readJS(js.Undefined(), id), "")
	require.True(t, end.Get("done").Bool())
	require.Equal(t, 1, end.Get("seq").Int())
	await(t, s.readJS(js.Undefined(), id), closed)
}

func TestBridgeInputs(t *testing.T) {
	global := js.Global()
	for _, bad := range []js.Value{
		js.Undefined(), js.ValueOf(""), uint8Array.New(3).Call("subarray", 1),
		global.Get("Uint8ClampedArray").New(1), uint8Array.New(maxUpload + 1),
	} {
		_, _, _, reason := snapshot(input(bad))
		require.NotEmpty(t, reason)
	}
	if shared := global.Get("SharedArrayBuffer"); !shared.IsUndefined() {
		_, _, _, reason := snapshot(input(uint8Array.New(shared.New(1))))
		require.Equal(t, invalid, reason)
	}
	ab := global.Get("ArrayBuffer").New(1, map[string]any{"maxByteLength": 2})
	if ab.Get("resizable").Truthy() {
		_, _, _, reason := snapshot(input(uint8Array.New(ab)))
		require.Equal(t, invalid, reason)
	}
	if !ab.Get("transfer").IsUndefined() {
		view := uint8Array.New(ab)
		ab.Call("transfer")
		_, _, _, reason := snapshot(input(view))
		require.Equal(t, invalid, reason)
	}
	for _, v := range []js.Value{js.Null(), uint8Array.New(0)} {
		_, req, _, reason := snapshot(input(v))
		require.Empty(t, reason)
		require.Equal(t, v.IsNull(), req.Body == nil)
	}
	for name, over := range map[string]map[string]any{
		"non-ascii value":  {"headers": []any{[]any{"accept", "\u00e9"}}},
		"non-ascii name":   {"headers": []any{[]any{"accept\u00e9", "x"}}},
		"control value":    {"headers": []any{[]any{"accept", "a\nb"}}},
		"non-ascii url":    {"url": "http://app.test/\u00e9"},
		"non-ascii method": {"method": "G\u00c9T"},
	} {
		fields := map[string]any{
			"id": 7, "method": "GET", "url": "http://app.test/", "timeoutMs": 3000,
			"headers": []any{}, "body": js.Null(),
		}
		for k, val := range over {
			fields[k] = val
		}
		_, _, _, reason := snapshot([]js.Value{js.ValueOf(fields)})
		require.Equal(t, invalid, reason, name)
	}
	_, _, _, reason := snapshot([]js.Value{js.ValueOf(map[string]any{
		"id": 8, "method": "GET", "url": "http://app.test/", "timeoutMs": 3000,
		"headers": []any{[]any{"accept", strings.Repeat("a", maxValue+1)}}, "body": js.Null(),
	})})
	require.Equal(t, large, reason)
	_, _, _, reason = snapshot([]js.Value{js.ValueOf(map[string]any{
		"id": 9, "method": "GET", "url": "http://app.test/", "timeoutMs": 3000,
		"headers": []any{[]any{"accept", strings.Repeat("\u00e9", maxValue)}}, "body": js.Null(),
	})})
	require.Equal(t, invalid, reason, "non-ASCII bytes must not fit the ASCII byte cap")
	_, _, _, reason = snapshot([]js.Value{js.ValueOf(map[string]any{
		"id": 2, "method": "GET", "url": "http://app.test/", "timeoutMs": 3000,
		"headers": []any{}, "body": uint8Array.New(0),
	})})
	require.Equal(t, invalid, reason)
	_, _, _, reason = snapshot([]js.Value{js.ValueOf(map[string]any{
		"id": 3, "method": "GET", "url": "http://localhost/", "timeoutMs": 3000,
		"headers": []any{}, "body": js.Null(),
	})})
	require.Equal(t, blocked, reason)
	for raw, want := range map[string]code{
		"http://[::ffff:c000:201]/":  "",
		"http://[::ffff:a00:1]/":     "",
		"http://[::ffff:7f00:1]/":    blocked,
		"http://[::ffff:a9fe:a9fe]/": blocked,
		"http://[::ffff:192.0.2.1]/": blocked,
	} {
		_, _, _, reason := snapshot([]js.Value{js.ValueOf(map[string]any{
			"id": 10, "method": "GET", "url": raw, "timeoutMs": 3000,
			"headers": []any{}, "body": js.Null(),
		})})
		require.Equal(t, want, reason, raw)
	}
}

func TestBridgeLifecycleAndFailures(t *testing.T) {
	s := fixture(t, func(conn net.Conn, _ *http.Request) {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	await(t, s.readJS(js.Undefined(), []js.Value{js.ValueOf(99)}), closed)
	s.stop()
	await(t, s.openJS(js.Undefined(), input(js.Null())), offline)
	s.beginStart()()
	head := await(t, s.openJS(js.Undefined(), input(js.Null())), "")
	require.Equal(t, 200, head.Get("status").Int())
	done := await(t, s.readJS(js.Undefined(), []js.Value{js.ValueOf(1)}), "")
	require.True(t, done.Get("done").Bool())
	await(t, s.readJS(js.Undefined(), []js.Value{js.ValueOf(1)}), closed)
	s.stop()
	await(t, s.openJS(js.Undefined(), input(js.Null())), offline)
}

func TestAbortDuringDial(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	s := &streams{
		transport: func() *http.Transport { return &http.Transport{} },
		connect: func(ctx context.Context, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil, ctx.Err()
		},
	}
	p := s.openJS(js.Undefined(), input(js.Null()))
	<-started
	s.abort(1)
	await(t, p, aborted)
	<-stopped
}
