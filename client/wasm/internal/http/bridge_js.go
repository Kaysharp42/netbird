package http

import (
	"math"
	"net/http"
	"slices"
	"strings"
	"syscall/js"
	"time"
)

var (
	promise     = js.Global().Get("Promise")
	object      = js.Global().Get("Object")
	uint8Array  = js.Global().Get("Uint8Array")
	printableJS = js.Global().Get("RegExp").New("^[\\x20-\\x7e]*$")
)

func (f failure) value() any {
	return map[string]any{"code": string(f.code), "phase": string(f.phase)}
}

func reject(f failure) js.Value {
	return promise.Call("reject", f.value())
}

func async(at phase, work func() (any, failure)) js.Value {
	executor := js.FuncOf(func(_ js.Value, callbacks []js.Value) any {
		go func() {
			var value any
			var f failure
			func() {
				defer func() {
					if recover() != nil {
						value, f = nil, failure{network, at}
					}
				}()
				value, f = work()
			}()
			if f.code != "" {
				callbacks[1].Invoke(f.value())
				return
			}
			callbacks[0].Invoke(value)
		}()
		return nil
	})
	defer executor.Release()
	return promise.New(executor)
}

func positive(v js.Value, max float64) uint64 {
	if v.Type() == js.TypeNumber {
		n := v.Float()
		if n > 0 && n <= max && math.Trunc(n) == n {
			return uint64(n)
		}
	}
	return 0
}

func own(v js.Value, key any) js.Value {
	d := object.Call("getOwnPropertyDescriptor", v, key)
	if d.IsUndefined() || !object.Call("hasOwn", d, "value").Bool() {
		return js.Undefined()
	}
	return d.Get("value")
}

func text(v js.Value, max int) (string, code) {
	if v.Type() != js.TypeString {
		return "", invalid
	}
	if object.Invoke(v).Length() > max {
		return "", large
	}
	// Validate in JS before String copies UTF-16 into a Go string: only ASCII
	// printable strings keep length equal to the byte cap.
	if !printableJS.Call("test", v).Bool() {
		return "", invalid
	}
	return v.String(), ""
}

func snapshotBody(v js.Value) ([]byte, code) {
	if v.IsNull() {
		return nil, ""
	}
	if !v.InstanceOf(uint8Array) || !js.Global().Get("ArrayBuffer").Call("isView", v).Bool() {
		return nil, invalid
	}
	proto := object.Call("getPrototypeOf", uint8Array.Get("prototype"))
	get := func(obj, prototype js.Value, key any) js.Value {
		return object.Call("getOwnPropertyDescriptor", prototype, key).Get("get").Call("call", obj)
	}
	if get(v, proto, js.Global().Get("Symbol").Get("toStringTag")).String() != "Uint8Array" {
		return nil, invalid
	}
	buffer := get(v, proto, "buffer")
	ab := js.Global().Get("ArrayBuffer").Get("prototype")
	size := get(buffer, ab, "byteLength").Float()
	if size > maxUpload {
		return nil, large
	}
	if size != get(v, proto, "byteLength").Float() || get(v, proto, "byteOffset").Int() != 0 ||
		(object.Call("hasOwn", ab, "resizable").Bool() && get(buffer, ab, "resizable").Bool()) {
		return nil, invalid
	}
	// Constructing a fresh view also rejects a detached zero-length buffer.
	view := uint8Array.New(buffer)
	data := make([]byte, int(size))
	if js.CopyBytesToGo(data, view) != len(data) {
		return nil, invalid
	}
	return data, ""
}

func snapshot(args []js.Value) (id requestID, req *http.Request, deadline time.Time, reason code) {
	start := time.Now()
	defer func() {
		if recover() != nil {
			reason = invalid
		}
	}()
	if len(args) != 1 || args[0].Type() != js.TypeObject {
		return 0, nil, deadline, invalid
	}
	v := args[0]
	id = requestID(positive(own(v, "id"), 1<<53-1))
	ms := positive(own(v, "timeoutMs"), 300000)
	if id == 0 || ms == 0 {
		return 0, nil, deadline, invalid
	}
	deadline = start.Add(time.Duration(ms) * time.Millisecond)
	method, reason := text(own(v, "method"), 6)
	if reason != "" {
		return 0, nil, deadline, invalid
	}
	raw, reason := text(own(v, "url"), maxValue)
	if reason != "" {
		return 0, nil, deadline, reason
	}
	h := own(v, "headers")
	array := js.Global().Get("Array")
	if !array.Call("isArray", h).Bool() {
		return 0, nil, deadline, invalid
	}
	if h.Length() > maxPairs {
		return 0, nil, deadline, large
	}
	fields := make([]field, h.Length())
	size := 0
	for i := range fields {
		pair := own(h, i)
		if !array.Call("isArray", pair).Bool() || pair.Length() != 2 {
			return 0, nil, deadline, invalid
		}
		for j, limit := range []int{maxName, maxValue} {
			fields[i][j], reason = text(own(pair, j), limit)
			if reason != "" {
				return 0, nil, deadline, reason
			}
			size += len(fields[i][j]) + 2
			if size > maxHeaders {
				return 0, nil, deadline, large
			}
		}
	}
	data, reason := snapshotBody(own(v, "body"))
	if reason != "" {
		return 0, nil, deadline, reason
	}
	req, reason = newRequest(method, raw, fields, data)
	if reason == "" && js.Global().Get("URL").New(raw).Get("href").String() != raw {
		reason = blocked
	}
	return
}

func (s *streams) openJS(_ js.Value, args []js.Value) any {
	id, req, deadline, reason := snapshot(args)
	if reason != "" {
		return reject(failure{reason, validate})
	}
	op, f := s.reserve(id, deadline)
	if f.code != "" {
		return reject(f)
	}
	return async(headers, safeWork(op, headers, func() (any, failure) {
		resp, f := op.open(req)
		if f.code != "" {
			return nil, f
		}
		names := make([]string, 0, len(resp.Header))
		for name := range resp.Header {
			names = append(names, name)
		}
		slices.Sort(names)
		fields := []any{}
		for _, name := range names {
			for _, value := range resp.Header[name] {
				fields = append(fields, []any{strings.ToLower(name), value})
			}
		}
		return map[string]any{"status": resp.StatusCode, "headers": fields}, failure{}
	}))
}

func safeWork(op *operation, at phase, work func() (any, failure)) func() (any, failure) {
	return func() (value any, f failure) {
		defer func() {
			if recover() != nil {
				op.owner.mu.Lock()
				op.finish(failure{network, at})
				f = op.terminal
				op.owner.mu.Unlock()
				value = nil
			}
		}()
		return work()
	}
}

func jsID(args []js.Value) requestID {
	if len(args) != 1 {
		return 0
	}
	return requestID(positive(args[0], 1<<53-1))
}

func (s *streams) readJS(_ js.Value, args []js.Value) any {
	id := jsID(args)
	if id == 0 {
		return reject(failure{invalid, validate})
	}
	op, f := s.pull(id)
	if f.code != "" {
		return reject(f)
	}
	return async(body, safeWork(op, body, func() (any, failure) {
		p, f := op.read()
		if f.code != "" {
			return nil, f
		}
		out := map[string]any{"seq": p.seq, "done": len(p.data) == 0}
		if len(p.data) != 0 {
			buf := uint8Array.New(len(p.data))
			js.CopyBytesToJS(buf, p.data)
			out["bytes"] = buf
		}
		return out, failure{}
	}))
}
