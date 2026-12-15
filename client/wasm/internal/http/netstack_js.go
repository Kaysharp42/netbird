package http

import (
	"net/http"
	"syscall/js"

	netbird "github.com/netbirdio/netbird/client/embed"
)

// Attach installs the pull API and returns the client lifecycle hooks.
func Attach(obj map[string]any, client *netbird.Client) (beginStart func() func(), stop func()) {
	s := &streams{
		stopped:   true,
		transport: func() *http.Transport { return client.NewHTTPClient().Transport.(*http.Transport) },
		connect:   portalDial(client),
	}
	obj["openRequest"] = js.FuncOf(s.openJS)
	obj["readRequest"] = js.FuncOf(s.readJS)
	obj["abortRequest"] = js.FuncOf(func(_ js.Value, args []js.Value) any {
		s.abort(jsID(args))
		return js.Undefined()
	})
	return s.beginStart, s.stop
}
