package corehost

import (
	"context"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"net"
	"testing"
)

type testListener string

func (a testListener) Network() string { return string(a) }
func (a testListener) String() string  { return "local" }
func TestPrivateControlRequiresIPC(t *testing.T) {
	for _, test := range []struct {
		addr     net.Addr
		expected int
	}{{nil, 404}, {testListener("pipe"), 204}, {&net.UnixAddr{Name: "test", Net: "unix"}, 204}, {&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, 404}} {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://core/mygo/apply", nil)
		if test.addr != nil {
			r = r.WithContext(context.WithValue(r.Context(), mhttp.LocalAddrContextKey, test.addr))
		}
		privateControl(mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) { w.WriteHeader(204) })).ServeHTTP(rr, r)
		if rr.Code != test.expected {
			t.Errorf("%v: %d", test.addr, rr.Code)
		}
	}
}
