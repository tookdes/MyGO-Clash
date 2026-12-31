package easynet

import (
	"slices"
	"testing"
)

func TestLearnedMeshRoutes(t *testing.T) {
	st, err := parseCLIStatus([]byte(`{"ipv4":"10.1.2.3/8"}`), []byte(`[
 {"ipv4":"8.8.8.8", "proxy_cidrs":"192.168.0.0/24"},
 {"ipv4":"100.64.1.2", "proxy_cidrs":["8.8.8.8/32","1.1.1.0/24","128.0.0.0/1","10.0.0.0/8","172.16.0.0/12","100.64.0.0/10","10.1.0.0/15","::ffff:10.0.0.1/128","100.128.0.0/16","198.18.0.0/16","10.1.2.3/16","172.31.1.0/24","192.168.1.0/24","100.127.2.0/24"]}
 ]`), nil)
	want := []string{"10.1.0.0/16", "100.127.2.0/24", "172.31.1.0/24", "192.168.1.0/24"}
	if err != nil || st.NativePrefix != "" || len(st.Peers) != 1 || !slices.Equal(st.Routes, want) || !slices.Equal(st.Peers[0].Routes, want) {
		t.Fatalf("filtered status %+v: %v", st, err)
	}
}
