package easynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestExternalManagementBoundary(t *testing.T) {
	e := NewExternal(t.TempDir())
	for _, raw := range []string{"rpc_portal='0.0.0.0:15888'", "rpc_portal='[::]:15888'", "rpc_portal='secret.invalid:1000'", "rpc_portal='secret"} {
		err := e.Configure(&coreapi.EasyTierConfig{Enabled: true, ConfigTOML: raw})
		if err == nil || strings.Contains(err.Error(), "secret") || e.cfg != nil {
			t.Fatalf("accepted unsafe management or revealed config: %v", err)
		}
	}
	if _, err := InspectConfig("rpc_portal='127.0.0.1:15888'\ninstance_name='lab'\nlisteners=['tcp://0.0.0.0:11010']"); err != nil {
		t.Fatal(err)
	}
	for raw, ok := range map[string]bool{`{"hostname":"lab"}`: true, `{"instance_name":"managed"}`: true, `{"instance_name":"other"}`: false, `null`: false, `[]`: false} {
		if (checkInstance([]byte(raw), "managed") == nil) != ok {
			t.Errorf("wrong CLI instance check: %s", raw)
		}
	}
}

func TestExternalGuardArguments(t *testing.T) {
	home := t.TempDir()
	args := []string{filepath.Join(home, "bin", "easytier-core"), "-c", filepath.Join(home, runtimePrefix+"random.toml"), "-r", "127.0.0.1:15888", "-m", "mygo-random"}
	if !validGuardArgs(args) {
		t.Fatal("rejected managed arguments")
	}
	for i, value := range map[int]string{2: filepath.Join(home, "user.toml"), 4: "0.0.0.0:15888", 6: ""} {
		old := args[i]
		args[i] = value
		if validGuardArgs(args) {
			t.Fatal("accepted unmanaged argument", i)
		}
		args[i] = old
	}
}

func TestExternalRuntimeAndCLIReplacement(t *testing.T) {
	home := t.TempDir()
	for _, file := range []string{runtimePrefix + "test.toml", ".tmp-" + runtimePrefix + "test.toml-123", "owner.toml"} {
		if err := os.WriteFile(filepath.Join(home, file), []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	NewExternal(home).Close()
	files, err := os.ReadDir(home)
	if err != nil || len(files) != 1 || files[0].Name() != "owner.toml" {
		t.Fatalf("unexpected cleanup: %v %v", files, err)
	}
	path := filepath.Join(home, "cli")
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil || !sameCLI(path, fi) {
		t.Fatal("rejected unchanged helper", err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if sameCLI(path, fi) {
		t.Fatal("accepted replacement helper")
	}
}
