package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readScript(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
}

func TestPayloadInventory(t *testing.T) {
	root, work := t.TempDir(), t.TempDir()
	const list = "App.exe\nassets\n"
	if err := os.WriteFile(filepath.Join(root, updateList), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"App.exe", "assets/icons/a b.png", "unlisted.txt", "setup-setup-x.exe", "update-win.json", "install.ps1", "a.tar.gz"} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	size, err := writePayload(root, work, "App.exe")
	if err != nil || size != 2+int64(len(list)) {
		t.Fatalf("payload size %d: %v", size, err)
	}
	include := func(name string) string { return readScript(t, filepath.Join(work, name+".nsh")) }
	if got := include("remove"); got != `!insertmacro RemoveFile "$INSTDIR\.mygo-files"
!insertmacro RemoveFile "$INSTDIR\App.exe"
!insertmacro RemoveFile "$INSTDIR\assets\icons\a b.png"
!insertmacro RemoveFile "$INSTDIR\Uninstall.exe"
RMDir "$INSTDIR\assets\icons"
RMDir "$INSTDIR\assets"
` {
		t.Fatalf("unexpected cleanup:\n%s", got)
	}
	files := include("files")
	if strings.Count(files, "\nFile ") != 3 || strings.Contains(files, "File /r") || !strings.Contains(files, `SetOutPath "$INSTDIR\assets\icons"`) {
		t.Fatal(files)
	}
	checks := include("checks")
	for _, check := range []string{`"$INSTDIR\.mygo-files" 0 $HasOld`, `"$INSTDIR\App.exe" 0 $HasOld`, `"$INSTDIR\assets" 16 1`, `"$INSTDIR\assets\icons" 16 1`, `"$INSTDIR\assets\icons\a b.png" 0 $6`, `"$INSTDIR\Uninstall.exe" 0 $HasOld`} {
		if !strings.Contains(checks, check) {
			t.Fatalf("missing %s:\n%s", check, checks)
		}
	}
	if !strings.Contains(include("record"), `"assets\icons\a b.png" 1`) {
		t.Fatal("missing upgrade ownership record")
	}
}

func TestRegisteredLegacyUpgrade(t *testing.T) {
	root, work := t.TempDir(), t.TempDir()
	for name, data := range map[string]string{updateList: "App.exe\nicon.png\n", "App.exe": "exe", "icon.png": "png"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writePayload(root, work, "App.exe"); err != nil {
		t.Fatal(err)
	}
	checks := readScript(t, filepath.Join(work, "checks.nsh"))
	if !strings.Contains(checks, "!insertmacro CheckLegacyIcon\n!insertmacro CheckEntry \"$INSTDIR\\icon.png\" 0 $6") || strings.Count(checks, "CheckLegacyIcon") != 1 {
		t.Fatal(checks)
	}
}

func TestUnsafePayload(t *testing.T) {
	for _, name := range []string{"", ".", "..", `..\evil`, "../evil", "C:ads", "*.dll", "x?", "x.", "x ", "CON.txt", "aux", "lpt1", "COM¹", "uninst~1.exe", "${var}", "bad\nname"} {
		if validComponent(name) {
			t.Errorf("accepted %q", name)
		}
	}
	root := t.TempDir()
	for _, name := range []string{"App.exe", "uninstall.EXE"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []string{"uninstall.EXE", "../outside", `C:\outside`, "missing", "*.ini", "install.ps1"} {
		if err := os.WriteFile(filepath.Join(root, updateList), []byte("App.exe\n"+entry+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := writePayload(root, t.TempDir(), "App.exe"); err == nil {
			t.Errorf("allowed inventory entry: %s", entry)
		}
	}
}

func TestRejectLinkedPayload(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "App.exe"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, updateList), []byte("App.exe\nassets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "assets")); err != nil {
		t.Skip(err)
	}
	if _, err := writePayload(root, t.TempDir(), "App.exe"); err == nil {
		t.Fatal("accepted linked directory")
	}
}

func TestSetupSafety(t *testing.T) {
	s := readScript(t, "../../packaging/windows/installer.nsi")
	if strings.Contains(s, `RMDir /r "$INSTDIR`) || strings.Contains(s, `ExecWait '"$INSTDIR\Uninstall.exe`) || strings.Count(s, `!include "${WORKDIR}\remove.nsh"`) != 2 {
		t.Fatal("clean and uninstall must use only the embedded removal inventory")
	}
	for _, guard := range []string{`WriteUninstaller "$PLUGINSDIR\Uninstall.exe"`, `ExecWait '"$PLUGINSDIR\Uninstall.exe" _?=$INSTDIR'`, "Call ValidateTarget\n  Call EnsureAppClosed", "Call un.ValidateTarget\n  Call un.EnsureAppClosed", "GetFullPathNameW", "GetFileAttributesW", "0x410", "GetFileInformationByHandleEx", "Call un.RemoveService", "${If} $DeleteData = 1"} {
		if !strings.Contains(s, guard) {
			t.Errorf("missing %s", guard)
		}
	}
}

func TestReleaseChecksums(t *testing.T) {
	s := readScript(t, "../../.github/workflows/release.yml")
	if strings.Contains(s, "build/SHA256SUMS") {
		t.Fatal("platform-local checksums are stale after repackaging")
	}
	for _, step := range []string{"for platform in macOS Windows Linux", `assets/release-"$platform"/*`, `test ! -e "upload/$name"`, `mv "${manifests[@]}" manifests/`, `cd upload && sha256sum -- * > SHA256SUMS && sha256sum -c SHA256SUMS`, "--clobber upload/*", "--clobber manifests/*"} {
		var found bool
		_, s, found = strings.Cut(s, step)
		if !found {
			t.Fatalf("missing or misordered release step %q", step)
		}
	}
}
