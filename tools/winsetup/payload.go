package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

// Cross-builds run on Unix. Do not accept Windows aliases, ADS, wildcard or
// preprocessor syntax even if they are valid names on the build host.
var device = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$)`)

func validComponent(s string) bool {
	return s != "" && fsName(s) == s && !strings.ContainsAny(s, "$~") &&
		!strings.HasSuffix(s, ".") && !strings.HasSuffix(s, " ") && !device.MatchString(s)
}

const updateList = ".mygo-files"

// Read only the build's top-level inventory, never one supplied at runtime.
func payloadRoots(root, exe string) (map[string]bool, error) {
	path := filepath.Join(root, updateList)
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid inventory: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots := map[string]bool{updateList: true}
	for line := range strings.Lines(string(data)) {
		name := strings.TrimRight(line, "\r\n")
		if !validComponent(name) || excluded(name) || roots[name] {
			return nil, fmt.Errorf("invalid inventory entry: %q", name)
		}
		roots[name] = true
	}
	if !roots[exe] {
		return nil, fmt.Errorf("missing executable in inventory: %q", exe)
	}
	return roots, nil
}

// The generated includes contain only literal paths. No file on the target
// (or registry value) can add a deletion instruction to this inventory.
func writePayload(root, work, exe string) (int64, error) {
	var checks, files, remove, record strings.Builder
	var dirs []string
	var size int64
	seen := map[string]bool{"UNINSTALL.EXE": true}
	longest := len(`\Uninstall.exe`)
	roots, err := payloadRoots(root, exe)
	if err != nil {
		return 0, err
	}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			if !d.IsDir() {
				return fmt.Errorf("not a build directory: %s", root)
			}
			return nil
		}
		if filepath.Dir(path) == root && !roots[d.Name()] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = strings.ReplaceAll(rel, "/", `\`)
		delete(roots, rel)
		key := strings.ToUpper(rel)
		if !validComponent(d.Name()) || seen[key] || (rel == exe && d.IsDir()) {
			return fmt.Errorf("unsafe or duplicate Windows path: %q", rel)
		}
		seen[key] = true
		longest = max(longest, 1+len(utf16.Encode([]rune(rel))))
		target := `"$INSTDIR\` + rel + `"`
		if d.IsDir() {
			dirs = append(dirs, target)
			fmt.Fprintf(&checks, "!insertmacro CheckEntry %s 16 1\n", target)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("not a regular payload file: %s", path)
		}
		size += fi.Size()
		// Existing mygo installations also own the updater's inventory.
		// Never claim a newly introduced file already in a shared directory.
		owner := "$HasOld"
		if rel != exe && rel != updateList {
			fmt.Fprintf(&checks, "ReadRegDWORD $6 HKCU \"${UNINSTKEY}\\Payload\" %s\nIntOp $6 $6 & $HasOld\n", nsisString(rel))
			if rel == "icon.png" {
				// Earlier installers did not write Payload registry entries. Only
				// recognize the exact old two-file layout on a registered upgrade.
				checks.WriteString("!insertmacro CheckLegacyIcon\n")
			}
			fmt.Fprintf(&record, "WriteRegDWORD HKCU \"${UNINSTKEY}\\Payload\" %s 1\n", nsisString(rel))
			owner = "$6"
		}
		fmt.Fprintf(&checks, "!insertmacro CheckEntry %s 0 %s\n", target, owner)
		parent := `\` + strings.TrimSuffix(rel, d.Name())
		fmt.Fprintf(&files, "SetOutPath \"$INSTDIR%s\"\nIfErrors 0 +2\n  Abort\nFile %s\nIfErrors 0 +2\n  Abort\n", strings.TrimSuffix(parent, `\`), nsisString(path))
		fmt.Fprintf(&remove, "!insertmacro RemoveFile %s\n", target)
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(roots) != 0 {
		return 0, fmt.Errorf("missing payload entries: %v", roots)
	}
	checks.WriteString("!insertmacro CheckEntry \"$INSTDIR\\Uninstall.exe\" 0 $HasOld\n")
	remove.WriteString("!insertmacro RemoveFile \"$INSTDIR\\Uninstall.exe\"\n")
	for _, dir := range slices.Backward(dirs) {
		fmt.Fprintf(&remove, "RMDir %s\n", dir)
	}
	files.WriteString("SetOutPath \"$INSTDIR\"\n")
	for name, body := range map[string]string{
		"limits.nsh": fmt.Sprintf("!define PAYLOAD_SUFFIX %d\n", longest),
		"checks.nsh": checks.String(), "files.nsh": files.String(),
		"remove.nsh": remove.String(), "record.nsh": record.String(),
	} {
		if err := writeFile(filepath.Join(work, name), body); err != nil {
			return 0, err
		}
	}
	return size, nil
}
