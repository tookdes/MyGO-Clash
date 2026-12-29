package sysproxy

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Only Setup service roots carry the service name. Interface dictionaries
// describe the hardware and must never be used as a fallback.
type serviceNames map[string]string // UUID -> UserDefinedName

var errServiceIdentity = errors.New("cannot verify macOS network service identity")

func (b networkBackend) resolve(k target) (target, error) {
	var names serviceNames
	var err error
	if b.identities != nil {
		names, err = b.identities()
	}
	if err != nil {
		if k.ServiceID == "" {
			// Optional enrichment only for new, unique networksetup names.
			return k, nil
		}
		return k, err
	}
	if k.ServiceID != "" {
		k.Service = names[k.ServiceID]
	}
	if k.Service == "" {
		return k, errServiceIdentity
	}
	var match string
	for id, name := range names {
		if strings.EqualFold(name, k.Service) {
			if match != "" || name != k.Service {
				return k, errServiceIdentity
			}
			match = id
		}
	}
	if match == "" && k.ServiceID != "" {
		return k, errServiceIdentity
	}
	k.ServiceID = match
	return k, nil
}

type setupQuery func(string) (string, error)

const setupRoot = "Setup:/Network/Service/"

const uuidPattern = `[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`

var setupKey = regexp.MustCompile(`^subKey \[[0-9]+\] = ` + setupRoot + `(` + uuidPattern + `)$`)
var serviceUUID = regexp.MustCompile(`^` + uuidPattern + `$`)

// Recheck before each setter, including the second half of a PAC update.
func (query setupQuery) confirm(k target) error {
	if !serviceUUID.MatchString(k.ServiceID) || k.Service == "" {
		return errServiceIdentity
	}
	out, err := query("show " + setupRoot + k.ServiceID + "\n")
	if err != nil {
		return err
	}
	name, rest, ok := takeSetupName(out)
	if !ok || rest != "" || name != k.Service {
		return errServiceIdentity
	}
	return nil
}

func setupServices(query setupQuery) (serviceNames, error) {
	out, err := query("list ^" + setupRoot + "[^/]+$\n")
	if err != nil {
		return nil, err
	}
	names := serviceNames{}
	var ids []string
	var commands strings.Builder
	for line := range strings.Lines(out) {
		key := setupKey.FindStringSubmatch(strings.TrimSpace(line))
		if key == nil {
			return nil, errServiceIdentity
		}
		id := strings.ToUpper(key[1])
		if _, exists := names[id]; exists {
			return nil, errServiceIdentity
		}
		names[id] = ""
		ids = append(ids, id)
		commands.WriteString("show " + setupRoot + key[1] + "\n")
	}
	if len(ids) == 0 {
		return nil, errServiceIdentity
	}
	// scutil returns unlabelled dictionaries in command order. Reject any
	// framing mismatch rather than shifting a name to the next UUID.
	out, err = query(commands.String())
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		name, rest, ok := takeSetupName(out)
		if !ok {
			return nil, errServiceIdentity
		}
		names[id] = name
		out = rest
	}
	if out != "" {
		return nil, errServiceIdentity
	}
	return names, nil
}

func takeSetupName(out string) (string, string, bool) {
	block, rest, ok := strings.Cut(out, "\n}\n")
	if !ok || !strings.HasPrefix(block, "<dictionary> {\n") {
		return "", "", false
	}
	return setupName(block), rest, true
}

func setupName(block string) string {
	var name string
	for _, line := range strings.Split(block, "\n")[1:] {
		key, v, ok := strings.Cut(line, " : ")
		if !ok || !strings.HasPrefix(key, "  ") {
			return ""
		}
		if key == "  UserDefinedName" {
			if name != "" || v == "" || strings.TrimSpace(v) != v || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return ""
			}
			name = v
		}
	}
	return name
}
