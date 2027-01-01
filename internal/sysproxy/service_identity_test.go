package sysproxy

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	wifiID = "11111111-1111-1111-1111-111111111111"
	lanID  = "22222222-2222-2222-2222-222222222222"
)

func TestSetupServiceNames(t *testing.T) {
	list := "  subKey [0] = " + setupRoot + wifiID + "\n  subKey [1] = " + setupRoot + lanID + "\n"
	wifi := "<dictionary> {\n  UserDefinedName : Office : Wi-Fi\n}\n"
	lan := "<dictionary> {\n  UserDefinedName : LAN\n}\n"
	query := func(input string) (string, error) {
		switch input {
		case "list ^Setup:/Network/Service/[^/]+$\n":
			return list, nil
		case "show " + setupRoot + wifiID + "\nshow " + setupRoot + lanID + "\n":
			return wifi + lan, nil
		case "show " + setupRoot + wifiID + "\n":
			return wifi, nil
		default:
			t.Fatalf("unexpected scutil input %q", input)
			return "", nil
		}
	}
	names, err := setupServices(query)
	if err != nil || names[wifiID] != "Office : Wi-Fi" || names[lanID] != "LAN" {
		t.Fatal(names, err)
	}
	if err := setupQuery(query).confirm(target{ServiceID: wifiID, Service: "Old"}); !errors.Is(err, errServiceIdentity) {
		t.Fatal("accepted stale binding", err)
	}
	for _, invalid := range []string{"not-a-uuid", wifiID + "/Interface", wifiID + "\nset bad", lanID} {
		original := list
		list = strings.Replace(list, wifiID, invalid, 1)
		if _, err := setupServices(query); err == nil {
			t.Fatal("accepted", list)
		}
		list = original
	}
	wifi = "<dictionary> {\n  UserDefinedName : A\n  UserDefinedName : B\n}\n"
	names, err = setupServices(query)
	if err != nil || names[wifiID] != "" || names[lanID] != "LAN" {
		t.Fatal(names, err)
	}
	wifi = ""
	if _, err := setupServices(query); err == nil {
		t.Fatal("shifted second response onto first ID")
	}
}

func TestLeaseRenamedServiceAndReusedName(t *testing.T) {
	l, _ := fakeLease(t)
	names := serviceNames{wifiID: "Old"}
	current := map[string]string{"Old": "https://office/pac"}
	l.os = &networkBackend{
		services:   func() ([]string, error) { return []string{names[wifiID]}, nil },
		identities: func() (serviceNames, error) { return names, nil },
		run: func(args ...string) (string, error) {
			svc := args[1]
			if svc != names[wifiID] {
				t.Fatalf("accessed unrelated service: %v", args)
			}
			switch args[0] {
			case "-getautoproxyurl":
				return "Enabled: Yes\nURL: " + current[svc], nil
			case "-setautoproxyurl":
				current[svc] = args[2]
			case "-setautoproxystate":
			case "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy":
				return "Enabled: No\nAuthenticated Proxy Enabled: 0", nil
			default:
				t.Fatal(args)
			}
			return "", nil
		},
	}
	p := Proxy{Enabled: true, PAC: "http://localhost/pac"}
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	names[wifiID], names[lanID] = "New", "Old"
	current["New"] = current["Old"]
	p.PAC += "2"
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	got, err := l.load()
	if err != nil || len(got) != 1 || got[0].Target.ServiceID != wifiID {
		t.Fatal(got, err)
	}
	names[wifiID] = "Again"
	current["Again"] = current["New"]
	if err := l.Set(Proxy{}); err != nil || current["Again"] != "https://office/pac" {
		t.Fatal(current, err)
	}
}

func TestLeaseOptionalServiceLookupAcrossSwitch(t *testing.T) {
	for _, tc := range []string{"ordinary close", "unavailable", "missing ID", "permanently removed"} {
		t.Run(tc, func(t *testing.T) {
			l, _ := fakeLease(t)
			lost := change{Target: target{Service: "Old", Field: auto, ServiceID: wifiID}, Written: value{PAC: "http://localhost/old"}}
			if tc != "ordinary close" {
				if err := l.save([]change{lost}); err != nil {
					t.Fatal(err)
				}
			}
			pac := "https://office/pac"
			b := &networkBackend{
				services: func() ([]string, error) {
					if tc == "ordinary close" {
						return []string{"LAN"}, nil
					}
					return []string{"Old", "LAN", "dup", "Dup"}, nil
				},
				identities: func() (serviceNames, error) {
					switch tc {
					case "unavailable", "ordinary close":
						return nil, errServiceIdentity
					case "missing ID":
						return serviceNames{}, nil
					default:
						return serviceNames{lanID: "LAN"}, nil
					}
				},
				run: func(args ...string) (string, error) {
					if args[1] != "LAN" {
						t.Fatal("accessed unconfirmed or ambiguous service", args)
					}
					switch args[0] {
					case "-getautoproxyurl":
						return "Enabled: Yes\nURL: " + pac, nil
					case "-setautoproxyurl":
						pac = args[2]
					case "-setautoproxystate":
					case "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy":
						return "Enabled: No\nAuthenticated Proxy Enabled: 0", nil
					default:
						t.Fatal(args)
					}
					return "", nil
				},
			}
			l.os = b
			for _, url := range []string{"http://localhost/1", "http://localhost/2"} {
				if err := l.Set(Proxy{Enabled: true, PAC: url}); err != nil || pac != url {
					t.Fatal(err, pac)
				}
			}
			if tc == "ordinary close" {
				if err := l.Set(Proxy{}); err != nil || pac != "https://office/pac" {
					t.Fatal(err, pac)
				}
				return
			}
			if err := l.Set(Proxy{}); !errors.Is(err, errServiceIdentity) || pac != "https://office/pac" {
				t.Fatal(err, pac)
			}
			pending, err := l.load()
			if err != nil || len(pending) != 1 || pending[0] != lost {
				t.Fatal(pending, err)
			}
		})
	}
}

func TestLeaseUnconfirmedServiceDoesNotBlockOthers(t *testing.T) {
	for _, reason := range []string{"missing", "ambiguous", "renamed during write", "lookup failed"} {
		t.Run(reason, func(t *testing.T) {
			l, _ := fakeLease(t)
			lost := change{Target: target{Service: "Old", Field: web, ServiceID: wifiID}, Written: value{Server: "localhost", Port: 7897}}
			other := lost
			other.Target.Service, other.Target.ServiceID = "LAN", lanID
			names := serviceNames{lanID: "LAN", "other": "Old"}
			if reason == "ambiguous" {
				names[wifiID] = "Old"
			}
			if reason == "renamed during write" {
				names[wifiID] = "New"
			}
			if reason == "lookup failed" {
				other.Target.ServiceID = ""
			} // legacy exact name
			// The two services restore concurrently. Disabling LAN must not
			// change what the renamed Wi-Fi service returns on its re-read.
			var lanRestored atomic.Bool
			l.os = &networkBackend{
				identities: func() (serviceNames, error) {
					if reason == "lookup failed" {
						return nil, errServiceIdentity
					}
					return names, nil
				},
				confirm: func(k target) error {
					if k.ServiceID == wifiID {
						return errServiceIdentity
					}
					return nil
				},
				run: func(args ...string) (string, error) {
					if args[1] == "Old" {
						t.Fatal("accessed reused name")
					}
					if args[0] == "-setwebproxystate" {
						if args[1] != "LAN" {
							t.Fatal(args)
						}
						lanRestored.Store(true)
					}
					if args[1] == "LAN" && lanRestored.Load() {
						return "Enabled: No\nAuthenticated Proxy Enabled: 0", nil
					}
					return "Enabled: Yes\nServer: localhost\nPort: 7897\nAuthenticated Proxy Enabled: 0", nil
				},
			}
			if err := l.save([]change{lost, other}); err != nil {
				t.Fatal(err)
			}
			if err := l.Set(Proxy{}); !errors.Is(err, errServiceIdentity) || !lanRestored.Load() {
				t.Fatal(err, lanRestored.Load())
			}
			pending, err := l.load()
			if err != nil || len(pending) != 1 || pending[0] != lost {
				t.Fatal(pending, err)
			}
		})
	}
}
