package profiles

import "testing"

func TestConditionalActivationUndo(t *testing.T) {
	for _, scenario := range []string{"switch ABA", "body ABA", "extension", "unrelated", "selection", "download options"} {
		t.Run(scenario, func(t *testing.T) {
			m := newManager(t)
			makeProfile := func(name string) string {
				p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: name, Content: sub})
				if err != nil {
					t.Fatal(err)
				}
				return p.UID
			}
			a, b := makeProfile("A"), makeProfile("B")
			must := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			must(m.SetCurrent(a))
			change, err := m.BeginActivation(b)
			must(err)
			switch scenario {
			case "switch ABA":
				must(m.SetCurrent(a))
				must(m.SetCurrent(b))
			case "body ABA":
				must(m.SetContent(b, []byte(sub+"\n# temporary\n")))
				must(m.SetContent(b, []byte(sub)))
			case "extension":
				must(m.SetContent(GlobalRules, []byte("rules: []")))
			case "unrelated":
				makeProfile("other")
			case "download options":
				_, err := m.Patch(b, Patch{Option: &Option{UserAgent: "updated", WithProxy: true, UpdateInterval: 42}})
				must(err)
			case "selection":
				m.RecordSelection("Proxy", "HK")
			}
			want := scenario == "selection" || scenario == "unrelated" || scenario == "download options"
			if m.CurrentGeneration(change.revision) != want {
				t.Fatal("wrong prepared generation")
			}
			restored, err := m.UndoActivation(change)
			must(err)
			cur, _ := m.Current()
			if restored != want || (cur.UID == a) != want {
				t.Fatal("undo crossed a generation", restored, cur.UID)
			}
			if again, err := m.UndoActivation(change); err != nil || again {
				t.Fatal("undo was reusable", err)
			}
		})
	}
}
