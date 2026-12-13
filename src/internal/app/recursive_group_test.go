package app

import "testing"

func TestRecursiveGroupCannotOutliveCompatibleEncryptionIntent(t *testing.T) {
	for name, change := range map[string]func(*State){
		"decrypt":     func(s *State) { s.Mode = "decrypt" },
		"one archive": func(s *State) { s.Recursively = false },
		"D1":          func(s *State) { s.Deniability = true },
		"delete":      func(s *State) { s.Delete = true },
		"split":       func(s *State) { s.Split = true },
		"compress":    func(s *State) { s.Compress = true },
		"scanning":    func(s *State) { s.Scanning = true },
		"working":     func(s *State) { s.Working = true },
	} {
		t.Run(name, func(t *testing.T) {
			state := mustNewState(t)
			state.Mode, state.Recursively = "encrypt", true
			state.Password, state.CPassword = "sample", "sample"
			if !state.SetRecursiveGroup(true) || !state.CanStart() || !state.UISnapshot().CanStart() {
				t.Fatal("compatible group selection was not accepted")
			}
			change(state)
			if state.CanStart() || state.UISnapshot().CanStart() {
				t.Fatal("stale grouped choice authorized an incompatible operation")
			}
		})
	}
}
