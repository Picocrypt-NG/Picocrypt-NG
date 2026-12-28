package ui

import (
	"encoding/json"
	"fmt"
	"testing"
	"testing/fstest"
)

func TestTargetLocalePluralRulesAtRuntime(t *testing.T) {
	tests := []struct {
		code   LanguageCode
		forms  []string
		probes map[int]string
	}{
		{
			code:  "de",
			forms: []string{"one", "other"},
			probes: map[int]string{
				0: "other",
				1: "one",
				2: "other",
			},
		},
		{
			code:  "fr",
			forms: []string{"one", "many", "other"},
			probes: map[int]string{
				0:       "one",
				1:       "one",
				2:       "other",
				1000000: "many",
			},
		},
		{
			code:  "it",
			forms: []string{"one", "many", "other"},
			probes: map[int]string{
				0:       "other",
				1:       "one",
				2:       "other",
				1000000: "many",
			},
		},
		{
			code:  "es",
			forms: []string{"one", "many", "other"},
			probes: map[int]string{
				0:       "other",
				1:       "one",
				2:       "other",
				1000000: "many",
			},
		},
		{
			code:  "zh-Hans",
			forms: []string{"other"},
			probes: map[int]string{
				0: "other",
				1: "other",
				2: "other",
			},
		},
		{
			code:  "hi",
			forms: []string{"one", "other"},
			probes: map[int]string{
				0: "one",
				1: "one",
				2: "other",
			},
		},
		{
			code:  "ko",
			forms: []string{"other"},
			probes: map[int]string{
				0: "other",
				1: "other",
				2: "other",
			},
		},
		{
			code:  "ar",
			forms: []string{"zero", "one", "two", "few", "many", "other"},
			probes: map[int]string{
				0:   "zero",
				1:   "one",
				2:   "two",
				3:   "few",
				11:  "many",
				100: "other",
				103: "few",
			},
		},
		{
			code:  "ca",
			forms: []string{"one", "many", "other"},
			probes: map[int]string{
				0:       "other",
				1:       "one",
				2:       "other",
				1000000: "many",
			},
		},
		{
			code:  "et",
			forms: []string{"one", "other"},
			probes: map[int]string{
				0: "other",
				1: "one",
				2: "other",
			},
		},
		{
			code:  "fi",
			forms: []string{"one", "other"},
			probes: map[int]string{
				0: "other",
				1: "one",
				2: "other",
			},
		},
		{
			code:  "pt-BR",
			forms: []string{"one", "many", "other"},
			probes: map[int]string{
				0:       "one",
				1:       "one",
				2:       "other",
				1000000: "many",
			},
		},
		{
			code:  "ja",
			forms: []string{"other"},
			probes: map[int]string{
				0: "other",
				1: "other",
				2: "other",
			},
		},
		{
			code:  "pl",
			forms: []string{"one", "few", "many", "other"},
			probes: map[int]string{
				0:  "many",
				1:  "one",
				2:  "few",
				5:  "many",
				12: "many",
				21: "many",
				22: "few",
			},
		},
		{
			code:  "uk",
			forms: []string{"one", "few", "many", "other"},
			probes: map[int]string{
				0:  "many",
				1:  "one",
				2:  "few",
				5:  "many",
				11: "many",
				21: "one",
				22: "few",
			},
		},
		{
			code:   "tr",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "other"},
		},
		{
			code:   "zh-Hant",
			forms:  []string{"other"},
			probes: map[int]string{0: "other", 1: "other", 2: "other"},
		},
		{
			code:   "nl",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "other"},
		},
		{
			code:   "id",
			forms:  []string{"other"},
			probes: map[int]string{0: "other", 1: "other", 2: "other"},
		},
		{
			code:   "fa",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "one", 1: "one", 2: "other"},
		},
		{
			code:   "vi",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "one", 1: "one", 2: "other"},
		},
		{
			code:   "pt-PT",
			forms:  []string{"one", "many", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "other", 1000000: "many"},
		},
		{
			code:   "cs",
			forms:  []string{"one", "few", "many", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "few", 4: "few", 5: "other"},
		},
		{
			code:   "sv",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "other"},
		},
		{
			code:   "he",
			forms:  []string{"one", "two", "other"},
			probes: map[int]string{0: "other", 1: "one", 2: "two", 3: "other"},
		},
		{
			code:   "bn",
			forms:  []string{"one", "other"},
			probes: map[int]string{0: "one", 1: "one", 2: "other"},
		},
		{
			code:   "th",
			forms:  []string{"other"},
			probes: map[int]string{0: "other", 1: "other", 2: "other"},
		},
		{
			code:   "ro",
			forms:  []string{"one", "few", "other"},
			probes: map[int]string{0: "few", 1: "one", 2: "few", 19: "few", 20: "other", 101: "few"},
		},
	}

	for _, tc := range tests {
		t.Run(string(tc.code), func(t *testing.T) {
			resetLocalizationForTest(t)
			pluralMessage := make(map[string]string, len(tc.forms))
			for _, form := range tc.forms {
				pluralMessage[form] = form + " {{.Count}}"
			}
			catalogData, err := json.Marshal(map[string]any{
				"selection.files": pluralMessage,
			})
			if err != nil {
				t.Fatalf("marshal %s catalog fixture: %v", tc.code, err)
			}

			testFS := fstest.MapFS{
				"translation/en.json": {
					Data: []byte(`{"selection.files":{"one":"one {{.Count}}","other":"other {{.Count}}"}}`),
				},
				"translation/" + string(tc.code) + ".json": {
					Data: catalogData,
				},
			}
			if err := loadTranslationsFromFS(testFS); err != nil {
				t.Fatalf("loadTranslationsFromFS(%s) returned error: %v", tc.code, err)
			}
			if err := setActiveLanguage(tc.code); err != nil {
				t.Fatalf("setActiveLanguage(%s) returned error: %v", tc.code, err)
			}
			if got := activeLanguage(); got != tc.code {
				t.Fatalf("activeLanguage = %q; want %q", got, tc.code)
			}

			for count, wantForm := range tc.probes {
				got := trn("selection.files", "fallback {{.Count}}", count, map[string]any{"Count": count})
				want := fmt.Sprintf("%s %d", wantForm, count)
				if got != want {
					t.Errorf("%s plural for %d = %q; want %q", tc.code, count, got, want)
				}
			}
		})
	}
}
