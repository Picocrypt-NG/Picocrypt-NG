package ui

type LanguageCode string

type LanguageOption struct {
	Code        LanguageCode
	Name        string
	ButtonLabel string
}

const (
	languagePreferenceKey         = "ui.language"
	extendedLanguagePreferenceKey = "ui.language.extended"
)

var knownLanguageOptions = []LanguageOption{
	{Code: "en", Name: "English"},
	{Code: "ru", Name: "Русский"},
	{Code: "de", Name: "Deutsch"},
	{Code: "fr", Name: "Français"},
	{Code: "it", Name: "Italiano"},
	{Code: "es", Name: "Español"},
	{Code: "zh-Hans", Name: "简体中文", ButtonLabel: "zh"},
	{Code: "hi", Name: "हिन्दी"},
	{Code: "ko", Name: "한국어"},
	{Code: "ar", Name: "العربية"},
	{Code: "ca", Name: "Català"},
	{Code: "et", Name: "Eesti"},
	{Code: "fi", Name: "Suomi"},
	{Code: "pt-BR", Name: "Português (Brasil)", ButtonLabel: "pt"},
	{Code: "ja", Name: "日本語"},
	{Code: "pl", Name: "Polski"},
	{Code: "uk", Name: "Українська"},
	{Code: "tr", Name: "Türkçe"},
	{Code: "zh-Hant", Name: "繁體中文", ButtonLabel: "zh"},
	{Code: "nl", Name: "Nederlands"},
	{Code: "id", Name: "Bahasa Indonesia"},
	{Code: "fa", Name: "فارسی"},
	{Code: "vi", Name: "Tiếng Việt"},
	{Code: "pt-PT", Name: "Português (Portugal)", ButtonLabel: "pt"},
	{Code: "cs", Name: "Čeština"},
	{Code: "sv", Name: "Svenska"},
	{Code: "he", Name: "עברית"},
	{Code: "bn", Name: "বাংলা"},
	{Code: "th", Name: "ไทย"},
	{Code: "ro", Name: "Română"},
}

func languageButtonLabel(code LanguageCode) string {
	for _, option := range knownLanguageOptions {
		if option.Code != code {
			continue
		}
		if option.ButtonLabel != "" {
			return option.ButtonLabel
		}
		break
	}
	return string(code)
}

func bundledLanguageOptions() []LanguageOption {
	loaded := localizationState.loadedCodes()
	options := make([]LanguageOption, 0, len(knownLanguageOptions))
	for _, opt := range knownLanguageOptions {
		if loaded[opt.Code] {
			options = append(options, opt)
		}
	}
	return options
}
