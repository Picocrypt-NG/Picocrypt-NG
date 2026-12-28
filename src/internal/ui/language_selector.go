package ui

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
	"golang.org/x/text/unicode/norm"
)

type languageSelector struct {
	owner  *App
	button *widget.Button
}

func newLanguageSelector(owner *App) *languageSelector {
	selector := &languageSelector{owner: owner}
	selector.button = widget.NewButton(languageButtonLabel(activeLanguage()), func() {
		if owner == nil || owner.Window == nil {
			return
		}
		selector.show(owner.Window.Canvas())
	})
	selector.button.Importance = widget.LowImportance
	return selector
}

func (s *languageSelector) object() fyne.CanvasObject {
	if s == nil || s.button == nil {
		return container.NewHBox()
	}
	return s.button
}

func (s *languageSelector) refresh() {
	if s == nil || s.button == nil {
		return
	}
	s.button.SetText(languageButtonLabel(activeLanguage()))
	s.button.Refresh()
}

// Search normalization applies only to language names and tags, never to credentials.
func languageSearchText(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "_", "-")))
	return strings.Map(func(r rune) rune {
		if r >= 0x300 && r <= 0x36f {
			return -1
		}
		return r
	}, norm.NFD.String(value))
}

func (s *languageSelector) menu(query string) *fyne.Menu {
	options := bundledLanguageOptions()
	current := activeLanguage()
	query = languageSearchText(query)
	names := display.Tags(language.Make(string(current)))
	items := make([]*fyne.MenuItem, 0, len(options))
	for _, option := range options {
		code := option.Code
		if query != "" {
			tag := language.Make(string(code))
			aliases := []string{option.Name, names.Name(tag), display.English.Tags().Name(tag)}
			if !strings.HasPrefix(languageSearchText(string(code)), query) &&
				!strings.Contains(languageSearchText(strings.Join(aliases, " ")), query) {
				continue
			}
		}
		item := fyne.NewMenuItem(option.Name, func() {
			if s.owner == nil {
				_ = setActiveLanguage(code)
				s.refresh()
				return
			}
			_ = s.owner.SwitchLanguage(code)
		})
		item.Checked = code == current
		items = append(items, item)
	}
	return fyne.NewMenu(tr("language.menu", "Language"), items...)
}

type languageSearchEntry struct {
	widget.Entry
	dismiss func()
	move    func(int)
}

func (e *languageSearchEntry) TypedKey(key *fyne.KeyEvent) {
	switch key.Name {
	case fyne.KeyEscape:
		e.dismiss()
	case fyne.KeyDown:
		e.move(1)
	case fyne.KeyUp:
		e.move(-1)
	default:
		e.Entry.TypedKey(key)
	}
}

type languageResultButton struct {
	widget.Button
	search  *languageSearchEntry
	onFocus func()
}

func (b *languageResultButton) FocusGained() {
	b.Button.FocusGained()
	b.onFocus()
}

func (b *languageResultButton) TypedKey(key *fyne.KeyEvent) {
	switch key.Name {
	case fyne.KeyEscape, fyne.KeyUp, fyne.KeyDown:
		b.search.TypedKey(key)
	case fyne.KeyEnter, fyne.KeyReturn:
		b.OnTapped()
	default:
		b.Button.TypedKey(key)
	}
}

func (s *languageSelector) show(canvas fyne.Canvas) {
	search := &languageSearchEntry{}
	search.ExtendBaseWidget(search)
	search.SetPlaceHolder(tr("language.search", "Search languages"))
	rows := container.NewVBox()
	scroll := container.NewVScroll(rows)
	popup := widget.NewPopUp(container.NewBorder(search, nil, nil, nil, scroll), canvas)
	search.dismiss = popup.Hide
	var buttons []*languageResultButton
	index := -1
	highlight := func(next int) {
		if index >= 0 {
			buttons[index].Importance = widget.LowImportance
			buttons[index].Refresh()
		}
		index = next
		b := buttons[index]
		b.Importance = widget.MediumImportance
		b.Refresh()
		top := b.Position().Y
		bottom := top + b.Size().Height
		if top < scroll.Offset.Y {
			scroll.ScrollToOffset(fyne.NewPos(0, top))
		} else if bottom > scroll.Offset.Y+scroll.Size().Height {
			scroll.ScrollToOffset(fyne.NewPos(0, bottom-scroll.Size().Height))
		}
	}
	search.move = func(delta int) {
		if len(buttons) == 0 {
			return
		}
		next := min(max(0, index+delta), len(buttons)-1)
		if canvas.Focused() == search {
			highlight(next)
		} else {
			canvas.Focus(buttons[next])
		}
	}
	search.OnChanged = func(query string) {
		index = -1
		buttons = nil
		rows.RemoveAll()
		for i, item := range s.menu(query).Items {
			b := &languageResultButton{search: search, onFocus: func() { highlight(i) }}
			b.ExtendBaseWidget(b)
			b.Text = item.Label
			b.OnTapped = func() {
				popup.Hide()
				item.Action()
			}
			b.Importance = widget.LowImportance
			b.Alignment = widget.ButtonAlignLeading
			if item.Checked {
				b.SetIcon(theme.ConfirmIcon())
			}
			buttons = append(buttons, b)
			rows.Add(b)
		}
		if len(buttons) == 0 {
			rows.Add(widget.NewLabel(tr("language.empty", "No languages found")))
		}
		scroll.SetMinSize(fyne.NewSize(246, min(rows.MinSize().Height, 320, canvas.Size().Height*0.6)))
		popup.Resize(popup.MinSize())
		scroll.ScrollToTop()
	}
	search.OnSubmitted = func(query string) {
		if index >= 0 {
			buttons[index].OnTapped()
		} else if len(buttons) > 0 && strings.TrimSpace(query) != "" {
			buttons[0].OnTapped()
		}
	}
	search.OnChanged("")
	popup.ShowAtRelativePosition(fyne.NewPos(0, s.button.Size().Height), s.button)
	canvas.Focus(search)
}
