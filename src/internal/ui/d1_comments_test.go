package ui

import (
	"Picocrypt-NG/internal/app"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func d1CommentAction(t *testing.T, a *App, text string) *widget.Button {
	t.Helper()
	if top := a.Window.Canvas().Overlays().Top(); top != nil {
		for _, object := range test.LaidOutObjects(top) {
			if button, ok := object.(*widget.Button); ok && button.Text == text {
				return button
			}
		}
	}
	t.Fatalf("missing D1 comment confirmation action %q", text)
	return nil
}

func newD1CommentForm(t *testing.T) *App {
	t.Helper()
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.InputFile = "selected.txt"
		a.State.SetStartAction(app.StartActionEncrypt)
		a.refreshAdvanced()
		a.updateUIState()
		if !a.advancedOpen {
			test.Tap(a.advancedToggleBtn)
		}
		if !a.commentsEntry.Disabled() {
			t.Fatal("comments require a valid factor")
		}
		a.State.Keyfiles = []string{"test.factor"}
		a.updateUIState()
		if a.commentsEntry.Disabled() {
			t.Fatal("normal comment is not editable with a keyfile")
		}
	})
	return a
}

func TestD1CommentsRequireExplicitDiscardBeforeNormal(t *testing.T) {
	a := newD1CommentForm(t)
	const note = "private D1 note"
	fyne.DoAndWait(func() {
		a.commentsEntry.SetText("draft")
		test.Tap(a.deniabilityCheck)
		if a.commentsEntry.Disabled() || a.commentsEntry.Text != "draft" ||
			a.commentsLabel.Text != tr("comments.d1_label", "Encrypted comments (D1)") ||
			a.commentsEntry.PlaceHolder != tr("comments.d1_placeholder", "Encrypted comment; available after verification.") {
			t.Fatal("D1 must keep the existing comment editable and indicate encryption")
		}
		a.commentsEntry.SetText("")
		test.Type(a.commentsEntry, note)
		test.Tap(a.deniabilityCheck)
		stay := d1CommentAction(t, a, tr("dialog.d1_comment.stay", "Stay in D1"))
		if !a.deniabilityCheck.Checked || !a.State.Deniability {
			t.Fatal("an unconfirmed switch must not select the public writer")
		}
		test.Tap(stay)
		if !a.State.Deniability || a.State.Comments != note || a.commentsEntry.Text != note {
			t.Fatal("staying in D1 discarded the encrypted draft")
		}
		test.Tap(a.deniabilityCheck)
		discard := d1CommentAction(t, a, tr("dialog.d1_comment.clear", "Clear and switch"))
		test.Tap(discard)
		a.commentsEntry.Undo()
		in, err := a.captureOperationInput(a.State.Snapshot())
		if err != nil || in.deniability || in.comments != "" || a.commentsEntry.Text != "" ||
			a.deniabilityCheck.Checked || a.commentsEntry.Disabled() || a.Window.Canvas().Overlays().Top() != nil {
			t.Fatal("the public writer or its undo history retained the private comment")
		}
	})
}

func TestD1CommentSwitchRespectsEmptyTextAndReset(t *testing.T) {
	a := newD1CommentForm(t)
	fyne.DoAndWait(func() {
		test.Tap(a.deniabilityCheck)
		test.Type(a.commentsEntry, "x")
		a.commentsEntry.TypedKey(&fyne.KeyEvent{Name: fyne.KeyBackspace})
		test.Tap(a.deniabilityCheck)
		if a.State.Deniability || a.Window.Canvas().Overlays().Top() != nil {
			t.Fatal("switching without a comment should not prompt")
		}
		a.commentsEntry.Undo()
		if a.commentsEntry.Text != "" || a.State.Comments != "" {
			t.Fatal("undo restored a manually erased D1 comment in Normal mode")
		}
		test.Tap(a.deniabilityCheck)
		a.commentsEntry.SetText(" ")
		test.Tap(a.deniabilityCheck)
		discard := d1CommentAction(t, a, tr("dialog.d1_comment.clear", "Clear and switch"))
		a.resetUI()
		if a.Window.Canvas().Overlays().Top() != nil {
			t.Fatal("reset kept a stale confirmation open")
		}
		a.State.Mode = "encrypt"
		a.State.InputFile = "other.txt"
		a.State.Deniability = true
		a.refreshAdvanced()
		a.commentsEntry.SetText("second draft")
		test.Tap(discard)
		if !a.State.Deniability || a.State.Comments != "second draft" {
			t.Fatal("a stale confirmation changed a different selection")
		}
	})
}
