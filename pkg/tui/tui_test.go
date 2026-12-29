package tui

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestStripANSIAndVisibleWidth(t *testing.T) {
	th := NewTheme(true, true)
	styled := th.Accent("ad-corp") + " " + th.Ok("✓") + " " + th.Warn("❯")
	if got := StripANSI(styled); got != "ad-corp ✓ ❯" {
		t.Fatalf("StripANSI mismatch: got %q", got)
	}
	if got := VisibleWidth(styled); got != 11 {
		t.Fatalf("VisibleWidth mismatch: got %d, want 11", got)
	}
}

func TestTruncateANSIAndUTF8(t *testing.T) {
	th := NewTheme(true, true)
	s := th.Accent("héllo-wörld")
	tr := Truncate(s, 6)

	if VisibleWidth(tr) != 6 {
		t.Fatalf("expected VisibleWidth=6, got %d (%q)", VisibleWidth(tr), tr)
	}
	if StripANSI(tr) != "héllo…" {
		t.Fatalf("expected stripped %q, got %q", "héllo…", StripANSI(tr))
	}
	if !strings.HasSuffix(tr, "\x1b[0m") {
		t.Fatalf("expected ANSI reset suffix in %q", tr)
	}

	if got := Truncate("abc", 1); got != "…" {
		t.Fatalf("Truncate(1) = %q, want …", got)
	}
	if got := Truncate("abc", 0); got != "" {
		t.Fatalf("Truncate(0) = %q, want empty", got)
	}
}

func TestColorEnvFallbacks(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm-256color")
	if ColorEnabled(os.Stdout) {
		t.Fatal("expected ColorEnabled=false when NO_COLOR is set")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ColorEnabled(os.Stdout) {
		t.Fatal("expected ColorEnabled=false when TERM=dumb")
	}

	// Non-TTY regular file must return false for IsTTY and ColorEnabled.
	f, err := os.CreateTemp(t.TempDir(), "nontty")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("TERM", "xterm-256color")
	if IsTTY(f) {
		t.Fatal("expected IsTTY=false for regular file")
	}
	if ColorEnabled(f) {
		t.Fatal("expected ColorEnabled=false for non-TTY file")
	}

	t.Setenv("COLORTERM", "truecolor")
	if !TrueColorEnabled() {
		t.Fatal("expected TrueColorEnabled=true for COLORTERM=truecolor")
	}
	t.Setenv("COLORTERM", "24bit")
	if !TrueColorEnabled() {
		t.Fatal("expected TrueColorEnabled=true for COLORTERM=24bit")
	}
	t.Setenv("COLORTERM", "")
	if TrueColorEnabled() {
		t.Fatal("expected TrueColorEnabled=false when COLORTERM is empty")
	}
}

func TestPaletteModes(t *testing.T) {
	plain := PlainTheme()
	if plain.Badge("ASK", "warn") != "ASK" {
		t.Fatalf("plain badge should not emit ANSI: %q", plain.Badge("ASK", "warn"))
	}
	if got := Rule(10, plain); got != "----------" {
		t.Fatalf("plain Rule(10) = %q", got)
	}

	tc := NewTheme(true, true)
	if !strings.Contains(tc.Accent("x"), "\x1b[38;2;169;184;198m") {
		t.Fatalf("expected TrueColor SGR for accent, got %q", tc.Accent("x"))
	}
	if !strings.Contains(tc.Surface("x"), "\x1b[48;2;16;16;16;") {
		t.Fatalf("expected TrueColor SGR for surface, got %q", tc.Surface("x"))
	}

	c256 := NewTheme(true, false)
	if !strings.Contains(c256.Ok("x"), "\x1b[38;5;151m") {
		t.Fatalf("expected 256-color SGR for ok, got %q", c256.Ok("x"))
	}
}

func TestTableResponsiveWidths(t *testing.T) {
	tbl := Table{
		Theme: NewTheme(true, true),
		Columns: []Column{
			{Header: "NAME", Priority: P0, MinWidth: 8, MaxWidth: 16},
			{Header: "STATE", Priority: P0, MinWidth: 7, MaxWidth: 10},
			{Header: "IMAGE", Priority: P1, MinWidth: 12, MaxWidth: 24},
			{Header: "PROFILE", Priority: P2, MinWidth: 10, MaxWidth: 16},
			{Header: "FEATURES", Priority: P1, MinWidth: 10, MaxWidth: 22},
			{Header: "COUNT", Priority: P2, MinWidth: 5, MaxWidth: 6, RightAlign: true},
		},
		Rows: [][]string{
			{"ad-corp", "running", "aits/ad:latest", "local/ad-lab", "vpn:corp.ovpn,log", "142"},
			{"web-bounty", "running", "aits/web:latest", "local/web-std", "gui:wayland,log", "9"},
			{"osint-recon", "stopped", "aits/osint:latest", "local/osint", "-", "0"},
		},
	}

	for _, width := range []int{120, 80, 60} {
		lines := tbl.RenderLines(width)
		if len(lines) != 5 {
			t.Fatalf("width=%d: expected 5 lines (header + rule + 3 rows), got %d", width, len(lines))
		}
		for i, line := range lines {
			if vw := VisibleWidth(line); vw > width {
				t.Fatalf("width=%d line %d exceeds width: VisibleWidth=%d line=%q", width, i, vw, StripANSI(line))
			}
		}
	}

	// At 60 cols, rightmost P2 column (COUNT) is dropped so remaining columns fit.
	header60 := StripANSI(tbl.RenderLines(60)[0])
	if strings.Contains(header60, "COUNT") {
		t.Fatalf("expected P2 column COUNT dropped at 60 cols, got header %q", header60)
	}
	if !strings.Contains(header60, "NAME") || !strings.Contains(header60, "STATE") {
		t.Fatalf("expected P0 columns preserved at 60 cols, got header %q", header60)
	}

	// At 45 cols, all P2 columns (PROFILE, COUNT) are dropped.
	header45 := StripANSI(tbl.RenderLines(45)[0])
	if strings.Contains(header45, "PROFILE") || strings.Contains(header45, "COUNT") {
		t.Fatalf("expected all P2 columns dropped at 45 cols, got header %q", header45)
	}

	// Plain mode omits decorative rule.
	plainTbl := tbl
	plainTbl.Theme = PlainTheme()
	plainLines := plainTbl.RenderLines(80)
	if len(plainLines) != 4 {
		t.Fatalf("plain table: expected 4 lines (no rule), got %d", len(plainLines))
	}
	for _, line := range plainLines {
		if strings.Contains(line, "─") || strings.Contains(line, "\x1b[") {
			t.Fatalf("plain table emitted decoration/ANSI: %q", line)
		}
	}

	// DetectRenderContext & RenderTable on non-TTY writer respect $COLUMNS and stay plain.
	t.Setenv("COLUMNS", "60")
	var buf bytes.Buffer
	th, cols, isTTY := DetectRenderContext(&buf)
	if isTTY || th.Color() || cols != 60 {
		t.Fatalf("DetectRenderContext(bytes.Buffer) = (color=%v, cols=%d, isTTY=%v), want (false, 60, false)", th.Color(), cols, isTTY)
	}
	RenderTable(&buf, tbl.Columns, tbl.Rows)
	out := buf.String()
	if strings.Contains(out, "COUNT") || !strings.Contains(out, "ad-corp") || strings.Contains(out, "\x1b[") {
		t.Fatalf("RenderTable unexpected output at 60 cols:\n%s", out)
	}
}

func TestNoiseMeterAndKVLine(t *testing.T) {
	plain := PlainTheme()
	gotPlain := NoiseMeter(82, 75, 10, plain)
	if gotPlain != "[##########] 82/75" {
		t.Fatalf("plain NoiseMeter = %q, want [##########] 82/75", gotPlain)
	}
	if gotHalf := NoiseMeter(20, 40, 10, plain); gotHalf != "[#####-----] 20/40" {
		t.Fatalf("threshold-scaled NoiseMeter(20, 40) = %q, want [#####-----] 20/40", gotHalf)
	}

	tc := NewTheme(true, true)
	gotErr := NoiseMeter(82, 75, 10, tc)
	if StripANSI(gotErr) != "[██████████] 82/75" {
		t.Fatalf("color NoiseMeter stripped = %q", StripANSI(gotErr))
	}
	if !strings.Contains(gotErr, "212;138;138") {
		t.Fatalf("expected err color for 82/75, got %q", gotErr)
	}

	gotOk := NoiseMeter(20, 75, 10, tc)
	if !strings.Contains(gotOk, "158;197;168") {
		t.Fatalf("expected ok color for 20/75, got %q", gotOk)
	}

	gotWarn := NoiseMeter(50, 75, 10, tc)
	if !strings.Contains(gotWarn, "212;185;130") {
		t.Fatalf("expected warn color for 50/75, got %q", gotWarn)
	}

	gotZero := NoiseMeter(0, 0, 10, tc)
	if strings.Contains(gotZero, "158;197;168") || !strings.Contains(gotZero, "168;168;168") {
		t.Fatalf("expected muted color (not Ok) for 0/0, got %q", gotZero)
	}
	gotOverZero := NoiseMeter(5, 0, 10, tc)
	if !strings.Contains(gotOverZero, "212;138;138") || StripANSI(gotOverZero) != "[██████████] 5/0" {
		t.Fatalf("expected err full bar for 5/0, got %q", gotOverZero)
	}

	kv := KVLine("reason", "Noise score 82 exceeds standard threshold (75)", 10, 30, tc)
	if VisibleWidth(kv) > 30 {
		t.Fatalf("KVLine exceeded maxWidth=30: %d (%q)", VisibleWidth(kv), StripANSI(kv))
	}
}

func TestTabNormalizationAndInlineRegion(t *testing.T) {
	if got := VisibleWidth("a\tb"); got != 6 {
		t.Fatalf("VisibleWidth(\"a\\tb\") = %d, want 6", got)
	}
	tr := Truncate("a\tb\tc", 8)
	if strings.ContainsRune(tr, '\t') {
		t.Fatalf("Truncate left raw tab: %q", tr)
	}
	if VisibleWidth(tr) > 8 {
		t.Fatalf("Truncate width %d > 8: %q", VisibleWidth(tr), tr)
	}

	var buf bytes.Buffer
	reg := NewInlineRegion(&buf, PlainTheme(), true)
	reg.Render([]string{"col1\tcol2\tcol3"}, 12)
	if strings.Contains(buf.String(), "\t") {
		t.Fatalf("InlineRegion emitted raw tab: %q", buf.String())
	}
	line := strings.TrimPrefix(strings.TrimSuffix(buf.String(), "\r\n"), "\x1b[?25l")
	if VisibleWidth(line) > 12 {
		t.Fatalf("InlineRegion line exceeded 12 cols: %d (%q)", VisibleWidth(line), line)
	}
}

func TestPickerFooterProtectsMetaOnLongPreview(t *testing.T) {
	longPreview := "export USER='administrator' PASSWORD='********' NT_HASH='********' DOMAIN='CORP.LOCAL' AITS_CRED_ID='c01' EXTRA='very-long-value-here'"
	p := NewPicker(PickerConfig{
		Title:       "aih set creds",
		AllowReveal: true,
		Theme:       PlainTheme(),
		Items: []PickerItem{
			{
				ID:            "c01",
				Columns:       []string{"c01", "administrator"},
				Preview:       longPreview,
				MaskedPreview: longPreview,
			},
		},
	})
	lines := p.renderLines(p.cfg.Items, nil, 0, 0, 5, false, 60)
	footer := lines[len(lines)-1]
	if VisibleWidth(footer) > 60 {
		t.Fatalf("footer exceeded width 60: %d (%q)", VisibleWidth(footer), footer)
	}
	if !strings.HasSuffix(footer, "[Tab:reveal] [1/1]") {
		t.Fatalf("expected protected right-aligned meta in footer, got %q", footer)
	}
}

func TestReadKeyCSIAndUTF8(t *testing.T) {
	input := strings.Join([]string{
		"\x1b[A",    // Up
		"\x1b[B",    // Down
		"\x1b[C",    // Right
		"\x1b[D",    // Left
		"\x1b[3~",   // Delete (must NOT leak [3~)
		"\x1b[99~",  // Unknown CSI (must NOT leak [99~)
		"\x1bOA",    // SS3 Up
		"\x7f",      // Backspace
		"\x03",      // CtrlC
		"\x0e",      // CtrlN
		"\x10",      // CtrlP
		"\x12",      // CtrlR
		"\x15",      // CtrlU
		"\x1b[5~",   // PageUp
		"\x1b[6~",   // PageDown
		"\x1b[H",    // Home
		"\x1b[F",    // End
		"\r",        // Enter
		"ü",         // 2-byte UTF-8
		"❯",         // 3-byte UTF-8
		"\x1b",      // Bare Esc at EOF
	}, "")

	r := strings.NewReader(input)
	want := []Key{
		{Kind: KeyUp},
		{Kind: KeyDown},
		{Kind: KeyRight},
		{Kind: KeyLeft},
		{Kind: KeyDelete},
		{Kind: KeyNone},
		{Kind: KeyUp},
		{Kind: KeyBackspace},
		{Kind: KeyCtrlC},
		{Kind: KeyCtrlN},
		{Kind: KeyCtrlP},
		{Kind: KeyCtrlR},
		{Kind: KeyCtrlU},
		{Kind: KeyPageUp},
		{Kind: KeyPageDown},
		{Kind: KeyHome},
		{Kind: KeyEnd},
		{Kind: KeyEnter},
		{Kind: KeyRune, Rune: 'ü'},
		{Kind: KeyRune, Rune: '❯'},
		{Kind: KeyEsc},
	}

	for i, w := range want {
		k, err := ReadKey(r)
		if err != nil {
			t.Fatalf("step %d (%s): unexpected error: %v", i, w, err)
		}
		if k != w {
			t.Fatalf("step %d: got %s, want %s", i, k, w)
		}
	}
	if _, err := ReadKey(r); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF at end, got %v", err)
	}
}

func TestPickerRunWithIO(t *testing.T) {
	items := []PickerItem{
		{
			ID:            "c01",
			Columns:       []string{"c01", "adm_jdoe", "@CORP", "nt:8846f7ea"},
			Preview:       "export USER='adm_jdoe' NT_HASH='8846f7ea'",
			MaskedPreview: "export USER='adm_jdoe' NT_HASH='********'",
			SearchText:    "c01 adm_jdoe corp",
		},
		{
			ID:            "c03",
			Columns:       []string{"c03", "svc_sql", "@CORP", "pass: ********"},
			Preview:       "export USER='svc_sql' PASSWORD='S3cr3t!'",
			MaskedPreview: "export USER='svc_sql' PASSWORD='********'",
			SearchText:    "c03 svc_sql corp ümlaut",
		},
		{
			ID:            "c07",
			Columns:       []string{"c07", "svc_backup", "@CORP", "pass: ********"},
			Preview:       "export USER='svc_backup' PASSWORD='Backup!'",
			MaskedPreview: "export USER='svc_backup' PASSWORD='********'",
			SearchText:    "c07 svc_backup corp",
		},
	}

	t.Run("filter UTF-8 backspace nav reveal enter", func(t *testing.T) {
		// Type "sv" (must accept 'v' as literal rune in filter) -> Backspace x2 ->
		// "cü" -> Backspace (removes 'ü' cleanly) -> "orp" => filter="corp" (matches all 3).
		// Then End -> c07, Home -> c01, PageDown -> c07, PageUp -> c01, Down -> c03,
		// Tab -> reveals S3cr3t!, Ctrl+R -> masks, Tab -> reveals again, Enter -> selects c03.
		seq := "sv\x7f\x7fcü\x7forp" + "\x1b[F\x1b[H\x1b[6~\x1b[5~\x1b[B" + "\t\x12\t" + "\r"

		var out bytes.Buffer
		p := NewPicker(PickerConfig{
			Title:       "aih set creds",
			Items:       items,
			AllowReveal: true,
			Theme:       NewTheme(true, true),
		})

		chosen, err := p.RunWithIO(strings.NewReader(seq), &out, 72, 20)
		if err != nil {
			t.Fatalf("RunWithIO error: %v", err)
		}
		if chosen.ID != "c03" {
			t.Fatalf("chosen ID = %q, want c03", chosen.ID)
		}

		rendered := out.String()
		if strings.Contains(rendered, "\x1b[?1049h") {
			t.Fatal("picker must NOT use alt-buffer \\x1b[?1049h")
		}
		if !strings.Contains(rendered, "Tab/Ctrl+R reveal") {
			t.Fatal("expected updated Tab/Ctrl+R reveal hint")
		}
		if !strings.Contains(rendered, "Filter> ") || !strings.Contains(rendered, "sv") {
			t.Fatal("expected 'v' to be typed into filter query")
		}
		if !strings.Contains(rendered, "PASSWORD='********'") {
			t.Fatal("expected masked preview initially")
		}
		if !strings.Contains(rendered, "PASSWORD='S3cr3t!'") {
			t.Fatal("expected revealed preview after pressing Tab/Ctrl+R")
		}
		if !strings.Contains(rendered, "\x1b[J") {
			t.Fatal("expected inline clear sequence \\x1b[J")
		}
		// Verify no rendered line exceeds 72 visible columns.
		for i, line := range strings.Split(rendered, "\r\n") {
			if vw := VisibleWidth(line); vw > 72 {
				t.Fatalf("line %d exceeds width 72: %d (%q)", i, vw, StripANSI(line))
			}
		}
	})

	t.Run("esc cancel", func(t *testing.T) {
		var out bytes.Buffer
		p := NewPicker(PickerConfig{
			Title: "aih set creds",
			Items: items,
			Theme: PlainTheme(),
		})
		_, err := p.RunWithIO(strings.NewReader("\x1b"), &out, 80, 24)
		if !errors.Is(err, ErrCanceled) {
			t.Fatalf("expected ErrCanceled, got %v", err)
		}
	})
}

func TestInlineRegion(t *testing.T) {
	var ttyOut bytes.Buffer
	reg := NewInlineRegion(&ttyOut, NewTheme(true, true), true)
	reg.Render([]string{
		"aits ui  [1s refresh]",
		Rule(40, reg.Theme),
		"ad-corp  running  very-long-line-that-should-be-clamped-to-40-columns",
	}, 40)

	if strings.Contains(ttyOut.String(), "\x1b[?1049h") {
		t.Fatal("InlineRegion must NOT emit alt-buffer escape")
	}
	if !strings.HasPrefix(ttyOut.String(), "\x1b[?25l") {
		t.Fatalf("expected cursor hide \\x1b[?25l on first TTY render, got %q", ttyOut.String())
	}
	for i, line := range strings.Split(strings.TrimSuffix(ttyOut.String(), "\r\n"), "\r\n") {
		if vw := VisibleWidth(line); vw > 40 {
			t.Fatalf("tty line %d exceeded 40 cols: %d", i, vw)
		}
	}

	reg.Render([]string{"updated"}, 40)
	if !strings.Contains(ttyOut.String(), "\r\x1b[3A\x1b[J") {
		t.Fatalf("expected in-place redraw \\r\\x1b[3A\\x1b[J, got %q", ttyOut.String())
	}

	// Identical frame must be deduplicated without emitting extra bytes.
	beforeDedup := ttyOut.Len()
	reg.Render([]string{"updated"}, 40)
	if ttyOut.Len() != beforeDedup {
		t.Fatalf("expected identical frame to be skipped, wrote %d extra bytes", ttyOut.Len()-beforeDedup)
	}

	reg.Clear()
	if !strings.HasSuffix(ttyOut.String(), "\r\x1b[1A\x1b[J\x1b[?25h") {
		t.Fatalf("expected Clear() to emit \\r\\x1b[1A\\x1b[J\\x1b[?25h, got %q", ttyOut.String())
	}

	// After Clear(), rendering the same frame again must re-emit with cursor hide.
	beforeReRender := ttyOut.Len()
	reg.Render([]string{"updated"}, 40)
	if !strings.Contains(ttyOut.String()[beforeReRender:], "\x1b[?25lupdated\r\n") {
		t.Fatalf("expected re-render after Clear() to emit frame and hide cursor, got %q", ttyOut.String()[beforeReRender:])
	}
	reg.Clear()

	// Non-TTY fallback must not emit cursor-up escapes.
	var pipeOut bytes.Buffer
	pipeReg := NewInlineRegion(&pipeOut, PlainTheme(), false)
	pipeReg.Render([]string{"line1", "line2"}, 20)
	pipeReg.Clear()
	if strings.Contains(pipeOut.String(), "\x1b[") {
		t.Fatalf("non-TTY InlineRegion emitted ANSI escape: %q", pipeOut.String())
	}
}

func TestReadKeyUnhandledControlBytesReturnUnknown(t *testing.T) {
	ctrlBytes := []byte{0x01, 0x04, 0x0c, 0x1a}
	r := bytes.NewReader(ctrlBytes)
	for _, b := range ctrlBytes {
		k, err := ReadKey(r)
		if err != nil {
			t.Fatalf("byte 0x%02x: unexpected error: %v", b, err)
		}
		if k.Kind != KeyUnknown || k.Rune != 0 {
			t.Fatalf("byte 0x%02x: got %+v (%s), want KeyUnknown", b, k, k)
		}
	}
}

func TestInlineRegionSanitizesEmbeddedNewlines(t *testing.T) {
	var out bytes.Buffer
	reg := NewInlineRegion(&out, PlainTheme(), true)
	reg.Render([]string{"line1\r\nerr", "line2\nmore\rtext"}, 40)

	if reg.prevLines != 2 {
		t.Fatalf("prevLines = %d, want 2", reg.prevLines)
	}
	got := out.String()
	// Expect exactly 2 lines terminated by \r\n (no extra embedded newlines).
	stripped := strings.TrimPrefix(got, "\x1b[?25l")
	if strings.Count(stripped, "\r\n") != 2 || strings.Count(stripped, "\n") != 2 {
		t.Fatalf("expected exactly 2 CRLF lines after sanitization, got %q", got)
	}
	if !strings.Contains(stripped, "line1 err\r\n") || !strings.Contains(stripped, "line2 more text\r\n") {
		t.Fatalf("expected embedded CR/LF collapsed to single spaces, got %q", stripped)
	}

	// Next render should move up by prevLines == 2.
	out.Reset()
	reg.Render([]string{"ok"}, 40)
	if !strings.HasPrefix(out.String(), "\r\x1b[2A\x1b[J") {
		t.Fatalf("expected cursor-up by 2 lines, got %q", out.String())
	}
}

func TestDetectRenderContextNonTTYFileDefaults120(t *testing.T) {
	t.Setenv("COLUMNS", "")
	f, err := os.CreateTemp(t.TempDir(), "nontty-ctx")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	th, cols, isTTY := DetectRenderContext(f)
	if isTTY || th.Color() || cols != 120 {
		t.Fatalf("DetectRenderContext(non-TTY file) = (color=%v, cols=%d, isTTY=%v), want (false, 120, false)", th.Color(), cols, isTTY)
	}
}
