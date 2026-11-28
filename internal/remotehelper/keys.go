package remotehelper

import (
	"unicode/utf8"
)

// Keys arrive from the technician's browser as KeyboardEvent.code -- the
// physical key, whatever the technician's own layout -- and are pressed on
// the device as the X11 keysym that key produces on a US layout, unshifted.
// Shift and the other modifiers travel as keys of their own, so Shift+a is
// the person's 'A' exactly as if it were typed there. This is how VNC-style
// tools avoid a character typed on one layout landing as another on the
// device; the cost is that a technician on a non-US layout types by position.

var codeKeysyms = map[string]uint32{
	"Escape": 0xff1b, "Tab": 0xff09, "Backspace": 0xff08, "Enter": 0xff0d, "NumpadEnter": 0xff8d,
	"Space": 0x20, "Delete": 0xffff, "Insert": 0xff63, "Home": 0xff50, "End": 0xff57,
	"PageUp": 0xff55, "PageDown": 0xff56, "ArrowLeft": 0xff51, "ArrowUp": 0xff52,
	"ArrowRight": 0xff53, "ArrowDown": 0xff54, "CapsLock": 0xffe5, "PrintScreen": 0xff61,
	"ScrollLock": 0xff14, "Pause": 0xff13, "ContextMenu": 0xff67, "NumLock": 0xff7f,
	"ShiftLeft": 0xffe1, "ShiftRight": 0xffe2, "ControlLeft": 0xffe3, "ControlRight": 0xffe4,
	"AltLeft": 0xffe9, "AltRight": 0xffea, "MetaLeft": 0xffeb, "MetaRight": 0xffec,
	"Minus": '-', "Equal": '=', "BracketLeft": '[', "BracketRight": ']', "Backslash": '\\',
	"Semicolon": ';', "Quote": '\'', "Backquote": '`', "Comma": ',', "Period": '.', "Slash": '/',
	"IntlBackslash": '\\',
	"NumpadDivide":  0xffaf, "NumpadMultiply": 0xffaa, "NumpadSubtract": 0xffad,
	"NumpadAdd": 0xffab, "NumpadDecimal": 0xffae,
}

func init() {
	for c := 'A'; c <= 'Z'; c++ {
		codeKeysyms["Key"+string(c)] = uint32(c - 'A' + 'a')
	}
	for d := '0'; d <= '9'; d++ {
		codeKeysyms["Digit"+string(d)] = uint32(d)
		codeKeysyms["Numpad"+string(d)] = 0xffb0 + uint32(d-'0')
	}
	for f := 1; f <= 12; f++ {
		codeKeysyms["F"+itoa(f)] = 0xffbe + uint32(f-1)
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

// KeysymFor maps a browser key event to an X11 keysym, or 0 for a key it
// does not know. code wins; key is the fallback for a single character the
// code table lacks (a key on a layout with no US position).
func KeysymFor(code, key string) uint32 {
	if ks, ok := codeKeysyms[code]; ok {
		return ks
	}
	if utf8.RuneCountInString(key) == 1 {
		r, _ := utf8.DecodeRuneInString(key)
		switch {
		case r >= 0x20 && r <= 0x7e, r >= 0xa0 && r <= 0xff:
			return uint32(r)
		case r > 0xff:
			return 0x01000000 + uint32(r)
		}
	}
	return 0
}
