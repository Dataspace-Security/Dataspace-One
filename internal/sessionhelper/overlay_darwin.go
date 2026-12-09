//go:build darwin

package sessionhelper

import (
	"context"
	"os/exec"
	"sync"
)

// macOverlay draws the screen watermark with osascript's JavaScript bridge
// to AppKit (jxaOverlay): one borderless, transparent, click-through window
// per screen at screen-saver level, on every Space, with the line tiled
// across it and the time redrawn every 30 s. The helper starts the script
// to show the watermark and ends it to hide it.
//
// Not verified on macOS: this compiles for darwin on every change; the
// script is the standard AppKit recipe for an overlay window.
type macOverlay struct {
	mu     sync.Mutex
	text   string
	cancel context.CancelFunc
}

func newOverlay() Overlay { return &macOverlay{} }

func (o *macOverlay) Show(text string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cancel != nil && o.text == text {
		return
	}
	if o.cancel != nil {
		o.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.text, o.cancel = text, cancel
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e", jxaOverlay, text) // #nosec G204 -- a fixed program and script; the text is an argument
	if err := cmd.Start(); err != nil {
		cancel()
		o.cancel = nil
		return
	}
	go func() { _ = cmd.Wait() }()
}

func (o *macOverlay) Hide() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cancel != nil {
		o.cancel()
		o.cancel = nil
	}
}

// jxaOverlay takes the line as its argument and runs until killed.
const jxaOverlay = `
function run(argv) {
  ObjC.import('Cocoa');
  var base = argv.length > 0 ? argv[0] : '';
  var app = $.NSApplication.sharedApplication;
  app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
  var fmt = $.NSDateFormatter.alloc.init;
  fmt.dateFormat = 'yyyy-MM-dd HH:mm';
  function line() { return base + ' · ' + fmt.stringFromDate($.NSDate.date).js; }
  var labels = [];
  var screens = $.NSScreen.screens;
  for (var i = 0; i < screens.count; i++) {
    var f = screens.objectAtIndex(i).frame;
    var w = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(f, $.NSWindowStyleMaskBorderless, $.NSBackingStoreBuffered, false);
    w.opaque = false;
    w.backgroundColor = $.NSColor.clearColor;
    w.ignoresMouseEvents = true;
    w.hasShadow = false;
    w.level = $.NSScreenSaverWindowLevel;
    w.collectionBehavior = $.NSWindowCollectionBehaviorCanJoinAllSpaces | $.NSWindowCollectionBehaviorStationary | $.NSWindowCollectionBehaviorFullScreenAuxiliary;
    w.sharingType = $.NSWindowSharingReadOnly;
    var view = w.contentView;
    for (var y = 60, row = 0; y < f.size.height; y += 180, row++) {
      for (var x = (row % 2) ? -200 : 40; x < f.size.width; x += 560) {
        var l = $.NSTextField.labelWithString(line());
        l.font = $.NSFont.systemFontOfSize(16);
        l.textColor = $.NSColor.colorWithCalibratedWhiteAlpha(0.45, 0.35);
        l.setFrame($.NSMakeRect(x, y, 520, 24));
        view.addSubview(l);
        labels.push(l);
      }
    }
    w.orderFrontRegardless;
  }
  while (true) {
    $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(30));
    var s = line();
    for (var k = 0; k < labels.length; k++) { labels[k].stringValue = s; }
  }
}
`
