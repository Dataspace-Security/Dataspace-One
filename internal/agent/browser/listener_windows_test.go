//go:build windows

package browser

import (
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// DLP-8: a connection on the browser pipe is attributed to the connecting
// process's token user, not to the agent's own account.
func TestPipeClientIsTheConnectingProcess(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\dssone-browser-test-%d`, time.Now().UnixNano())
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	l := &pipeAuthListener{Listener: ln, log: slog.Default()}

	timeout := 5 * time.Second
	go func() {
		if c, err := winio.DialPipe(name, &timeout); err == nil {
			defer c.Close()
			time.Sleep(2 * time.Second)
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, ok := PeerOf(c)
	if !ok {
		t.Fatal("no peer")
	}
	if int(p.PID) != os.Getpid() {
		t.Errorf("pid = %d, want %d", p.PID, os.Getpid())
	}
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if p.SID != tu.User.Sid.String() {
		t.Errorf("sid = %s, want %s", p.SID, tu.User.Sid.String())
	}
	if p.User == "" {
		t.Error("no account name resolved")
	}
}
