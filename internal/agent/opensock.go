package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

// The local "open an encrypted file" protocol. The caller (dssone-agent
// open, run as the user) sends the .dssenc bytes and half-closes; the agent
// answers with frames of plaintext ([uint32 length][bytes]), then a final
// frame of length endFrame followed by a JSON openStatus. Plaintext arrives
// before the final authentication check: the caller keeps it only when the
// status says ok.
const endFrame = ^uint32(0)

type openStatus struct {
	OK    bool   `json:"ok"`
	Name  string `json:"name,omitempty"`
	Error string `json:"error,omitempty"`
}

type frameWriter struct{ w io.Writer }

func (f frameWriter) Write(p []byte) (int, error) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(p))) // #nosec G115 -- at most one 64 KB chunk
	if _, err := f.w.Write(l[:]); err != nil {
		return 0, err
	}
	return f.w.Write(p)
}

func writeStatus(w io.Writer, st openStatus) error {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], endFrame)
	if _, err := w.Write(l[:]); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(st)
}

// OpenEncrypted asks the running agent at socketPath to open the encrypted
// file read from in, writing the plaintext to out. It returns the original
// file name. On any error out must be discarded.
func OpenEncrypted(socketPath string, in io.Reader, out io.Writer) (string, error) {
	c, err := net.Dial("unix", socketPath)
	if err != nil {
		return "", fmt.Errorf("the DSS ONE agent is not running here, or this system cannot open encrypted files: %w", err)
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	errc := make(chan error, 1)
	go func() {
		_, err := io.Copy(uc, in)
		_ = uc.CloseWrite()
		errc <- err
	}()
	var l [4]byte
	for {
		if _, err := io.ReadFull(uc, l[:]); err != nil {
			return "", errors.New("the agent ended the exchange early")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n == endFrame {
			break
		}
		if n > 1<<20 {
			return "", errors.New("the agent sent a malformed reply")
		}
		if _, err := io.CopyN(out, uc, int64(n)); err != nil {
			return "", err
		}
	}
	var st openStatus
	if err := json.NewDecoder(io.LimitReader(uc, 4096)).Decode(&st); err != nil {
		return "", errors.New("the agent sent a malformed reply")
	}
	if err := <-errc; err != nil {
		return "", err
	}
	if !st.OK {
		return "", errors.New(st.Error)
	}
	return st.Name, nil
}
