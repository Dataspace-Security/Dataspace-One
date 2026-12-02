package doctor

import (
	"fmt"
	"strings"
)

func repairError(out []byte, err error) error {
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return err
	}
	return fmt.Errorf("%s", msg)
}
