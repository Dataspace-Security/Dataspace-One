package status

import (
	"errors"
	"strings"
)

// MaxPostmortem is the longest account kept on a resolved status incident.
const MaxPostmortem = 4000

// CleanPostmortem trims a postmortem and refuses an empty one or one past the cap.
func CleanPostmortem(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > MaxPostmortem || strings.ContainsRune(text, 0) {
		return "", errors.New("status: a postmortem needs text, at most 4000 characters")
	}
	return text, nil
}
