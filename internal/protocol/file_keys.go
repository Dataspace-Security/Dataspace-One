package protocol

// FileKeysPath serves the workspace's file keys to an enrolled device
// (mTLS), for the encrypt verdict (internal/filecrypt).
const FileKeysPath = "/api/agent/v1/file-keys"

// FileKeys is the response: every key, current first. A device encrypts
// with Current and opens files with any of them. It keeps them only
// encrypted at rest under its own key.
type FileKeys struct {
	Current string    `json:"current"`
	Keys    []FileKey `json:"keys"`
}

// FileKey is one key; Key is the 32 bytes.
type FileKey struct {
	ID  string `json:"id"`
	Key []byte `json:"key"`
}
