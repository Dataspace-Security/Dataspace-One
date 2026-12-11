//go:build darwin

package extract

func nativeOCRCapabilities() OCRCapabilities {
	return OCRCapabilities{
		Engine:             "vision",
		Available:          true,
		SupportedLanguages: []string{"en-US"},
		OfflineReady:       true,
	}
}
