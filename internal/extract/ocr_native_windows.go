//go:build windows

package extract

func nativeOCRCapabilities() OCRCapabilities {
	return OCRCapabilities{
		Engine:             "winrt",
		Available:          true,
		SupportedLanguages: []string{"en-US"},
		OfflineReady:       true,
	}
}
