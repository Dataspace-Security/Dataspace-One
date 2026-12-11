//go:build !windows && !darwin

package extract

func nativeOCRCapabilities() OCRCapabilities {
	return OCRCapabilities{
		Engine:       "native",
		Available:    false,
		OfflineReady: false,
	}
}
