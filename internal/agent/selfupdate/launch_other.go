//go:build !linux && !windows && !darwin

package selfupdate

import "errors"

func launchInstaller(Job) error {
	return errors.New("selfupdate: package installs are not supported on this system")
}
