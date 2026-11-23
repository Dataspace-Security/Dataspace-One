//go:build !windows && !darwin

package origin

// readMarks has nothing to read on Linux and the BSDs: there is no standard
// mark a browser leaves on a download. Some desktops write the
// user.xdg.origin.url extended attribute, but Chrome and Firefox on Linux do
// not, so reading it would make a source_domains rule fire on the minority of
// files that happen to carry it and stay silent on the rest -- worse than
// saying plainly that the condition does not apply here.
func readMarks(string) []string { return nil }
