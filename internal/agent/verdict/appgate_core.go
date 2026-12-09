package verdict

// Pure half of the Linux app gate: which processes send files off the machine
// by a channel the mount classifier cannot see (Bluetooth, desktop messaging
// apps), and which of their opens are worth deciding. The kernel-facing half
// is appgate_linux.go.
//
// Those apps read the file from the person's own disk, so the gate marks the
// filesystems holding home folders, where every open raises a permission
// event. The prefilter lets every process that is not a listed sender
// through at once; for a sender, the app's own profile, cache and runtime
// files (any hidden path component) and empty files are let through too,
// leaving the opens of a person's documents.

import (
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// appSender is one watched program.
type appSender struct {
	Channel string
	// App is the service, shown and matched as the destination.
	App string
}

// AppSender is appSender for the Windows and macOS samplers
// (internal/agent/appsample): the same table decides there.
type AppSender = appSender

// appSenders maps an executable's name to its channel. The name is the file
// name lower-cased, without ".exe" and without a macOS helper suffix
// ("Slack Helper (Renderer)" is Slack): see exeName. Electron apps run their
// helpers under the same name, so the process that reads an attachment
// matches too. One table for every system: the Linux gate decides opens
// with it, and the Windows and macOS samplers attribute reads with it.
var appSenders = map[string]appSender{
	// Bluetooth (BlueZ OBEX). obexd does the transfer for GNOME's and
	// blueman's send dialogs; the dialogs themselves open the file first.
	"obexd":              {collector.ChannelBluetooth, "bluetooth"},
	"bluetooth-sendto":   {collector.ChannelBluetooth, "bluetooth"},
	"blueman-sendto":     {collector.ChannelBluetooth, "bluetooth"},
	"bluedevil-sendfile": {collector.ChannelBluetooth, "bluetooth"},
	// Windows: the Bluetooth File Transfer wizard reads the file it sends.
	"fsquirt": {collector.ChannelBluetooth, "bluetooth"},
	// macOS: Bluetooth File Exchange, and sharingd, which reads a file
	// sent with AirDrop.
	"bluetooth file exchange": {collector.ChannelBluetooth, "bluetooth"},
	"sharingd":                {collector.ChannelBluetooth, "airdrop"},

	"slack":              {collector.ChannelMessaging, "slack"},
	"teams":              {collector.ChannelMessaging, "teams"},
	"teams-for-linux":    {collector.ChannelMessaging, "teams"},
	"ms-teams":           {collector.ChannelMessaging, "teams"},
	"msteams":            {collector.ChannelMessaging, "teams"},
	"microsoft teams":    {collector.ChannelMessaging, "teams"},
	"discord":            {collector.ChannelMessaging, "discord"},
	"discordptb":         {collector.ChannelMessaging, "discord"},
	"discordcanary":      {collector.ChannelMessaging, "discord"},
	"signal-desktop":     {collector.ChannelMessaging, "signal"},
	"signal":             {collector.ChannelMessaging, "signal"},
	"telegram-desktop":   {collector.ChannelMessaging, "telegram"},
	"telegram":           {collector.ChannelMessaging, "telegram"},
	"whatsapp":           {collector.ChannelMessaging, "whatsapp"},
	"whatsapp-for-linux": {collector.ChannelMessaging, "whatsapp"},
	"whatsdesk":          {collector.ChannelMessaging, "whatsapp"},
	"zapzap":             {collector.ChannelMessaging, "whatsapp"},
	"zoom":               {collector.ChannelMessaging, "zoom"},
	"zoom.real":          {collector.ChannelMessaging, "zoom"},
	"zoom.us":            {collector.ChannelMessaging, "zoom"},
	"skypeforlinux":      {collector.ChannelMessaging, "skype"},
	"element-desktop":    {collector.ChannelMessaging, "element"},
	"element":            {collector.ChannelMessaging, "element"},
	"mattermost-desktop": {collector.ChannelMessaging, "mattermost"},
	"mattermost":         {collector.ChannelMessaging, "mattermost"},
	"rocketchat-desktop": {collector.ChannelMessaging, "rocketchat"},
	"wire-desktop":       {collector.ChannelMessaging, "wire"},
	"viber":              {collector.ChannelMessaging, "viber"},

	// Remote Desktop clients. A client reads a local file when the remote
	// session pulls it through a redirected drive or a pasted file: the
	// file leaves for the remote machine.
	"mstsc":                    {collector.ChannelRDP, "remote desktop"},
	"msrdc":                    {collector.ChannelRDP, "remote desktop"},
	"microsoft remote desktop": {collector.ChannelRDP, "remote desktop"},
	"windows app":              {collector.ChannelRDP, "remote desktop"},
	"xfreerdp":                 {collector.ChannelRDP, "remote desktop"},
	"xfreerdp3":                {collector.ChannelRDP, "remote desktop"},
	"wlfreerdp":                {collector.ChannelRDP, "remote desktop"},
	"sdl-freerdp":              {collector.ChannelRDP, "remote desktop"},
	"remmina":                  {collector.ChannelRDP, "remote desktop"},
	"rdesktop":                 {collector.ChannelRDP, "remote desktop"},

	// File-transfer clients. rsync is left out: it is as often a local
	// backup as a transfer, and a backup is not a file leaving.
	"filezilla":    {collector.ChannelFileTransfer, "ftp"},
	"fzsftp":       {collector.ChannelFileTransfer, "sftp"},
	"winscp":       {collector.ChannelFileTransfer, "sftp"},
	"pscp":         {collector.ChannelFileTransfer, "scp"},
	"psftp":        {collector.ChannelFileTransfer, "sftp"},
	"sftp":         {collector.ChannelFileTransfer, "sftp"},
	"scp":          {collector.ChannelFileTransfer, "scp"},
	"lftp":         {collector.ChannelFileTransfer, "ftp"},
	"ncftp":        {collector.ChannelFileTransfer, "ftp"},
	"ncftpput":     {collector.ChannelFileTransfer, "ftp"},
	"gftp":         {collector.ChannelFileTransfer, "ftp"},
	"ftp":          {collector.ChannelFileTransfer, "ftp"},
	"tnftp":        {collector.ChannelFileTransfer, "ftp"},
	"cyberduck":    {collector.ChannelFileTransfer, "sftp"},
	"duck":         {collector.ChannelFileTransfer, "sftp"},
	"mountainduck": {collector.ChannelFileTransfer, "sftp"},
	"transmit":     {collector.ChannelFileTransfer, "sftp"},
}

// exeName is the key appSenders is looked up by: the executable's file name
// (after the last / or \, so a Windows path splits the same on every
// system), lower-cased, without " (deleted)", ".exe" or a macOS helper
// suffix.
func exeName(exe string) string {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if i := strings.LastIndexAny(exe, `/\`); i >= 0 {
		exe = exe[i+1:]
	}
	name := strings.ToLower(exe)
	name = strings.TrimSuffix(name, ".exe")
	if i := strings.Index(name, " helper"); i > 0 {
		name = name[:i]
	}
	return name
}

// senderOf names the watched program an executable path belongs to.
func senderOf(exe string) (appSender, bool) {
	s, ok := appSenders[exeName(exe)]
	return s, ok
}

// SenderOf is senderOf for the Windows and macOS samplers.
func SenderOf(exe string) (AppSender, bool) { return senderOf(exe) }

// SenderChannels is every channel a program in the table belongs to.
func SenderChannels() []string {
	return []string{collector.ChannelBluetooth, collector.ChannelMessaging,
		collector.ChannelRDP, collector.ChannelFileTransfer}
}

// systemTrees are never a person's documents.
var systemTrees = []string{"/proc/", "/sys/", "/dev/", "/run/", "/usr/", "/etc/", "/var/", "/opt/", "/snap/", "/boot/", "/lib", "/bin/", "/sbin/"}

// appPathWatched reports whether an open of path by a sender is worth a
// decision: an absolute path outside the system trees with no hidden
// component (the app's own ~/.config, ~/.cache, ~/.var/app, ...).
func appPathWatched(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	for _, t := range systemTrees {
		if strings.HasPrefix(path, t) {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

// appRequest is the decision request for a sender opening path.
func appRequest(s appSender, path, exe string, size int64) Request {
	req := Request{
		Channel:    s.Channel,
		Path:       path,
		Size:       size,
		Process:    exe,
		DestDomain: s.App,
	}
	switch s.Channel {
	case collector.ChannelBluetooth:
		// A phone or laptop nearby: most often someone's own device.
		req.Operation, req.DestKind = collector.OpSend, "personal"
	default:
		// The messaging service, remote desktop or file server the app
		// sends to.
		req.Operation, req.DestKind = collector.OpUpload, "external"
	}
	return req
}

// AppRequest is appRequest for the samplers.
func AppRequest(s AppSender, path, exe string, size int64) Request {
	return appRequest(s, path, exe, size)
}

// passwdHomes lists the home folders of people's accounts in an
// /etc/passwd: uid 1000 and up, with a login shell. /home is always
// included, for accounts that come from a directory service.
func passwdHomes(passwd string) []string {
	homes := []string{"/home"}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid := 0
		for _, c := range f[2] {
			if c < '0' || c > '9' {
				uid = -1
				break
			}
			uid = uid*10 + int(c-'0')
		}
		if uid < 1000 || uid == 65534 || strings.HasSuffix(f[6], "nologin") || strings.HasSuffix(f[6], "false") {
			continue
		}
		if strings.HasPrefix(f[5], "/") {
			homes = append(homes, f[5])
		}
	}
	return homes
}

// appGateMounts picks the mounts to mark: the one holding each home folder
// and /tmp (longest mount-point prefix), skipping pseudo filesystems and the
// removable and network mounts the mount enforcer already gates.
func appGateMounts(all []mountPoint, homes []string, removable func(string) bool) []string {
	pseudo := map[string]bool{"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "cgroup": true, "cgroup2": true, "securityfs": true, "debugfs": true, "tracefs": true, "bpf": true, "pstore": true, "autofs": true, "mqueue": true, "hugetlbfs": true, "configfs": true, "fusectl": true, "binfmt_misc": true, "squashfs": true, "overlay": false}
	out := []string{}
	seen := map[string]bool{}
	for _, dir := range append(append([]string(nil), homes...), "/tmp") {
		best := -1
		for i, m := range all {
			p := m.Point
			if p == dir || p == "/" || strings.HasPrefix(dir, strings.TrimSuffix(p, "/")+"/") {
				if best < 0 || len(p) > len(all[best].Point) {
					best = i
				}
			}
		}
		if best < 0 {
			continue
		}
		m := all[best]
		if pseudo[m.FSType] || seen[m.Point] {
			continue
		}
		if _, _, gated := classifyMount(m, removable); gated {
			continue
		}
		seen[m.Point] = true
		out = append(out, m.Point)
	}
	return out
}

// screenshotTools are programs that save screen captures. The desktop
// shells (gnome-shell, kwin, plasmashell) write many files, so theirs count
// only when the path names a screenshot.
var screenshotTools = map[string]bool{
	"gnome-screenshot": true, "spectacle": true, "flameshot": true, "grim": true,
	"ksnip": true, "shutter": true, "xfce4-screenshooter": true, "scrot": true,
	"maim": true, "deepin-screenshot": true, "mate-screenshot": true, "gscreenshot": true,
	"satty": true, "swappy": true, "import": true,
}

var screenshotShells = map[string]bool{"gnome-shell": true, "kwin_wayland": true, "kwin_x11": true, "plasmashell": true}

// IsScreenshot reports whether exe writing path is a screen capture being
// saved: a capture tool writing an image, or a desktop shell writing an
// image whose path says it is a screenshot.
func IsScreenshot(exe, path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff":
	default:
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
	if screenshotTools[base] {
		return true
	}
	return screenshotShells[base] && strings.Contains(strings.ToLower(path), "screenshot")
}
