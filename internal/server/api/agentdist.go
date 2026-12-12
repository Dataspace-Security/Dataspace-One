package api

import (
	"bufio"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/crx"
	"github.com/dataspace-security/dssone/internal/installers"
)

// The agent installer: the agent binaries and two small install scripts, served
// from the console's own origin so an administrator can enrol a machine with one
// pasted line rather than having to get a file onto it first.
//
//	GET /install/windows.ps1             PowerShell: download, verify, install, enrol
//	GET /install/unix.sh                 sh, for macOS and Linux
//	GET /downloads/agent/SHA256SUMS      what scripts verify a download against
//	GET /downloads/agent/<file>          a binary named in SHA256SUMS, nothing else
//	GET /downloads/extension/dssone.crx  the signed browser extension, when the dir has one
//	GET /downloads/extension/update.xml  the update manifest force-install policy points at
//	GET /downloads/agent/installers.json the packaged installers (MSI, .pkg, .deb, .rpm),
//	                                     their sizes, versions, SHA-256 and signed state
//	GET /downloads/agent/<installer>     an installer or repository file installers.json lists
//
// What this does and does not establish, since a line piped into a shell is
// something customers will rightly ask about. The scripts are fetched over TLS
// from the same origin as the console, and each verifies the binary it
// downloads against SHA256SUMS before running it. That catches a corrupt or
// truncated download. It does not make the binary more trustworthy than the
// origin it came from, because the sums come from the same place; the release
// checksums and the build attestation (see .github/workflows/release.yml) are
// the independent check, and the Windows binary is not Authenticode-signed yet
// (docs/adr/0009), so SmartScreen may say so.

// agentFileRe is every file name the downloads route will serve. A name that is
// listed in SHA256SUMS but does not look like this is ignored: the sums file is
// baked into the image, but a route that serves "whatever a file says" is one
// edit away from serving something else.
//
// Besides the agent for each platform: dssone-agentw, the windowed build a
// per-user Windows install starts at sign-in (no console window),
// dssone-browser-host, the native messaging host the browser extension talks
// to the agent through, and the MSI an administrator deploys through Intune,
// Configuration Manager or Group Policy.
var agentFileRe = regexp.MustCompile(`^(dssone-agent-(windows|darwin|linux)-(amd64|arm64|386)(\.exe)?|dssone-agentw-windows-(amd64|arm64|386)\.exe|dssone-browser-host-(windows|darwin|linux)-(amd64|arm64|386)(\.exe)?|dssone-session-windows-(amd64|arm64|386)\.exe|DataspaceOneAgent-x64\.msi|signing-root\.crt)$`)

// originRe is what the scripts will accept as the console's origin. It is
// written into a script, inside quotes, so it must not be able to close them.
var originRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

// WithAgentDist adds the installer routes in front of next. dir holds the agent
// binaries and the SHA256SUMS that lists them, the way scripts/build-release.sh
// writes them. origin is the console's public origin (no path), which the
// scripts download from.
//
// It fails at start rather than serving a half-built set: a script that fetches
// a file the server then 404s on is a failed install on every machine it is run
// on.
func WithAgentDist(next http.Handler, dir, origin string) (http.Handler, error) {
	origin = strings.TrimRight(origin, "/")
	if !originRe.MatchString(origin) {
		return nil, fmt.Errorf("agent downloads need -base-url as a bare origin like https://one.example.com, got %q", origin)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	files, err := readAgentSums(root)
	if err != nil {
		return nil, err
	}

	ext, err := readExtension(root, origin)
	if err != nil {
		return nil, err
	}

	// --- gaps-p10 ---
	// The packaged installers, when the build wrote installers.json beside
	// the binaries. Checked against the files and SHA256SUMS at start, like
	// the binaries are: the console shows what this describes, so a stale or
	// untrue manifest stops the server rather than mislabelling a download.
	// Without one, the raw binaries are served exactly as before, and
	// installers.json is an empty manifest rather than a 404: "this server
	// publishes no installers, so none is signed" is a fact the Add devices
	// page states, and a 404 on every visit is a red error in the browser
	// console for a normal deployment.
	manifest, err := installers.Load(root)
	if err != nil {
		return nil, fmt.Errorf("agent downloads: %w", err)
	}
	served := manifest
	if served == nil {
		served = &installers.Manifest{Schema: installers.Schema, Installers: []installers.Installer{}}
	}
	manifestJSON, err := installers.Encode(served)
	if err != nil {
		return nil, err
	}
	packaged := manifest.Files()
	// The scripts pass the update manifest to `install` only when this server
	// has an extension to serve: a policy pointing at a 404 installs nothing
	// and shows in chrome://policy as though it should.
	extURL := ""
	if ext != nil {
		extURL = origin + extensionUpdatePath
	}
	// The root of the CA the build signs the Windows installers with, when it
	// publishes one (signing-root.crt beside SHA256SUMS). The Windows script
	// trusts it on an administrator's machine so the signed agent is accepted
	// without anyone deploying the root by hand.
	rootSHA, err := readSigningRoot(root, files)
	if err != nil {
		return nil, err
	}
	fill := func(script string) []byte {
		return []byte(strings.NewReplacer("__ORIGIN__", origin, "__EXTENSION_UPDATE_URL__", extURL,
			"__SIGNING_ROOT_SHA256__", rootSHA).Replace(script))
	}
	ps1, sh := fill(windowsInstallScript), fill(unixInstallScript)

	mux := http.NewServeMux()
	script := func(body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !readOnly(w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(body)
		}
	}
	mux.HandleFunc("/install/windows.ps1", script(ps1))
	mux.HandleFunc("/install/unix.sh", script(sh))
	mux.HandleFunc("/downloads/agent/", func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/downloads/agent/")
		if name == installers.ManifestName {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(manifestJSON)))
			if r.Method != http.MethodHead {
				_, _ = w.Write(manifestJSON)
			}
			return
		}
		if name != "SHA256SUMS" && !files[name] && !packaged[name] {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// A short cache would let a script read new sums beside an old binary
		// for the minutes after a deploy; both are fetched fresh.
		w.Header().Set("Cache-Control", "no-cache")
		switch {
		case name == "SHA256SUMS":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		case installers.IsRepoName(name):
			// apt and dnf read these; nobody saves them by hand.
			w.Header().Set("Content-Type", "application/octet-stream")
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		}
		http.ServeFile(w, r, filepath.Join(root, filepath.FromSlash(name))) // #nosec G703 -- a file name checked against the distribution allow-list, under the distribution root
	})
	// The personalised download a person double-clicks: /dl/<code>/<installer>.
	mux.HandleFunc("/dl/", personalDownload(root, packaged))
	mux.HandleFunc("/downloads/extension/", func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		var body []byte
		switch {
		case ext == nil:
		case r.URL.Path == extensionCRXPath:
			w.Header().Set("Content-Type", "application/x-chrome-extension")
			body = ext.crx
		case r.URL.Path == extensionUpdatePath:
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			body = ext.updateXML
		}
		if body == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
	mux.Handle("/", next)
	return mux, nil
}

// The browser extension, served beside the agent so a force-install policy
// can name this server: "<id>;<origin>/downloads/extension/update.xml".
const (
	// ExtensionCRXName is the packaged extension's file name in the
	// agent-dist directory (scripts/build-extension.sh writes it).
	ExtensionCRXName    = "dssone.crx"
	extensionCRXPath    = "/downloads/extension/" + ExtensionCRXName
	extensionUpdatePath = "/downloads/extension/update.xml"
)

// ExtensionUpdateURLFor is the update manifest WithAgentDist serves for dir on
// origin, or "" when dir holds no extension package.
func ExtensionUpdateURLFor(dir, origin string) string {
	if dir == "" || origin == "" {
		return ""
	}
	if info, err := os.Stat(filepath.Join(dir, ExtensionCRXName)); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return strings.TrimRight(origin, "/") + extensionUpdatePath
}

type extensionDist struct {
	crx       []byte
	updateXML []byte
}

// readExtension loads dssone.crx from the agent-dist directory, when there is
// one, and writes the update manifest for it on this origin.
//
// Read once and served from memory, so the update manifest's hash_sha256 is
// always the hash of the bytes served: a browser checks the download against
// it and refuses a mismatch. A package that does not parse and verify as a
// CRX3 fails the server at start, like a SHA256SUMS naming a missing binary.
// No package is not an error; the extension routes then answer 404 and the
// install scripts write no force-install policy.
func readExtension(root, origin string) (*extensionDist, error) {
	raw, err := os.ReadFile(filepath.Join(root, ExtensionCRXName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agent downloads: %w", err)
	}
	pkg, err := crx.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("agent downloads: %s: %w", ExtensionCRXName, err)
	}
	return &extensionDist{
		crx:       raw,
		updateXML: crx.UpdateXML(pkg.ID, pkg.Manifest.Version, origin+extensionCRXPath, raw),
	}, nil
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// readAgentSums returns the agent files SHA256SUMS lists that are present in
// root. It is an error for the file to be missing, empty of agents, or to name
// an agent that is not there.
func readAgentSums(root string) (map[string]bool, error) {
	f, err := os.Open(filepath.Join(root, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("agent downloads: %w", err)
	}
	defer f.Close()

	files := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if !agentFileRe.MatchString(name) {
			continue
		}
		if info, err := os.Stat(filepath.Join(root, name)); err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("agent downloads: SHA256SUMS lists %s but it is not in %s", name, root)
		}
		files[name] = true
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("agent downloads: read SHA256SUMS: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("agent downloads: %s lists no agent binaries", filepath.Join(root, "SHA256SUMS"))
	}
	return files, nil
}

// SigningRootName is the public root certificate of the build's own signing CA
// in the agent-dist directory (scripts/finish-agent-dist.sh writes it from
// SIGNING_ROOT_CERT). It is listed in SHA256SUMS like the binaries.
const SigningRootName = "signing-root.crt"

// readSigningRoot checks the published signing root and returns its SHA-256
// (of the DER encoding, lower-case hex) for the install script to pin, or ""
// when the directory has none. It refuses to start on a file that is not a
// single CA certificate: what the script is told to trust on a machine must be
// a root and nothing else, and a private key pasted here by mistake must not be
// served.
func readSigningRoot(root string, files map[string]bool) (string, error) {
	if !files[SigningRootName] {
		return "", nil
	}
	raw, err := os.ReadFile(filepath.Join(root, SigningRootName))
	if err != nil {
		return "", fmt.Errorf("agent downloads: %w", err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		return "", fmt.Errorf("agent downloads: %s holds a private key; it must hold the root CA's certificate only", SigningRootName)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return "", fmt.Errorf("agent downloads: %s must be exactly one PEM certificate", SigningRootName)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("agent downloads: %s: %w", SigningRootName, err)
	}
	if !cert.IsCA {
		return "", fmt.Errorf("agent downloads: %s is not a CA certificate", SigningRootName)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// InstallCommandOrigin reports the origin a one-line install should use, or ""
// when the value is not a usable bare origin. The console shows no one-line
// install without it.
func InstallCommandOrigin(baseURL string) string {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" {
		return ""
	}
	o := u.Scheme + "://" + u.Host
	if !originRe.MatchString(o) {
		return ""
	}
	return o
}

// windowsInstallScript is run as `irm <origin>/install/windows.ps1 | iex` with
// the enrolment code in $env:DSSONE_CODE. It puts the agent at a fixed place
// before installing: `install` registers the service against the binary's own
// path, and a service pointing into a temporary folder that is then deleted
// registers cleanly and never starts.
//
// Without administrator rights it installs for the signed-in user instead
// (`install -user`), into their own AppData, rather than refusing: on machines
// where admin is blocked that is the coverage there is, and the console marks
// such devices "user mode".
const windowsInstallScript = `# Dataspace One agent installer for Windows.
#
# In PowerShell:
#   $env:DSSONE_CODE = 'dsone1....'; irm __ORIGIN__/install/windows.ps1 | iex
#
# It downloads the agent, checks it against the published SHA-256, and enrols
# this machine with the code. Run as administrator, it installs a system service
# in Program Files. Without administrator rights, it installs for you alone in
# your AppData: it then runs only while you are signed in and you can stop it.
# To deploy to many machines, IT can push DataspaceOneAgent-x64.msi instead:
#   msiexec /i DataspaceOneAgent-x64.msi TOKEN=dsone1.... /quiet
# In automation, set $env:DSSONE_REQUIRE_SYSTEM = '1' so a run that is not
# elevated fails instead of quietly installing for one user.
$ErrorActionPreference = 'Stop'
$origin = '__ORIGIN__'
# Empty when this server publishes no browser extension.
$extensionUpdateUrl = '__EXTENSION_UPDATE_URL__'
# The SHA-256 of the root certificate this server's installers are signed
# under, or empty when it publishes none.
$signingRootSha256 = '__SIGNING_ROOT_SHA256__'

$code = $env:DSSONE_CODE
if (-not $code) { throw 'Set $env:DSSONE_CODE to the enrolment code first.' }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and $env:DSSONE_REQUIRE_SYSTEM -eq '1') {
  throw 'DSSONE_REQUIRE_SYSTEM is set and this PowerShell is not elevated: run it as administrator, or deploy the MSI.'
}
if (-not $admin) {
  Write-Host 'No administrator rights: installing for this user only. The agent will run only while you are signed in, see only your files, and the console will show this device as "user mode". For full coverage, run this as administrator or ask IT to deploy the MSI.'
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# The machine's own architecture. $env:PROCESSOR_ARCHITECTURE is this
# PowerShell's, which on an ARM64 machine can be an emulated x64 or x86 one; the
# machine-wide value in the registry is the hardware's.
$native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue).PROCESSOR_ARCHITECTURE
$arch = switch ($native) {
  'ARM64' { 'arm64' }
  'AMD64' { 'amd64' }
  'x86'   { '386' }
  default { if ([Environment]::Is64BitOperatingSystem) { 'amd64' } else { '386' } }
}
$name = "dssone-agent-windows-$arch.exe"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $sums = (Invoke-WebRequest -UseBasicParsing "$origin/downloads/agent/SHA256SUMS").Content
  # Download one published file into $tmp and check it against SHA256SUMS.
  # Returns $null when no checksum is published for it.
  function Get-Verified($n) {
    $line = $sums -split "` + "`" + `n" | Where-Object { $_ -match ('\s\*?' + [regex]::Escape($n) + '\s*$') } | Select-Object -First 1
    if (-not $line) { return $null }
    $want = ($line.Trim() -split '\s+')[0].ToLower()
    $f = Join-Path $tmp $n
    Invoke-WebRequest -UseBasicParsing "$origin/downloads/agent/$n" -OutFile $f
    $have = (Get-FileHash -Algorithm SHA256 -Path $f).Hash.ToLower()
    if ($have -ne $want) { throw "Checksum mismatch for $n; not installing." }
    return $f
  }

  # Trust the signing root, so the signed agent and installer are accepted on
  # this machine. Administrators only (it is a machine-wide trust decision),
  # only the root this script was written with (pinned by SHA-256, and also
  # listed in SHA256SUMS), and a root limited to code signing. Skipped, with a
  # note, when it cannot be done: the agent installs either way, because this
  # script checks its download against SHA256SUMS itself.
  if ($signingRootSha256 -and $admin) {
    try {
      $rootFile = Get-Verified 'signing-root.crt'
      if ($rootFile) {
        $rootCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($rootFile)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $rootHash = -join ($sha.ComputeHash($rootCert.RawData) | ForEach-Object { $_.ToString('x2') })
        $sha.Dispose()
        if ($rootHash -ne $signingRootSha256) { throw 'the published signing root is not the one this script expects' }
        if (-not (Test-Path (Join-Path 'Cert:\LocalMachine\Root' $rootCert.Thumbprint))) {
          Import-Certificate -FilePath $rootFile -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
          Write-Host 'Trusted the Dataspace One code-signing root on this machine.'
        }
      }
    } catch { Write-Warning "Did not trust the code-signing root: $_" }
  }

  $file = Get-Verified $name
  # A server that publishes no ARM64 build yet: the x64 one runs under
  # emulation on Windows 11.
  if (-not $file -and $arch -eq 'arm64') {
    $arch = 'amd64'
    $name = "dssone-agent-windows-$arch.exe"
    $file = Get-Verified $name
  }
  if (-not $file) { throw "No checksum is published for $name." }

  if ($admin) {
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $dir = Join-Path $pf 'Dataspace One'
  } else {
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\Dataspace One'
  }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $dest = Join-Path $dir 'dssone-agent.exe'
  # A re-run: stop the running agent so the file can be replaced. uninstall
  # keeps the enrolled identity, so the machine comes back as itself.
  if (Test-Path $dest) {
    # DSSONE_KEEP_BROWSER rather than -keep-browser: the installed agent may
    # be older than the flag, and would refuse the whole command over it.
    $env:DSSONE_KEEP_BROWSER = '1'
    if ($admin) { try { & $dest uninstall | Out-Null } catch { } }
    else { try { & $dest uninstall -user | Out-Null } catch { } }
    Remove-Item Env:\DSSONE_KEEP_BROWSER -ErrorAction SilentlyContinue
  }
  Copy-Item -Path $file -Destination $dest -Force

  # The browser extension's native host, beside the agent; install registers
  # it with the browsers. Optional: without it the extension cannot reach the
  # agent and lets everything through. A browser that is open may hold the old
  # copy, which then stays until the next install.
  $h = Get-Verified "dssone-browser-host-windows-$arch.exe"
  if ($h) {
    try { Copy-Item -Path $h -Destination (Join-Path $dir 'dssone-browser-host.exe') -Force }
    catch { Write-Warning 'dssone-browser-host.exe is in use by an open browser; the previous copy stays until the next install.' }
  }

  # dssone-session: watches each signed-in person's clipboard for the agent
  # (a service cannot see it) and opens .dssenc files. install starts it at
  # sign-in when it is here. Optional: without it the clipboard is not
  # protected. A running copy holds the old file until the next sign-in.
  if ($admin) {
    $s = Get-Verified "dssone-session-windows-$arch.exe"
    if ($s) {
      try { Copy-Item -Path $s -Destination (Join-Path $dir 'dssone-session.exe') -Force }
      catch { Write-Warning 'dssone-session.exe is running; the previous copy stays until the next sign-in.' }
    }
  }

  if ($admin) {
    if ($extensionUpdateUrl) { & $dest install $code -extension-update-url $extensionUpdateUrl }
    else { & $dest install $code }
  } else {
    # The windowed build, which the agent starts at sign-in so no console
    # window opens. Optional: without it the console build is used.
    $w = Get-Verified "dssone-agentw-windows-$arch.exe"
    if ($w) { Copy-Item -Path $w -Destination (Join-Path $dir 'dssone-agentw.exe') -Force }
    & $dest install $code -user
  }
  if ($LASTEXITCODE -ne 0) { throw "dssone-agent install failed (exit code $LASTEXITCODE)." }
  if ($admin) { Write-Host 'Dataspace One agent installed and enrolled.' }
  else { Write-Host 'Dataspace One agent installed for this user and enrolled.' }
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
`

// unixInstallScript is run as `curl -fsSL <origin>/install/unix.sh | sudo sh -s
// -- <code>`. The code is an argument rather than an environment variable
// because sudo drops most of the environment by default.
//
// Run without sudo it installs for the user instead (`install -user`, into
// ~/.local/bin), rather than refusing; see windowsInstallScript.
const unixInstallScript = `#!/bin/sh
# Dataspace One agent installer for macOS and Linux.
#
#   curl -fsSL __ORIGIN__/install/unix.sh | sudo sh -s -- 'dsone1....'
#
# It downloads the agent, checks it against the published SHA-256, and enrols
# this machine with the code. With sudo, it installs a system service in
# /usr/local/bin. Without, it installs for you alone in ~/.local/bin: it then
# runs only while you are signed in, and you can stop it. In automation, set
# DSSONE_REQUIRE_SYSTEM=1 so a run without root fails instead.
set -eu
origin='__ORIGIN__'
# Empty when this server publishes no browser extension.
extension_update_url='__EXTENSION_UPDATE_URL__'

code="${1:-${DSSONE_CODE:-}}"
if [ -z "$code" ]; then
  echo "Pass the enrolment code: sh -s -- 'dsone1....'" >&2
  exit 2
fi
user_mode=
if [ "$(id -u)" -ne 0 ] && [ "${DSSONE_REQUIRE_SYSTEM:-}" = 1 ]; then
  echo "DSSONE_REQUIRE_SYSTEM is set and this is not root: run it with sudo." >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  user_mode=1
  echo "Not root: installing for this user only. The agent will run only while you are signed in, see only your files, and the console will show this device as \"user mode\". For full coverage, run it with sudo." >&2
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  name=dssone-agent-linux-amd64 ;;
  Linux-aarch64|Linux-arm64) name=dssone-agent-linux-arm64 ;;
  Darwin-arm64)  name=dssone-agent-darwin-arm64 ;;
  Darwin-x86_64) name=dssone-agent-darwin-amd64 ;;
  *) echo "No agent is published for $(uname -s) $(uname -m)." >&2; exit 1 ;;
esac
host_name=$(echo "$name" | sed 's/^dssone-agent-/dssone-browser-host-/')

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "$origin/downloads/agent/SHA256SUMS" -o "$tmp/SHA256SUMS"
want=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1 }' "$tmp/SHA256SUMS")
if [ -z "$want" ]; then
  echo "No checksum is published for $name." >&2
  exit 1
fi

curl -fsSL "$origin/downloads/agent/$name" -o "$tmp/$name"
if command -v sha256sum >/dev/null 2>&1; then
  have=$(sha256sum "$tmp/$name" | awk '{ print $1 }')
else
  have=$(shasum -a 256 "$tmp/$name" | awk '{ print $1 }')
fi
if [ "$have" != "$want" ]; then
  echo "Checksum mismatch for $name; not installing." >&2
  exit 1
fi

# install registers the service against this binary's own path, so it goes to
# a fixed place first rather than running from the temporary directory.
if [ -n "$user_mode" ]; then
  bindir="$HOME/.local/bin"
else
  bindir=/usr/local/bin
fi
dest="$bindir/dssone-agent"
mkdir -p "$bindir"
# A re-run: remove the old registration so the file can be replaced. uninstall
# keeps the enrolled identity, so the machine comes back as itself.
# DSSONE_KEEP_BROWSER leaves the browser extension's policy and native host in
# place, so the browser does not drop the extension in between; an environment
# variable because the installed agent may be older than -keep-browser.
if [ -x "$dest" ]; then DSSONE_KEEP_BROWSER=1 "$dest" uninstall ${user_mode:+-user} >/dev/null 2>&1 || true; fi
install -m 0755 "$tmp/$name" "$dest"

# The browser extension's native host, beside the agent; install registers it
# with the browsers. Optional: a server that publishes none leaves it out.
host_want=$(awk -v n="$host_name" '$2 == n || $2 == "*" n { print $1 }' "$tmp/SHA256SUMS")
if [ -n "$host_want" ]; then
  curl -fsSL "$origin/downloads/agent/$host_name" -o "$tmp/$host_name"
  if command -v sha256sum >/dev/null 2>&1; then
    host_have=$(sha256sum "$tmp/$host_name" | awk '{ print $1 }')
  else
    host_have=$(shasum -a 256 "$tmp/$host_name" | awk '{ print $1 }')
  fi
  if [ "$host_have" != "$host_want" ]; then
    echo "Checksum mismatch for $host_name; not installing." >&2
    exit 1
  fi
  install -m 0755 "$tmp/$host_name" "$bindir/dssone-browser-host"
fi

if [ -z "$user_mode" ] && [ -n "$extension_update_url" ]; then
  "$dest" install "$code" -extension-update-url "$extension_update_url"
else
  "$dest" install "$code" ${user_mode:+-user}
fi
if [ -n "$user_mode" ]; then
  echo "Dataspace One agent installed for this user and enrolled."
else
  echo "Dataspace One agent installed and enrolled."
fi
`
