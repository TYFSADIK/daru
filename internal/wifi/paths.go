package wifi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var (
	errBadIface   = errors.New("that interface name is not valid")
	errNoCapture  = errors.New("that capture was not found")
	errNoWordlist = errors.New("that wordlist was not found; add one on the Password recovery tab")
	errNeedESSID  = errors.New("coWPAtty needs the network name (ESSID)")
	errBadEngine  = errors.New("unknown cracking engine")
)

// errNotInstalled reports a missing tool, naming the catalog entry to install.
func errNotInstalled(id string) error {
	if t, ok := ToolByID(id); ok {
		return fmt.Errorf("%s is not installed yet; install it on the Tools tab", t.Name)
	}
	return fmt.Errorf("%s is not installed yet", id)
}

// base returns Daru's data folder (~/.daru), honoring DARU_HOME for tests.
func base() string {
	if h := os.Getenv("DARU_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".daru")
}

// wifiDir returns a subfolder under ~/.daru/wifi, creating it.
func wifiDir(sub string) string {
	d := filepath.Join(base(), "wifi", sub)
	_ = os.MkdirAll(d, 0o750)
	return d
}

// WordlistsDir is where dictionaries live.
func WordlistsDir() string {
	d := filepath.Join(base(), "wordlists")
	_ = os.MkdirAll(d, 0o750)
	return d
}

// CapturesDir is where handshake and PMKID captures are kept.
func CapturesDir() string { return wifiDir("captures") }

// errTooBig guards a wordlist generation that would be unreasonably large.
var errTooBig = errors.New("that length and character set would make an enormous file; narrow it down")
