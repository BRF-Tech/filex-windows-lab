//go:build windows

package mountfs

import (
	"os"
	"testing"
)

// closeSaysSo: Windows asks the file system to close after CloseHandle has
// returned, and throws the answer away.
const closeSaysSo = false

// liveDriver: never by itself. A mount is a drive the person at this computer
// sees in Explorer, so on Windows the tests mount only where liveEnv asks.
func liveDriver() bool { return false }

// liveMountpoint is a free drive letter, from the end of the alphabet.
func liveMountpoint(t *testing.T) string {
	t.Helper()
	for c := 'Y'; c > 'G'; c-- {
		d := string(c) + ":"
		if _, err := os.Stat(d + `\`); os.IsNotExist(err) {
			return d
		}
	}
	t.Skip("no free drive letter")
	return ""
}

func closeACopy(*os.File) error { return nil }
