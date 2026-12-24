//go:build windows

package file

const oNoFollow = 0

// availableBytes cannot be determined portably on Windows; the space check is
// skipped there and the OS surfaces write failures instead.
func availableBytes(dir string) (uint64, error) {
	return 1 << 62, nil
}
