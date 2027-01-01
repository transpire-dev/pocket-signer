//go:build !android

package transport

import "os"

func publishSecretFile(src, dst string) error {
	return os.Link(src, dst)
}
