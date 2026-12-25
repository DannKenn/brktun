//go:build linux

package dns

import "os"

// ResolveKresdConfigPath returns the effective Knot Resolver configuration
// path. An explicit path other than the default is preserved. When the default
// mount is absent, empty, or not a regular file (Docker creates a directory for
// a missing bind-mount source), the image-bundled fallback is used.
func ResolveKresdConfigPath(configured string) string {
	return resolveConfigPath(configured, DefaultKresdConfigPath, FallbackKresdConfigPath, configPathExists)
}

// ResolveDnsproxyConfigPath returns the effective dnsproxy configuration path.
// An explicit path other than the default is preserved. When the default mount
// is unusable (see ResolveKresdConfigPath), the image-bundled fallback is used.
func ResolveDnsproxyConfigPath(configured string) string {
	return resolveConfigPath(configured, DefaultDnsproxyConfigPath, FallbackDnsproxyConfigPath, configPathExists)
}

func resolveConfigPath(configured, preferred, fallback string, exists func(string) bool) string {
	if configured != "" && configured != preferred {
		return configured
	}
	if exists(preferred) {
		return preferred
	}
	if exists(fallback) {
		return fallback
	}
	if configured != "" {
		return configured
	}
	return preferred
}

func configPathExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}
