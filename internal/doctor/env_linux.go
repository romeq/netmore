package doctor

import (
	"encoding/binary"
	"errors"
	"syscall"
)

// readACL returns the POSIX access ACL of path, or nil when it has none.
func readACL(path string) ([]ACLEntry, error) {
	buf := make([]byte, 1024)
	n, err := syscall.Getxattr(path, "system.posix_acl_access", buf)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.EOPNOTSUPP) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseACL(buf[:n]), nil
}

// parseACL decodes the xattr format: a 4-byte version (2) followed by
// 8-byte entries {tag u16, perm u16, id u32}, little endian.
func parseACL(b []byte) []ACLEntry {
	if len(b) < 4 || binary.LittleEndian.Uint32(b) != 2 {
		return nil
	}
	var out []ACLEntry
	for b = b[4:]; len(b) >= 8; b = b[8:] {
		out = append(out, ACLEntry{Tag: binary.LittleEndian.Uint16(b[0:]), Perm: binary.LittleEndian.Uint16(b[2:]), ID: binary.LittleEndian.Uint32(b[4:])})
	}
	return out
}
