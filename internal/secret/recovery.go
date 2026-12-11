package secret

import "encoding/binary"

// RecoveryAAD binds a secret to its destination operation and original member.
// Length prefixes keep every field unambiguous, including arbitrary member text.
func RecoveryAAD(operation, artifact, kind, archive, member string) []byte {
	result := []byte("gonetik-recovery-secret-v1")
	for _, field := range []string{operation, artifact, kind, archive, member} {
		result = binary.BigEndian.AppendUint64(result, uint64(len(field)))
		result = append(result, field...)
	}
	return result
}
