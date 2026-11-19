//go:build !linux

package doctor

func readACL(string) ([]ACLEntry, error) { return nil, nil }
