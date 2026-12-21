//go:build !unix

package statecas

func checkLocalFilesystem(string) error { return nil }
