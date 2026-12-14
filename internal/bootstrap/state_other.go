//go:build !linux

package bootstrap

const DataFormat = 1

type Failure struct {
	Code    string
	Message string
}

func (f Failure) Error() string { return f.Message }
