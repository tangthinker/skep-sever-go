package pkg

type Conn interface {
	ReadFunc() (string, error)
	WriteFunc(string) error
	Close() error
}
