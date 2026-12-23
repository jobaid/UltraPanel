package agent

import (
	"bytes"
	"errors"
	"io/fs"
)

// change is a set of file changes that can be taken back while it isn't known yet whether
// the servers accept them.
type change struct {
	fs   HostFS
	done []oldFile
}

type oldFile struct {
	path    string
	data    []byte
	mode    fs.FileMode
	existed bool
}

func (c *change) remember(p string) (old []byte, existed bool, err error) {
	old, err = c.fs.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return old, err == nil, err // unreadable: it couldn't be put back, so don't touch it
}

// write replaces a file and reports whether that changed anything.
func (c *change) write(p string, data []byte, mode fs.FileMode) (bool, error) {
	old, existed, err := c.remember(p)
	if err != nil || existed && bytes.Equal(old, data) {
		return false, err
	}
	c.done = append(c.done, oldFile{p, old, mode, existed})
	return true, c.fs.WriteFile(p, data, mode)
}

// remove deletes a file and reports whether there was one.
func (c *change) remove(p string, mode fs.FileMode) (bool, error) {
	old, existed, err := c.remember(p)
	if err != nil || !existed {
		return false, err
	}
	c.done = append(c.done, oldFile{p, old, mode, true})
	return true, c.fs.RemoveAll(p)
}

// undo puts every file back as it was, the last change first.
func (c *change) undo() (err error) {
	for i := len(c.done) - 1; i >= 0; i-- {
		o := c.done[i]
		if o.existed {
			err = errors.Join(err, c.fs.WriteFile(o.path, o.data, o.mode))
		} else {
			err = errors.Join(err, c.fs.RemoveAll(o.path))
		}
	}
	c.done = nil
	return err
}
