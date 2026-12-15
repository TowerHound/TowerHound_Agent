package accesslog

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"
)

// Reading limits (protocol §16.5).
const (
	MaxLineBytes = 16 << 10 // longer lines are skipped and counted
	chunkBytes   = 256 << 10
)

// Position is where a follower stopped in a file, kept across restarts.
type Position struct {
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Offset int64  `json:"offset"`
}

// Follower reads the lines appended to one log file. It survives the three ways logs are rotated:
//   - rename + new file (logrotate create, nginx USR1): the rest of the old file is read through the open
//     descriptor, then the new file from its start;
//   - copytruncate and Plesk's statistics run, which move the lines out and cut the file: a file shorter than the
//     position is read again from its start;
//   - deletion: the follower waits for the file to come back.
//
// The first time a file is seen it is read from its end: the past is not sent.
type Follower struct {
	Path string
	Pos  Position

	f       *os.File // open descriptor of Pos.Ino
	started bool
	skip    bool // inside an oversized line: drop bytes up to the next newline
	buf     []byte
}

// Stats counts what one Read call did.
type Stats struct {
	Bytes     int64 // bytes read
	Lines     int64 // complete lines handed to the callback
	Oversized int64 // lines longer than MaxLineBytes
	Skipped   int64 // bytes skipped because the follower was too far behind
	Rotated   bool
	Truncated bool
}

// NewFollower returns a follower. pos is the stored position (nil = start at the end of the file).
func NewFollower(path string, pos *Position) *Follower {
	f := &Follower{Path: path}
	if pos != nil {
		f.Pos, f.started = *pos, true
	}
	return f
}

// Close releases the descriptor.
func (fl *Follower) Close() {
	if fl.f != nil {
		fl.f.Close()
		fl.f = nil
	}
}

func fileID(fi os.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}

// Read hands every new complete line to fn, reading at most budget bytes. When more than maxBehind bytes are
// waiting, the follower jumps to the end and counts the gap as skipped: a log flood must not turn into a CPU flood.
func (fl *Follower) Read(budget, maxBehind int64, fn func(line []byte)) (Stats, error) {
	var st Stats
	fi, err := os.Stat(fl.Path)
	if errors.Is(err, os.ErrNotExist) {
		// Deleted or between rename and create: finish the old file if it is still open.
		// Close it afterwards: an open descriptor keeps a deleted file's disk space in use. When the file comes
		// back it has a new inode and is read from its start.
		if fl.f != nil {
			err = fl.drain(&st, budget, fn)
			fl.Close()
			return st, err
		}
		return st, nil
	}
	if err != nil {
		return st, err
	}
	dev, ino := fileID(fi)
	if !fl.started {
		fl.Pos = Position{Dev: dev, Ino: ino, Offset: fi.Size()}
		fl.started = true
		return st, nil
	}
	if fl.Pos.Dev != dev || fl.Pos.Ino != ino {
		// Rotated by rename: read what is left of the old file, then start the new one from its beginning.
		if fl.f != nil {
			if err := fl.drain(&st, budget, fn); err != nil {
				return st, err
			}
			fl.Close()
		}
		st.Rotated = true
		fl.Pos = Position{Dev: dev, Ino: ino}
		fl.skip = false
		fl.buf = fl.buf[:0]
	}
	if fl.f == nil {
		f, err := os.Open(fl.Path)
		if err != nil {
			return st, err
		}
		fi2, err := f.Stat()
		if err != nil {
			f.Close()
			return st, err
		}
		if d2, i2 := fileID(fi2); d2 != fl.Pos.Dev || i2 != fl.Pos.Ino {
			f.Close() // rotated between stat and open; next round
			return st, nil
		}
		fl.f = f
		fi = fi2
	}
	size := fi.Size()
	if size < fl.Pos.Offset {
		st.Truncated = true
		fl.Pos.Offset = 0
		fl.skip = false
		fl.buf = fl.buf[:0]
	}
	if behind := size - fl.Pos.Offset; maxBehind > 0 && behind > maxBehind {
		st.Skipped += behind
		fl.Pos.Offset = size
		fl.skip = true // the next bytes continue a line that was skipped
		fl.buf = fl.buf[:0]
		return st, nil
	}
	err = fl.read(&st, budget, fn)
	return st, err
}

// drain reads the old descriptor to its end.
func (fl *Follower) drain(st *Stats, budget int64, fn func([]byte)) error {
	return fl.read(st, budget, fn)
}

func (fl *Follower) read(st *Stats, budget int64, fn func([]byte)) error {
	if _, err := fl.f.Seek(fl.Pos.Offset, io.SeekStart); err != nil {
		return err
	}
	chunk := make([]byte, chunkBytes)
	for st.Bytes < budget {
		want := min(int64(len(chunk)), budget-st.Bytes)
		n, err := fl.f.Read(chunk[:want])
		if n > 0 {
			st.Bytes += int64(n)
			fl.Pos.Offset += int64(n)
			fl.consume(chunk[:n], st, fn)
		}
		if err == io.EOF || n == 0 {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// consume splits data into lines, keeping a partial last line for the next call. The partial line stays in memory
// (bounded by MaxLineBytes) and the position moves past it, so it is never read twice; a restart loses that one
// line.
func (fl *Follower) consume(data []byte, st *Stats, fn func([]byte)) {
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if fl.skip {
			if i < 0 {
				return
			}
			fl.skip = false
			data = data[i+1:]
			continue
		}
		if i < 0 {
			if len(fl.buf)+len(data) > MaxLineBytes {
				st.Oversized++
				fl.buf = fl.buf[:0]
				fl.skip = true
				return
			}
			fl.buf = append(fl.buf, data...)
			return
		}
		line := data[:i]
		data = data[i+1:]
		if len(fl.buf) > 0 {
			if len(fl.buf)+len(line) > MaxLineBytes {
				st.Oversized++
				fl.buf = fl.buf[:0]
				continue
			}
			fl.buf = append(fl.buf, line...)
			line = fl.buf
		} else if len(line) > MaxLineBytes {
			st.Oversized++
			continue
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		st.Lines++
		fn(line)
		fl.buf = fl.buf[:0]
	}
}
