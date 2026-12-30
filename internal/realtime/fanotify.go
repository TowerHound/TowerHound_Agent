package realtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"syscall"
	"unsafe"
)

// The kernel interface (fanotify(7), open_by_handle_at(2)); the standard library has neither.
const (
	fanCloexec      = 0x1
	fanNonblock     = 0x2
	fanReportDirFID = 0x400
	fanReportName   = 0x800

	fanMarkAdd        = 0x1
	fanMarkFilesystem = 0x100

	fanCloseWrite = 0x8
	fanMovedTo    = 0x80
	fanOverflow   = 0x4000
	fanOnDir      = 0x40000000

	fanMetadataLen     = 24
	fanMetadataVersion = 3
	fanInfoDFIDName    = 2
	fanNoFD            = -1

	oPath          = 0x200000
	atEmptyPath    = 0x1000
	maxHandleBytes = 128
)

// fsID identifies a file system in an event.
type fsID [8]byte

// event is one kernel event. Full mode fills FS, Handle and Name, limited mode only FD.
type event struct {
	Mask   uint64
	FS     fsID
	Handle string // type and bytes of the directory's file handle
	Name   string // name in that directory
	FD     int    // -1 in full mode
}

// kernel is what the watcher needs from the operating system; tests replace it.
type kernel interface {
	// Open creates the notification group; errUnsupportedMode means the kernel lacks this mode.
	Open(full bool) (*os.File, error)
	// Mark watches the whole file system that dir is on.
	Mark(group *os.File, full bool, dir string) error
	// StatFS returns the identity of the file system dir is on, as events carry it.
	StatFS(dir string) (fsID, error)
	// DirPath resolves a directory handle to its current path as seen from the mount of dir.
	DirPath(dir string, handle string) (string, error)
}

// errUnsupportedMode means the kernel does not know the flags of the mode.
var errUnsupportedMode = errors.New("not supported by this kernel")

type linuxKernel struct{}

func (linuxKernel) Open(full bool) (*os.File, error) {
	flags := uintptr(fanCloexec | fanNonblock)
	if full {
		flags |= fanReportDirFID | fanReportName
	}
	eventFlags := uintptr(syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK | syscall.O_NOATIME | largeFile)
	fd, _, errno := syscall.Syscall(sysFanotifyInit, flags, eventFlags, 0)
	if errno == syscall.EINVAL {
		return nil, errUnsupportedMode
	}
	if errno != 0 {
		return nil, os.NewSyscallError("fanotify_init", errno)
	}
	return os.NewFile(fd, "fanotify"), nil
}

func (linuxKernel) Mark(group *os.File, full bool, dir string) error {
	mask := uint64(fanCloseWrite)
	if full {
		mask |= fanMovedTo | fanOnDir
	}
	p, err := syscall.BytePtrFromString(dir)
	if err != nil {
		return err
	}
	rc, err := group.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	err = rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(sysFanotifyMark, fd, fanMarkAdd|fanMarkFilesystem, uintptr(mask), atFDCWD, uintptr(unsafe.Pointer(p)), 0)
	})
	if err != nil {
		return err
	}
	if errno == syscall.EINVAL {
		return errUnsupportedMode
	}
	if errno != 0 {
		return os.NewSyscallError("fanotify_mark", errno)
	}
	return nil
}

func (linuxKernel) StatFS(dir string) (fsID, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fsID{}, err
	}
	var id fsID
	binary.NativeEndian.PutUint32(id[:4], uint32(st.Fsid.X__val[0]))
	binary.NativeEndian.PutUint32(id[4:], uint32(st.Fsid.X__val[1]))
	return id, nil
}

func (linuxKernel) DirPath(dir, handle string) (string, error) {
	// The mount is only held open for the call, so that an administrator can unmount it at any time.
	m, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(m)
	fd, err := openHandle(m, handle)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	return pathOf(fd)
}

func openHandle(mount int, handle string) (int, error) {
	if len(handle) < 4 {
		return -1, syscall.EINVAL
	}
	// struct file_handle: handle_bytes, handle_type, bytes. Aligned like the kernel's unsigned int.
	buf := make([]uint32, 1+(len(handle)+3)/4)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*4)
	buf[0] = uint32(len(handle) - 4)
	copy(b[4:], handle)
	fd, _, errno := syscall.Syscall(sysOpenByHandleAt, uintptr(mount), uintptr(unsafe.Pointer(&buf[0])), oPath|syscall.O_CLOEXEC)
	if errno != 0 {
		return -1, os.NewSyscallError("open_by_handle_at", errno)
	}
	return int(fd), nil
}

// handleOf returns the handle of an open file, in the same form as events carry it.
func handleOf(fd int) (string, error) {
	buf := make([]uint32, 2+maxHandleBytes/4)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*4)
	buf[0] = maxHandleBytes
	var mountID int32
	empty := []byte{0}
	_, _, errno := syscall.Syscall6(sysNameToHandleAt, uintptr(fd), uintptr(unsafe.Pointer(&empty[0])),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&mountID)), atEmptyPath, 0)
	if errno != 0 {
		return "", os.NewSyscallError("name_to_handle_at", errno)
	}
	return string(b[4 : 8+buf[0]]), nil
}

// errDeleted means the file or directory has no name any more.
var errDeleted = errors.New("deleted")

// pathOf returns the current path of an open file or directory.
func pathOf(fd int) (string, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Nlink == 0 {
		return "", errDeleted
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", err
	}
	if !path.IsAbs(p) {
		return "", fmt.Errorf("no path: %s", p)
	}
	// A directory that was just removed keeps a link count on some file systems.
	if strings.HasSuffix(p, " (deleted)") {
		if _, err := os.Lstat(p); err != nil {
			return "", errDeleted
		}
	}
	return p, nil
}

// parseEvents decodes what one read of the group returned.
func parseEvents(b []byte, fn func(event)) error {
	for len(b) >= fanMetadataLen {
		size := int(binary.NativeEndian.Uint32(b))
		if size < fanMetadataLen || size > len(b) {
			return errors.New("unexpected event length")
		}
		if b[4] != fanMetadataVersion {
			return fmt.Errorf("unexpected event version %d", b[4])
		}
		head := int(binary.NativeEndian.Uint16(b[6:]))
		if head < fanMetadataLen || head > size {
			return errors.New("unexpected event header")
		}
		e := event{Mask: binary.NativeEndian.Uint64(b[8:]), FD: int(int32(binary.NativeEndian.Uint32(b[16:])))}
		for info := b[head:size]; len(info) >= 4; {
			n := int(binary.NativeEndian.Uint16(info[2:]))
			if n < 4 || n > len(info) {
				return errors.New("unexpected event record")
			}
			if info[0] == fanInfoDFIDName {
				if err := e.readName(info[4:n]); err != nil {
					return err
				}
			}
			info = info[n:]
		}
		fn(e)
		b = b[size:]
	}
	if len(b) > 0 {
		return errors.New("truncated event")
	}
	return nil
}

// readName decodes fsid, struct file_handle and the name after it.
func (e *event) readName(b []byte) error {
	if len(b) < 16 {
		return errors.New("short event record")
	}
	copy(e.FS[:], b)
	n := int(binary.NativeEndian.Uint32(b[8:]))
	if n < 0 || n > len(b)-16 {
		return errors.New("unexpected handle length")
	}
	e.Handle = string(b[12 : 16+n]) // the type and the bytes
	name := b[16+n:]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	e.Name = string(name)
	return nil
}
