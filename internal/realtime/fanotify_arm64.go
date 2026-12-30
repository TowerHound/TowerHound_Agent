package realtime

const (
	sysFanotifyInit   = 262
	sysFanotifyMark   = 263
	sysNameToHandleAt = 264
	sysOpenByHandleAt = 265

	largeFile = 0x20000 // the kernel's O_LARGEFILE; the Go constant is 0 on 64-bit systems
	atFDCWD   = ^uintptr(99)
)
