package realtime

const (
	sysFanotifyInit   = 300
	sysFanotifyMark   = 301
	sysNameToHandleAt = 303
	sysOpenByHandleAt = 304

	largeFile = 0x8000 // the kernel's O_LARGEFILE; the Go constant is 0 on 64-bit systems
	atFDCWD   = ^uintptr(99)
)
