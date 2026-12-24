package volumeguard

// DirectoryStamp is a verified ext4 inode plus its generation. Inode alone
// can be immediately reused; directory ctime changes on ordinary child IO,
// and even birthtime can coincide across recreation at filesystem granularity.
// Both inode and nonzero generation are required, with configured volume
// identity bound separately by the caller.
type DirectoryStamp struct {
	Inode      uint64
	Generation uint32
}
