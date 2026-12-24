package volumeguard

// ReservedRootEntry recognizes only service-private exact names, not an
// arbitrary dotfile prefix. Suppress these from root listings and refuse
// direct traversal. The upload stage spelling matches R3's UploadStageName;
// keeping the predicate independent also lets read-only builds hide it.
func ReservedRootEntry(name string) bool {
	return name == MarkerName || name == ".mounvix-upload-staging" || name == ".mounvix-trash" || name == ".mounvix-peer-staging" || name == VersionObjectsName
}
