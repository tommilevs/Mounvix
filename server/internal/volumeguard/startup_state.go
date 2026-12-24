package volumeguard

// PrivateStatePath is a known app-private state directory or fixed file.
// Required means it must already exist (the guarded config file).
// PrivateTree rejects nested/stacked mounts beneath a private directory.
// Preflight never creates missing paths or reads file contents.
type PrivateStatePath struct {
	Path        string
	Directory   bool
	Required    bool
	PrivateTree bool
}
