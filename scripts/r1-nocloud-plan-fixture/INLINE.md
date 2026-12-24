# NoCloud embedded data alternative (HOLD)

Primary sources (current upstream; exact guest package version not observed):
- https://docs.cloud-init.io/en/24.2/reference/datasources/nocloud.html
- https://github.com/canonical/cloud-init/blob/main/cloudinit/sources/DataSourceNoCloud.py
- https://raw.githubusercontent.com/canonical/cloud-init/main/cloudinit/util.py
- https://raw.githubusercontent.com/canonical/cloud-init/main/cloudinit/user_data.py
- https://raw.githubusercontent.com/canonical/cloud-init/main/cloudinit/handlers/shell_script.py

No local seed byte cap documented or explicit in reviewed upstream path: CIDATA lookup
and mount callback read required files as bytes, MIME conversion and shell-script
handler store the script. This is not a verified guarantee of 32 MiB user-data on
the actual guest or cloud-init cache budget. Provider API limits are not local ISO limits.
Cloud-init itself necessarily discovers filesystems and mounts its own seed before
user script identity checks; this alternative removes all CUSTOM optical mount/raw
device operations, not ordinary boot/udev/cloud-init device discovery.

Transport: fixed exact artifact 20,563,309 bytes, deterministic gzip level6/mtime0
and normalized OS header then canonical base64 wrapped at 76 characters. All encoded
bytes including line endings limited to 32 MiB. No large generation executed.
Public artifact encode/decode accepts only exact reviewed artifact SHA and size.
Fixture tests exercise private codec with small non-executable bytes. Bounded decode
size+1, strict canonical Base64, exact gzip single member/EOF, CRC via zlib, no trailers,
unbounded flush or arbitrary file path. Pure guest identity gate precedes decoding.

A later fixed Python3 script may carry encoded data as data-only literal in a
quoted heredoc, no shell interpolation or dynamic eval. It must not write or decode
before independent bounded actual DMI/iid/new boot/lo checks. Must verify root mount
on exact boot device via metadata only, dirfd-pinned path components and no symlinks,
same ext4 fs and mount identity, RW + exec-enabled, no nested mount, unique absence
and root0700 mkdir, O_EXCL|O_NOFOLLOW exact file, fsync/readback SHA/size, no file caps.
No fixture disk opens, no custom CD or real data access. Require fresh available RAM
and boot free space with conservative bound for cloud-init multiple MIME/cache copies;
host must prove exact stopped owned VM, no NIC, seed files and payload hashes, native
watchdog, no extra devices, and retained safe boot. No credentials in seed/cache.
Cloud-init cache retains encoded binary and multiple old instance files on owned
boot disk; do not clean cache with broad deletion or pretend full artifact removal.

Live adapter and revised transport-specific receipt parser remain MISSING_HOLD:
prior ordinary receipt has explicit optical mount steps; cannot relabel them.
Before any actual run, independently review exact live boot-root proof, native
timeout and finite child hard-kill, exact PID/starttick/exe/socket/lifetime, existing
GLIBC >=2.34, same bounded loopback workload and cleanup. No actual user-data,
guest runner, ISO, process, mount or VM action generated here; no runtime claim.
