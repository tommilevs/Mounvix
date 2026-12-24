# Fixed ordinary guest executor source (review/actual-run HOLD)

The earlier RUNTIME.md records the typed-plan stage. Current source implements
the fixed guest adapter but has NEVER executed it in a real guest or on .101.
No ordinary payload ISO or real binary seed has been generated. No protection,
release, sustained CPU or throughput claim. Host independent review/admission
and actual receipt still mandatory.

* RootPin and OwnedTree: new iid/DMI/QEMU/lo/boot transition and bounded exact
  block/boot ext4 metadata first. No custom mount or block-device open. Repeat
  root/var/tmp path inode/mount/permissions/ACL rewalk. Fresh RAM >=512MiB and
  boot available >=256MiB. Exact inline bounded artifact decode/hash/size before
  mkdir; exclusive fresh directory, fd-relative exclusive files, same ext4
  mount identity, owner/mode/no file cap/ACL, exact readback. Close all writable
  candidate binary descriptors before exec. Root-owned 0710 traversal, readonly
  binary/config, nonroot private data. No UID20001 existing processes before
  preparation. Disallow prelaunch cleanup during uncertain child/self-test.
* Native pins: fixed root-owned system paths on same boot filesystem, no group/
  world write/setid/file cap/ACL, exact inode rechecks, allowed loader/libc/python
  symlink target only, glibc >=2.34 from host libc. This trusts the verified guest
  boot image, not independent cryptographic hashes of native executables. Actual
  loader --verify and actual finite native timeout child ignoring TERM, marker
  PID/starttick, privilege and hard kill2.56 seconds, no survivors, required.
* Workload: native setpriv numeric UID/GID20001, all cap sets/bounding dropped,
  NNP, empty groups, native timeout24+3, nice19/GOMAXPROCS1. Core disabled,
  file/log limits after binary preparation. Exact direct child inode/starttick/
  pidfd/session/group and wrapper identity. Port unused all local/remote TCP
  states before launch. Bounded actual candidate UID universe and per-TID
  credentials/NNP/caps/children at admission, 2 sample points and preTERM; fast
  exact process/listener proof before/after each HTTP call. Sampled FDs only:
  exact owned boot mount files/known read-only proc/sys metadata, no observed
  raw block or unexpected char/unknown sockets, all owned TCP sockets local
  loopback server port, no extra listener/remote peer. Not lifetime isolation,
  no generic root-writer census or hardware read-protection authority.
* Actual five fixed HTTP requests, full bounded framing, no proxies/redirects,
  exact synthetic admin cookie/password in memory only, explicit disabled
  capacity UI/current:null/checkpoint unavailable, history absent before/during/
  after, exact candidate VmRSS/HWM/Threads/raw ticks and CLK_TCK, snapshot-to-
  snapshot monotonic elapsed and entire candidate lifetime separately.
* pidfd-only graceful TERM, wrapper wait0 within3s, no exact child/listener/UID
  survivors, expected shutdown log and no explicit HTTP/app shutdown errors.
  If not proven, native deadline and independent host watchdog retain/stop VM;
  no generic kill or unsafe retry. No password/cookie/log contents emitted.
* Normal exit cleanup rechecks owned root and exact bounded directory census.
  Non-data dirs empty, source-confirmed flat DataDir files and empty data/plugins
  only; unknown symlink/hardlink/owner/mount/inode/path or content HOLD. Verify all
  before first deletion, immediate fd/inode/type/owner/mode/device/mount/link
  recheck before each unlink/rmdir. Partial deletion retains remainder/HOLD,
  never claims entire tree intact or successful cleanup. No broad recursive rm.
* Final exact guest metadata/UID absence and local serial WORKLOAD_ONLY receipt
  with distinct inline semantic+transport digest, host predeclared expectation
  digest, explicit guest optical serial unavailable if absent, empty-loop count,
  no throughput/protection claim. Complete host capture and independent exact
  VM/seed stop/cleanup still needed for actual acceptance.
