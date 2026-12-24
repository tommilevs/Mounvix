"""Post-exit owned-tree cleanup, guest source only. No raw device operations."""
import os
import stat
from bootstrap import require
from ordinary_owned_tree import OwnedTree,FLAGS,D_FLAGS,_same_entry,_same_mount,_names,_mount_id,_no_file_cap,_no_dir_acl
from ordinary_process_plan import Entry,cleanup_order,MAX_ENTRIES,MAX_DEPTH
from ordinary_candidate import Candidate,_gone,_listeners,no_uid_processes

def _entry(path,fd,facts):
    s=_same_mount(fd,facts)
    require(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),"unknown owned file type")
    if stat.S_ISDIR(s.st_mode):_no_dir_acl(fd)
    else:_no_file_cap(fd)
    return Entry(path,"directory" if stat.S_ISDIR(s.st_mode) else "file",s.st_uid,s.st_gid,
                 stat.S_IMODE(s.st_mode),s.st_nlink,(os.major(s.st_dev),os.minor(s.st_dev)),
                 _mount_id(fd),s.st_ino)

def _absent(tree,candidate):
    require(type(tree) is OwnedTree and type(candidate) is Candidate and candidate.tree is tree and
            tree.started and candidate.stopped and candidate.proc.poll()==0 and candidate.pidfd is not None and
            _gone(candidate.pidfd) and _listeners()==(),"candidate lifetime not closed")
    no_uid_processes()
    tree._recheck()

def cleanup_after_exit(tree,candidate):
    """Only exact normal exit. Unknown/partial outcome retains entire tree.
    Preflight bounded census then deepest-first dirfd-relative exact cleanup.
    """
    _absent(tree,candidate)
    root=tree.root_fd
    require(root is not None,"owned tree missing")
    names=_names(root)
    require(set(names)=={e.name for e in tree.entries} and len(names)==len(tree.entries),"unknown top-level owned entry")
    for e in tree.entries:tree._check(e)
    opened={}
    facts=tree.facts
    entries=[_entry((),root,facts)]
    opened[()]=root
    def visit(path):
        parent=opened[path]
        require(len(path)<MAX_DEPTH,"owned depth bound")
        for name in _names(parent):
            p=path+(name,)
            require(len(entries)<MAX_ENTRIES,"owned entry count bound")
            st=os.stat(name,dir_fd=parent,follow_symlinks=False)
            require(stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode),"unsupported owned entry")
            fd=os.open(name,D_FLAGS if stat.S_ISDIR(st.st_mode) else FLAGS,dir_fd=parent)
            try:
                now=_same_entry(parent,name,fd)
                require((now.st_dev,now.st_ino)==(st.st_dev,st.st_ino),"owned entry raced")
                e=_entry(p,fd,facts)
            except BaseException:
                os.close(fd);raise
            opened[p]=fd;entries.append(e)
            if e.kind=="directory":visit(p)
    try:
        visit(())
        order=cleanup_order(facts,tuple(entries))
        # Confirm same complete census and no live candidate before deletion.
        _absent(tree,candidate)
        for e in order:
            fd=opened[e.path]
            require(_entry(e.path,fd,facts)==e,"owned census changed")
            if e.path:_same_entry(opened[e.path[:-1]],e.path[-1],fd)
            if e.kind=="directory":
                expected={p[-1] for p in opened if p and p[:-1]==e.path}
                require(set(_names(fd))==expected,"owned directory census changed")
        for e in order:
            fd=opened[e.path]
            if e.path:
                parent=opened[e.path[:-1]];name=e.path[-1]
            else:parent=tree.parent;name=tree.leaf
            _same_entry(parent,name,fd);_same_mount(fd,facts)
            if e.kind=="directory":
                require(_names(fd)==[],"owned dir not empty")
                os.rmdir(name,dir_fd=parent)
            else:os.unlink(name,dir_fd=parent)
        try:os.stat(tree.leaf,dir_fd=tree.parent,follow_symlinks=False)
        except FileNotFoundError:pass
        else:require(False,"owned cleanup path still present")
        # No tree._recheck after deletion (it intentionally pins old path).
        no_uid_processes()
        require(_listeners()==() and _gone(candidate.pidfd),"candidate state changed after cleanup")
        return True
    finally:
        for path,fd in sorted(opened.items(),key=lambda x:-len(x[0])):
            if path:os.close(fd)
