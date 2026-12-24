import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from ordinary_owned_tree import _read_exact,_write_all,_same_entry,_names,OwnedTree
from ordinary_native_pins import _glibc
from bootstrap import Refused

class OwnedTreeTests(unittest.TestCase):
    def test_tiny_owned_regular_readback(self):
        # Harmless user-owned tiny temporary fixture only, no actual RootPin,
        # chown/chmod, block metadata, subprocess or application.
        with tempfile.TemporaryDirectory() as d:
            parent=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                fd=os.open("sample",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
                try:
                    _write_all(fd,b"synthetic")
                    self.assertEqual(_read_exact(fd,9),b"synthetic")
                    self.assertEqual(_same_entry(parent,"sample",fd).st_ino,os.fstat(fd).st_ino)
                    self.assertEqual(_names(parent),["sample"])
                    with self.assertRaises(Refused):_read_exact(fd,8)
                    with self.assertRaises(Refused):_names(parent,0)
                    os.rename("sample","other",src_dir_fd=parent,dst_dir_fd=parent)
                    fresh=os.open("sample",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600,dir_fd=parent)
                    os.close(fresh)
                    with self.assertRaises(Refused):_same_entry(parent,"sample",fd)
                finally:os.close(fd)
            finally:os.close(parent)

    def test_refuse_nonlive_pin(self):
        with self.assertRaises(Refused):OwnedTree(None)

    def test_glibc_bound(self):
        self.assertEqual(_glibc("glibc 2.36"),(2,36))
        for bad in (None,"glibc 2.33","GLIBC 2.36","glibc 2.36 extra"):
            with self.assertRaises(Refused):_glibc(bad)

if __name__=="__main__":unittest.main()
