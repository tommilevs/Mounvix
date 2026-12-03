#!/usr/bin/env python3
"""Exercise the real init script with a disposable native server, without pkill."""
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'packaging/init.d/S99mounvix'

class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='mounvix-init-')
        self.root = Path(self.tmp.name)
        self.bin = self.root / 'server'
        c = self.root / 'server.c'
        c.write_text('#include <unistd.h>\n#include <signal.h>\n#include <stdlib.h>\n'
                     'void update(int s){_exit(75);}\nvoid crash(int s){_exit(1);}\n'
                     'int main(void){signal(SIGUSR1,update);signal(SIGUSR2,crash);for(;;)pause();}\n')
        subprocess.run(['cc', str(c), '-o', str(self.bin)], check=True)
        text = SOURCE.read_text()
        for key, value in {'BIN': self.bin, 'NEW': self.root/'new', 'PREV': self.root/'prev', 'PID': self.root/'pid', 'LOG': self.root/'log'}.items():
            import re
            text = re.sub(r'^'+key+r'=.*$', key+'='+str(value), text, flags=re.M)
        self.script = self.root/'init'
        self.script.write_text(text)
        # A PATH without pgrep/pkill: the firmware supplies neither reliably.
        tools = self.root/'tools'
        tools.mkdir()
        for name in ['readlink', 'mkdir', 'rmdir', 'rm', 'sleep', 'cat', 'cp', 'chmod', 'mv']:
            import shutil
            (tools/name).symlink_to(shutil.which(name))
        self.env = dict(os.environ, PATH=str(tools))

    def pids(self):
        result = []
        for p in Path('/proc').glob('[0-9]*/exe'):
            try:
                if os.readlink(p).removesuffix(' (deleted)') == str(self.bin):
                    result.append(int(p.parent.name))
            except OSError:
                pass
        return result

    def wait_count(self, count):
        until = time.monotonic()+5
        while time.monotonic()<until:
            if len(self.pids()) == count:
                return
            time.sleep(.05)
        self.assertEqual(len(self.pids()), count)

    def run_init(self, action):
        return subprocess.run(['/bin/sh', str(self.script), action], env=self.env,
                              capture_output=True, text=True, timeout=15)

    def tearDown(self):
        for pid in self.pids():
            try: os.kill(pid, signal.SIGKILL)
            except ProcessLookupError: pass
        time.sleep(.1)
        self.tmp.cleanup()

    def test_repeated_start_is_singleton_and_stop_works_without_pkill(self):
        self.assertEqual(self.run_init('start').returncode, 0)
        self.wait_count(1)
        first = self.pids()
        self.assertEqual(self.run_init('start').returncode, 0)
        time.sleep(.2)
        self.assertEqual(self.pids(), first, 'repeated start spawned a second server')
        self.assertEqual(self.run_init('status').stdout.strip(), 'alive')
        self.assertEqual(self.run_init('stop').returncode, 0)
        self.wait_count(0)
        self.assertNotEqual(self.run_init('status').returncode, 0)

    def wait_replaced(self, first):
        until = time.monotonic()+5
        while time.monotonic()<until:
            now = self.pids()
            if len(now) == 1 and now != first:
                return
            time.sleep(.05)
        self.fail('supervisor did not replace the server')

    def test_requested_update_replaces_binary_and_keeps_previous(self):
        import shutil
        shutil.copy2(self.bin, self.root/'new')
        self.run_init('start')
        self.wait_count(1)
        first = self.pids()
        os.kill(first[0], signal.SIGUSR1)
        self.wait_replaced(first)
        self.assertTrue((self.root/'prev').exists())
        self.assertFalse((self.root/'new').exists())
        self.run_init('stop')
        self.wait_count(0)

    def test_crash_rolls_back_but_intentional_stop_does_not(self):
        import shutil
        shutil.copy2(self.bin, self.root/'prev')
        self.run_init('start')
        self.wait_count(1)
        first = self.pids()
        os.kill(first[0], signal.SIGUSR2)
        self.wait_replaced(first)
        self.assertFalse((self.root/'prev').exists())
        shutil.copy2(self.bin, self.root/'prev')
        self.run_init('stop')
        self.wait_count(0)
        self.assertTrue((self.root/'prev').exists(), 'intentional stop consumed rollback')

    def test_stale_lock_is_recovered_without_signalling_unrelated_pid(self):
        lock = self.root/'pid.lock'
        lock.mkdir()
        (lock/'supervisor').write_text('999999999\n')
        (self.root/'pid').write_text(str(os.getpid()))
        self.assertEqual(self.run_init('start').returncode, 0)
        self.wait_count(1)
        self.assertEqual(self.run_init('stop').returncode, 0)
        self.wait_count(0)
        self.assertFalse(lock.exists())

    def test_parallel_start_creates_only_one_server(self):
        processes = [subprocess.Popen(['/bin/sh', str(self.script), 'start'],
                     env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                     for _ in range(6)]
        for process in processes:
            self.assertEqual(process.wait(timeout=10), 0)
        self.wait_count(1)
        time.sleep(.2)
        self.assertEqual(len(self.pids()), 1)
        self.run_init('stop')
        self.wait_count(0)

    def test_stop_recovers_missing_pid_and_restart_replaces_process(self):
        self.run_init('start')
        self.wait_count(1)
        first = self.pids()
        (self.root/'pid').unlink(missing_ok=True)
        self.assertEqual(self.run_init('restart').returncode, 0)
        self.wait_count(1)
        self.assertNotEqual(self.pids(), first)
        self.run_init('stop')
        self.wait_count(0)

if __name__ == '__main__':
    unittest.main()
