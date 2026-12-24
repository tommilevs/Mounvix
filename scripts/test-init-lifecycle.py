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

    def test_start_does_not_reap_lock_published_after_failed_owner_read(self):
        # Force the exact interleaving: first start owns mkdir but has not
        # published its supervisor; second start's cat observes no owner.
        # Publish the live owner before allowing that failed read to return.
        import shutil
        lock = self.root/'pid.lock'
        marker = self.root/'mkdir-won'
        read = self.root/'owner-read-missing'
        publish = self.root/'publish-owner'
        resume = self.root/'resume-loser'
        self.env.update(FIX_LOCK=str(lock), FIX_MKDIR_WON=str(marker),
                        FIX_READ=str(read), FIX_PUBLISH=str(publish),
                        FIX_RESUME=str(resume), REAL_MKDIR=shutil.which('mkdir'),
                        REAL_CAT=shutil.which('cat'))
        def wrapper(name, body):
            path = self.root/'tools'/name
            path.unlink()
            path.write_text('#!/bin/sh\n' + body)
            path.chmod(0o700)
        wrapper('mkdir', """if [ "$1" = "$FIX_LOCK" ] && "$REAL_MKDIR" "$@"; then
    if [ ! -f "$FIX_MKDIR_WON" ]; then
        : > "$FIX_MKDIR_WON"
        i=0
        while [ ! -f "$FIX_PUBLISH" ] && [ "$i" -lt 100 ]; do
            sleep .05; i=$((i + 1))
        done
        [ -f "$FIX_PUBLISH" ] || exit 1
    fi
    exit 0
fi
exit 1
""")
        wrapper('cat', """if [ "$1" = "$FIX_LOCK/supervisor" ] && [ ! -e "$1" ]; then
    : > "$FIX_READ"
    i=0
    while [ ! -f "$FIX_RESUME" ] && [ "$i" -lt 100 ]; do
        sleep .05; i=$((i + 1))
    done
    exit 1
fi
exec "$REAL_CAT" "$@"\n""")
        def wait_file(path):
            until = time.monotonic() + 5
            while time.monotonic() < until:
                if path.exists():
                    return
                time.sleep(.02)
            self.fail(f'fixture did not reach {path.name}')
        def launch():
            return subprocess.Popen(['/bin/sh', str(self.script), 'start'],
                                    env=self.env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        first = launch()
        loser = None
        try:
            wait_file(marker)
            loser = launch()
            wait_file(read)
            publish.touch()
            self.assertEqual(first.wait(timeout=10), 0)
            wait_file(lock/'supervisor')
            self.wait_count(1)
            original = self.pids()
            resume.touch()
            self.assertEqual(loser.wait(timeout=10), 0)
            time.sleep(.2)
            self.assertEqual(self.pids(), original, 'concurrent start reaped live lock')
            self.assertEqual(self.run_init('stop').returncode, 0)
            self.wait_count(0)
        finally:
            publish.touch()
            resume.touch()
            for process in (first, loser):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=2)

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

class Identity(unittest.TestCase):
    """Fake proc tree; even a regression never signals any real process."""
    def setUp(self):
        import re
        import shlex
        import shutil
        self.tmp = tempfile.TemporaryDirectory(prefix='mounvix-init-identity-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.proc = self.root / 'proc'
        self.proc.mkdir()
        self.bin = self.root / 'server'
        self.server = self.proc / '12345'
        self.server.mkdir()
        (self.server / 'exe').symlink_to(self.bin)
        self.write_stat(self.server, 100)
        self.marker = self.root / 'signals'
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        self.env = dict(os.environ, PATH=str(self.tools) + ':/usr/bin:/bin')
        for name in ('cat', 'readlink', 'ln', 'rm', 'mv'):
            self.env['REAL_' + name.upper()] = shutil.which(name)
        self.env.update(FAKE_PROC=str(self.proc), FAKE_SERVER=str(self.server),
                        FAKE_SIGNAL_LOG=str(self.marker), FAKE_CASE='gone')
        text = SOURCE.read_text()
        # Copy only: production has fixed paths, not a configurable proc view.
        for key, value in {'BIN': self.bin, 'NEW': self.root/'new',
                           'PREV': self.root/'prev', 'PID': self.root/'pid',
                           'LOG': self.root/'log'}.items():
            text = re.sub(r'^'+key+r'=.*$', key+'='+shlex.quote(str(value)),
                          text, flags=re.M)
        text = text.replace('/proc', str(self.proc))
        self.assertEqual(text.count('kill -TERM "$n"'), 1)
        text = text.replace('kill -TERM "$n"', 'fake_term "$n"')
        # A baseline lock liveness check must also remain entirely synthetic.
        text = text.replace('kill -0 "$owner"', '[ -d "$FAKE_PROC/$owner" ]')
        hook = """fake_term() {
    printf '%s\\n' "$1" >> "$FAKE_SIGNAL_LOG"
    case "$FAKE_CASE" in
      wait_reused) "$REAL_CAT" "$FAKE_SERVER/replacement" > "$FAKE_SERVER/stat" ;;
      supervisor_reused)
        "$REAL_CAT" "$FAKE_PROC/54321/replacement" > "$FAKE_PROC/54321/stat"
        "$REAL_RM" -rf -- "$FAKE_SERVER" ;;
      *) "$REAL_RM" -rf -- "$FAKE_SERVER" ;;
    esac
}
"""
        text = text.replace('#!/bin/sh\n', '#!/bin/sh\n' + hook, 1)
        self.script = self.root / 'init'
        self.script.write_text(text)
        self.tool('sleep', 'exit 0\n')
        self.tool('readlink', '''
result=$("$REAL_READLINK" "$1") || exit $?
if [ "$FAKE_CASE" = exe_replaced ] && [ "$1" = "$FAKE_SERVER/exe" ] &&
   [ ! -f "$FAKE_SERVER/changed" ]; then
    : > "$FAKE_SERVER/changed"
    "$REAL_LN" -sfn /unrelated-executable "$1"
fi
printf '%s\\n' "$result"
''')
        self.tool('cat', '''
if [ "$FAKE_CASE" = new_during_supervisor_wait ] &&
   [ "$1" = "$FAKE_PROC/54321/stat" ] && [ -f "$FAKE_SIGNAL_LOG" ]; then
    "$REAL_CAT" "$1"
    "$REAL_MV" "$FAKE_NEW" "$FAKE_PROC/67890"
    "$REAL_RM" -rf -- "$FAKE_PROC/54321" "$FAKE_LOCK"
    exit 0
fi
if [ "$FAKE_CASE" = pid_reused ] && [ "$1" = "$FAKE_SERVER/stat" ]; then
    if [ -f "$FAKE_SERVER/stat_read" ]; then
        "$REAL_CAT" "$1"
        "$REAL_CAT" "$FAKE_SERVER/replacement" > "$1"
        exit 0
    fi
    : > "$FAKE_SERVER/stat_read"
fi
exec "$REAL_CAT" "$@"
''')

    def tool(self, name, body):
        path = self.tools / name
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o700)

    def write_stat(self, proc, tick, name='stat'):
        # Fields 3..21 precede starttime (field22); comm deliberately has ') '.
        (proc / name).write_text(
            f'{proc.name} (fixture) process) S ' + ' '.join(['0']*18 +
            [str(tick), '0']) + '\n')

    def stop(self, case):
        self.env['FAKE_CASE'] = case
        return subprocess.run(['/bin/sh', str(self.script), 'stop'],
                              env=self.env, capture_output=True, text=True, timeout=5)

    def test_exe_replaced_before_term_is_not_signalled(self):
        result = self.stop('exe_replaced')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.marker.exists(), 'replacement PID was signalled')

    def test_reused_starttime_before_term_is_not_signalled(self):
        self.write_stat(self.server, 200, 'replacement')
        result = self.stop('pid_reused')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.marker.exists(), 'reused PID was signalled')

    def test_unknown_starttime_is_not_signalled(self):
        (self.server / 'stat').write_text('12345 malformed\n')
        result = self.stop('gone')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.marker.exists(), 'unverified PID was signalled')

    def test_reused_starttime_during_wait_is_not_success(self):
        self.write_stat(self.server, 200, 'replacement')
        result = self.stop('wait_reused')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('identity changed', result.stderr)
        self.assertEqual(self.marker.read_text(), '12345\n')

    def test_original_pid_gone_is_success(self):
        result = self.stop('gone')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), '12345\n')

    def test_reused_supervisor_wait_preserves_lock(self):
        supervisor = self.proc / '54321'
        supervisor.mkdir()
        (supervisor / 'exe').symlink_to('/bin/sh')
        self.write_stat(supervisor, 100)
        self.write_stat(supervisor, 200, 'replacement')
        lock = self.root / 'pid.lock'
        lock.mkdir()
        (lock / 'supervisor').write_text('54321\n')
        result = self.stop('supervisor_reused')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('identity changed', result.stderr)
        self.assertTrue(lock.is_dir(), 'unverified supervisor lock removed')
        self.assertEqual(self.marker.read_text(), '12345\n')

    def test_new_server_during_supervisor_wait_is_not_success(self):
        supervisor = self.proc / '54321'
        supervisor.mkdir()
        (supervisor / 'exe').symlink_to('/bin/sh')
        self.write_stat(supervisor, 100)
        lock = self.root / 'pid.lock'
        lock.mkdir()
        (lock / 'supervisor').write_text('54321\n')
        new_parent = self.root / 'outside-proc'
        new_parent.mkdir()
        new_process = new_parent / '67890'
        new_process.mkdir()
        (new_process / 'exe').symlink_to(self.bin)
        self.write_stat(new_process, 300)
        self.env.update(FAKE_NEW=str(new_process), FAKE_LOCK=str(lock))
        result = self.stop('new_during_supervisor_wait')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('unexpected server', result.stderr)
        self.assertEqual(self.marker.read_text(), '12345\n')
        self.assertTrue((self.proc / '67890').is_dir())

if __name__ == '__main__':
    unittest.main()
