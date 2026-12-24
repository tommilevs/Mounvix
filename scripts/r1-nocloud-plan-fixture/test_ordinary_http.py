import unittest
from ordinary_http import *

class Fake:
    def __init__(self):
        self.calls=[]
        self.responses={
            "health":Response(200,b'{"ok":true,"version":"0.2.8"}'),
            "login_get":Response(200,b"login"),
            "login_post":Response(303,b"",("mvx="+"b"*48+"; Path=/; HttpOnly; SameSite=Lax",),("/stats",)),
            "stats":Response(200,b"Capacity sampling disabled"),
            "diagnostics":Response(200,b'{"local_capacity":{"state":"unavailable"},"checkpoint_state":{"capacity":"unavailable"}}')}
    def request(self,r,**kwargs):
        self.calls.append(r)
        if r=="login_post":assert kwargs=={"password":b"a"*43}
        if r in ("stats","diagnostics"):assert kwargs=={"token":"b"*48}
        return self.responses[r]
    def snapshot(self):self.calls.append("snapshot");return len(self.calls)
    def history_absent(self):self.calls.append("history");return True

class HTTPTests(unittest.TestCase):
    def test_exact_workload_order(self):
        f=Fake()
        self.assertEqual(workload(f,lambda:b"a"*43+b"\n"),(2,8))
        self.assertEqual(f.calls,["health","snapshot","login_get","login_post","stats","diagnostics","history","snapshot"])
    def test_reject_status_bounds_cookie_redirect_and_capacity(self):
        cases=[("health",Response(200,b"x"*1025)),("login_post",Response(303,b"",(),("http://elsewhere",))),
               ("stats",Response(200,b'Capacity sampling disabled name="capacity_history"')),
               ("diagnostics",Response(200,b'{"local_capacity":{"state":"unavailable","current":1},"checkpoint_state":{"capacity":"unavailable"}}')),
               ("health",Response(200,b'{"ok":true,"ok":true,"version":"0.2.8"}'))]
        for k,r in cases:
            f=Fake();f.responses[k]=r
            with self.assertRaises(Refused):workload(f,lambda:b"a"*43+b"\n")
    def test_password_exact(self):
        for raw in (b"",b"a"*43,b"a"*43+b"\r\n",b"!"*43+b"\n"):
            with self.assertRaises(Refused):password_value(raw)

if __name__=="__main__":unittest.main()
