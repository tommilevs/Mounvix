"""Fixed ordinary HTTP workload. No server starts, credentials in argv, or redirect follows."""
from dataclasses import dataclass
import http.client
import re
import json
import urllib.parse
import http.cookies
from bootstrap import require,Refused,strict_pairs,invalid_constant

BASE="http://127.0.0.1:49283"
ROUTES={"health":("GET","/health",1024,200),"login_get":("GET","/login",16384,200),
        "login_post":("POST","/login",16384,303),"stats":("GET","/stats",262144,200),
        "diagnostics":("GET","/api/v1/diagnostics/bundle",32768,200)}

@dataclass(frozen=True,slots=True)
class Response:
    status:int
    body:bytes
    set_cookie:tuple=()
    location:tuple=()

def password_value(raw):
    # Store writes 32 bytes RawURLEncoding and a terminal LF; no fuzzy trim.
    require(type(raw) is bytes and re.fullmatch(rb"[A-Za-z0-9_-]{43}\n",raw) is not None,
            "synthetic password format")
    return raw[:-1]

def _strict_json(raw):
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=strict_pairs,parse_constant=invalid_constant)
    except (UnicodeError,json.JSONDecodeError):
        raise Refused("invalid bounded synthetic response") from None

def _validate(route,response):
    require(type(route) is str and route in ROUTES and type(response) is Response,"invalid response")
    _,_,limit,code=ROUTES[route]
    require(type(response.status) is int and response.status==code and type(response.body) is bytes and
            len(response.body)<=limit and type(response.set_cookie) is tuple and type(response.location) is tuple,
            "synthetic HTTP status/response bound")
    return response

def workload(adapter,password_source):
    """Fixed order with fake seam. Live adapter requires process identity checks.
    Adapter returns bounded response only; callbacks for candidate metrics/history
    must use exact owned identities, not arbitrary supplied paths.
    """
    health=_strict_json(_validate("health",adapter.request("health")).body)
    require(type(health) is dict and health.get("ok") is True and health.get("version")=="0.2.8","health mismatch")
    before=adapter.snapshot()
    password=password_value(password_source())
    _validate("login_get",adapter.request("login_get"))
    login=_validate("login_post",adapter.request("login_post",password=password))
    del password
    require(login.location==("/stats",) and len(login.set_cookie)==1,"login redirect/cookie mismatch")
    raw_cookie=login.set_cookie[0]
    require(type(raw_cookie) is str and len(raw_cookie)<=512,"cookie bound")
    attrs=[x.strip().partition("=")[0].lower() for x in raw_cookie.split(";")]
    require(len(attrs)==len(set(attrs)) and set(attrs)=={"mvx","path","max-age","httponly","samesite"},
            "unexpected cookie attributes")
    jar=http.cookies.SimpleCookie()
    try: jar.load(raw_cookie)
    except http.cookies.CookieError: raise Refused("login cookie invalid") from None
    require(set(jar)=={"mvx"} and re.fullmatch(r"[a-f0-9]{48}",jar["mvx"].value) is not None and
            jar["mvx"]["path"]=="/" and bool(jar["mvx"]["httponly"]) and not jar["mvx"]["secure"] and
            jar["mvx"]["max-age"]=="43200" and jar["mvx"]["samesite"]=="Lax" and not jar["mvx"]["domain"],
            "login cookie mismatch")
    token=jar["mvx"].value
    stats=_validate("stats",adapter.request("stats",token=token)).body
    require(b"Capacity sampling disabled" in stats and b'name="capacity_history"' not in stats,"capacity UI mismatch")
    diag=_strict_json(_validate("diagnostics",adapter.request("diagnostics",token=token)).body)
    del token,jar,login
    require(type(diag) is dict and type(diag.get("local_capacity")) is dict and
            diag["local_capacity"].get("state")=="unavailable" and
            "current" in diag["local_capacity"] and diag["local_capacity"]["current"] is None and type(diag.get("checkpoint_state")) is dict and
            diag["checkpoint_state"].get("capacity")=="unavailable","capacity diagnostics mismatch")
    require(adapter.history_absent(),"capacity history unexpectedly present")
    return before,adapter.snapshot()

def bounded_response(res,limit):
    """Read exactly one complete framing mode. No partial HTML acceptance."""
    hdr=res.getheaders()
    lengths=[v for k,v in hdr if k.lower()=="content-length"]
    transfers=[v for k,v in hdr if k.lower()=="transfer-encoding"]
    require(len(lengths)<=1 and len(transfers)<=1 and not (lengths and transfers),"ambiguous HTTP framing")
    expected=None
    if lengths:
        require(re.fullmatch(r"(?:0|[1-9][0-9]{0,8})",lengths[0]) is not None,"invalid content length")
        expected=int(lengths[0])
        require(expected<=limit,"response size bound")
    elif transfers:
        require(transfers[0].lower()=="chunked" and res.chunked,"unknown transfer framing")
    else:
        require(res.will_close,"unbounded persistent HTTP framing")
    raw=res.read(limit+1)
    require(type(raw) is bytes and len(raw)<=limit and res.isclosed() and
            (expected is None or len(raw)==expected),"response incomplete or oversized")
    return raw

class LoopbackHTTP:
    """Fixed endpoint only. Candidate ownership callback required before/after.
    This adapter must later be wrapped by independent native/host hard deadlines.
    Do not invoke on development host or outside admitted disposable guest.
    """
    def __init__(self,prove_identity,snapshot,history_absent):
        self._prove=prove_identity
        self.snapshot=snapshot
        self.history_absent=history_absent

    def request(self,route,*,password=None,token=None):
        require(type(route) is str and route in ROUTES and self._prove(),"owned listener unavailable")
        method,path,limit,_=ROUTES[route]
        headers={"Connection":"close"}
        body=None
        if route=="login_post":
            require(token is None and type(password) is bytes and password_value(password+b"\n")==password,"invalid synthetic input")
            body=urllib.parse.urlencode({"username":"admin","password":password.decode("ascii"),"next":"/stats"}).encode("ascii")
            headers.update({"Origin":BASE,"Content-Type":"application/x-www-form-urlencoded"})
        elif route in ("stats","diagnostics"):
            require(password is None and type(token) is str and re.fullmatch(r"[a-f0-9]{48}",token),"invalid synthetic session")
            headers["Cookie"]="mvx="+token
        else:
            require(password is None and token is None,"unexpected synthetic auth")
        conn=http.client.HTTPConnection("127.0.0.1",49283,timeout=2)
        try:
            conn.request(method,path,body=body,headers=headers)
            res=conn.getresponse()
            raw=bounded_response(res,limit)
            out=Response(res.status,raw,tuple(v for k,v in res.getheaders() if k.lower()=="set-cookie"),
                         tuple(v for k,v in res.getheaders() if k.lower()=="location"))
        except (OSError,http.client.HTTPException):
            raise Refused("bounded loopback request failed") from None
        finally:
            conn.close()
        require(self._prove(),"owned listener changed")
        return out
