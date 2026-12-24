"""Official SoundCloud public-metadata OAuth session. Credentials stay in RAM."""
import base64,json,re,time,urllib.request,urllib.error
from urllib.parse import urlencode

TOKEN_URL="https://secure.soundcloud.com/oauth/token"
class OAuthError(RuntimeError):pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def _credential(v,maxlen=4096):
    if not isinstance(v,str) or not 1<=len(v)<=maxlen or any(ord(c)<33 or ord(c)>126 for c in v):
        raise OAuthError("sc_oauth_invalid_input")
    return v

def _access(v):
    v=_credential(v)
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*",v):raise OAuthError("sc_oauth_invalid_input")
    return v

def _exchange(fields,basic=None):
    headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded"}
    if basic is not None:headers["Authorization"]="Basic "+base64.b64encode(basic.encode("ascii")).decode("ascii")
    req=urllib.request.Request(TOKEN_URL,data=urlencode(fields).encode("ascii"),headers=headers,method="POST")
    try:
        # Fixed endpoint, standard TLS, no redirection or implicit proxy.
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(req,timeout=12) as res:
            if res.status!=200 or res.headers.get_content_type()!="application/json":raise OAuthError("sc_oauth_response")
            raw=res.read(65537)
        if len(raw)>65536:raise OAuthError("sc_oauth_response")
        obj=json.loads(raw)
        if not isinstance(obj,dict):raise OAuthError("sc_oauth_response")
        token=_access(obj.get("access_token"))
        refresh=obj.get("refresh_token")
        if refresh is not None:refresh=_credential(refresh)
        expires=obj.get("expires_in")
        if type(expires) is not int or not 1<=expires<=86400:raise OAuthError("sc_oauth_response")
        return token,refresh,expires
    except urllib.error.HTTPError as ex:
        code=ex.code;ex.close()
        raise OAuthError("sc_oauth_http_"+str(code)) from None
    except (OSError,ValueError,TypeError):
        raise OAuthError("sc_oauth_network") from None

class TokenSession:
    def __init__(self,now=time.monotonic):
        self.now=now;self.clear()
    def clear(self):
        self._id=self._secret=self._token=self._refresh=None;self._expires=0
    def _set(self,token,refresh,expires):
        self._token=token;self._refresh=refresh;self._expires=self.now()+max(0,expires-15)
    def manual(self,token):
        token=_access(token);self.clear()
        # This is only a conservative local lifetime; the provider may expire it earlier.
        self._set(token,None,3600)
    def connect(self,client_id,client_secret):
        cid=_credential(client_id,512);secret=_credential(client_secret,1024)
        if ":" in cid:raise OAuthError("sc_oauth_invalid_input")
        token,refresh,expires=_exchange({"grant_type":"client_credentials"},basic=cid+":"+secret)
        self.clear();self._id=cid;self._secret=secret;self._set(token,refresh,expires)
    def renew(self):
        if not(self._id and self._secret and self._refresh):raise OAuthError("sc_oauth_refresh_unavailable")
        refresh=self._refresh;self._refresh=None # single-use; do not retry an uncertain grant
        token,new_refresh,expires=_exchange({"grant_type":"refresh_token","client_id":self._id,"client_secret":self._secret,"refresh_token":refresh})
        self._set(token,new_refresh,expires)
    def token(self):
        return self._token if self._token and self.now()<self._expires else ""
    def remaining(self):return max(0,int(self._expires-self.now())) if self._token else 0
    def can_refresh(self):return bool(self._refresh and self._secret and self._id)
