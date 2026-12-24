"""V4 source metadata only; no audio requests, media URLs, or queue operations.
Search shapes adapted from mus beta backend/external_catalog.py (c20c2de2).
SoundCloud uses the authorized official metadata API, not a stream extractor.
"""
from __future__ import annotations
import json, os, re, time, urllib.request, urllib.error
from difflib import SequenceMatcher
from html.parser import HTMLParser
from urllib.parse import quote, urlencode, urlsplit, urljoin, unquote
from pathlib import Path
from collections import defaultdict

MAX_RESPONSE=2*1024*1024
HITMO="https://hitmo.co"
SC="https://api.soundcloud.com"
YID=re.compile(r"[1-9][0-9]{0,31}\Z")

class MetadataUnavailable(RuntimeError): pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def _get(url,kind,headers=None,*,_redirected=False):
    """Fixed metadata routes only; never follows redirects or reads audio."""
    parts=urlsplit(url)
    valid=(parts.scheme=="https" and not parts.username and not parts.password and
           ((parts.netloc=="hitmo.co" and parts.path.startswith("/muzyka/") and kind=="html")
            or (parts.netloc=="api.soundcloud.com" and parts.path=="/tracks" and kind=="json")))
    if not valid: raise MetadataUnavailable("metadata_route_denied")
    req=urllib.request.Request(url,headers={"Accept":"text/html" if kind=="html" else "application/json",
                                           "User-Agent":"FreeDom-V4-Metadata/1",**(headers or {})})
    # Explicitly no arbitrary proxy from environment. System VPN stays in effect.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        with opener.open(req,timeout=10) as r:
            ctype=r.headers.get_content_type()
            if r.status!=200 or (kind=="html" and ctype!="text/html") or (kind=="json" and ctype not in ("application/json","application/vnd.soundcloud+json")):
                raise MetadataUnavailable("metadata_content_type")
            raw=r.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:raise MetadataUnavailable("metadata_response_limit")
            return raw.decode("utf-8","replace")
    except urllib.error.HTTPError as e:
        # The canonical site normalizes search paths (301). Allow only one
        # same-host redirect to the same decoded search term; never a media URL.
        location=e.headers.get("Location","");code=e.code;e.close()
        if kind=="html" and code in (301,302,303,307,308) and not _redirected and location:
            target=urljoin(url,location);t=urlsplit(target)
            if (t.scheme=="https" and t.netloc=="hitmo.co" and not t.query and not t.fragment and
                    t.path.startswith("/muzyka/") and
                    unquote(t.path).rstrip("/").casefold()==unquote(parts.path).rstrip("/").casefold()):
                return _get(target,kind,headers,_redirected=True)
        raise MetadataUnavailable("metadata_http_"+str(code)) from None
    except (OSError,ValueError) as e:
        raise MetadataUnavailable("metadata_network") from None

def _row(provider,sid,artist,title,duration_ms,explicit=None,version=None):
    if not isinstance(sid,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}",sid):return None
    if not isinstance(artist,str) or not artist.strip() or len(artist)>500:return None
    if not isinstance(title,str) or not title.strip() or len(title)>500:return None
    if type(duration_ms) is not int or not 0<duration_ms<=1800000:return None
    return {"provider":provider,"source_id":sid,"artist":artist.strip(),"title":title.strip(),
            "duration_ms":duration_ms,"explicit":explicit,"version_label":version,
            "rights_confirmed":False,"queue_ready":False}

# The same class selectors and stable numeric path IDs as the mus beta Hitmo
# catalog parser. Only metadata-bearing fields are retained; all media attrs discarded.
class _Node:
    def __init__(self,tag="",attrs=(),parent=None):
        self.tag=tag;self.cls=set(dict(attrs).get("class","").split())
        self.href=dict(attrs).get("href","") if tag=="a" else "";self.tid=dict(attrs).get("data-tid","") if "muzmo-track" in self.cls else "";self.parent=parent;self.children=[]
    def text(self):
        return " ".join(" ".join(x.text() if isinstance(x,_Node) else x for x in self.children).split())
    def descendants(self):
        for x in self.children:
            if isinstance(x,_Node):yield x;yield from x.descendants()
    def first(self,classes):
        return next((x for x in self.descendants() if x.cls.intersection(classes)),None)

class _HTML(HTMLParser):
    voids={"area","base","br","col","embed","hr","img","input","link","meta","param","source","track","wbr"}
    def __init__(self):super().__init__(convert_charrefs=True);self.root=_Node();self.stack=[self.root]
    def handle_starttag(self,tag,attrs):
        # Do not retain script, media URLs or attributes apart from class/track href.
        n=_Node(tag,attrs,self.stack[-1]);self.stack[-1].children.append(n)
        if tag not in self.voids:self.stack.append(n)
    def handle_startendtag(self,tag,attrs):
        n=_Node(tag,attrs,self.stack[-1]);self.stack[-1].children.append(n)
    def handle_endtag(self,tag):
        for i in range(len(self.stack)-1,0,-1):
            if self.stack[i].tag==tag:self.stack=self.stack[:i];break
    def handle_data(self,data):
        if self.stack[-1].tag not in {"script","style"}:self.stack[-1].children.append(data)

def parse_hitmo(html):
    parser=_HTML();parser.feed(html)
    rows={}
    for link in parser.root.descendants():
        if link.tag!="a" or not link.href:continue
        parsed=urlsplit(link.href)
        if parsed.netloc and (parsed.scheme!="https" or parsed.netloc!="hitmo.co"):continue
        m=re.fullmatch(r"/(?:tracks?|song)/(\d+)(?:[/-].*)?",parsed.path)
        if not m and not parsed.path.startswith("/track/"):continue
        node=link
        while node.parent and not node.cls.intersection({"track","muzmo-track"}):node=node.parent
        if not node.cls.intersection({"track","muzmo-track"}):continue
        if m:sid="hitmo:"+m[1]
        elif re.fullmatch(r"[a-fA-F0-9]{32}",node.tid) and node.tid.casefold() in parsed.path.casefold():
            # Modern public page uses opaque metadata identity; not an audio file ID.
            sid="hitmo-meta:"+node.tid.casefold()
        else:continue
        title=node.first({"track__title","muzmo-track__title"})
        artist=node.first({"track__desc","track__artist","muzmo-track__artist"})
        duration=node.first({"track__fulltime","track__time","track__duration","short-track__time"})
        clock=re.fullmatch(r"(\d+):([0-5]\d)",duration.text()) if duration else None
        if not(title and artist and clock):continue
        row=_row("hitmo",sid,artist.text(),title.text(),(int(clock[1])*60+int(clock[2]))*1000)
        if row:rows[row["source_id"]]=row
    return list(rows.values())[:30]

def parse_soundcloud(raw):
    obj=json.loads(raw);items=obj.get("collection",[]) if isinstance(obj,dict) else obj
    if not isinstance(items,list):raise MetadataUnavailable("metadata_schema")
    rows={}
    for item in items[:50]:
        if not isinstance(item,dict) or item.get("sharing")!="public":continue
        sid=item.get("id")
        if type(sid) is not int or sid<=0:continue
        # Do not substitute account/uploader name for artist credit.
        pub=item.get("publisher_metadata") or {}
        if not isinstance(pub,dict):continue
        artist=item.get("metadata_artist") or pub.get("artist") or item.get("artist")
        title=item.get("title");dur=item.get("duration")
        explicit=pub.get("explicit")
        flag="explicit" if explicit is True else "clean" if explicit is False else None
        row=_row("soundcloud","sc:"+str(sid),artist,title,dur,flag,None)
        if row:rows[row["source_id"]]=row
    return list(rows.values())[:30]

def search(provider,query,*,sc_token=None):
    query=" ".join(query.split())
    if not query or len(query)>250:raise MetadataUnavailable("metadata_query")
    if provider=="hitmo":
        return parse_hitmo(_get(HITMO+"/muzyka/"+quote(query,safe=""),"html"))
    if provider=="soundcloud":
        token=(os.getenv("FREEDOM_SC_METADATA_TOKEN","") if sc_token is None else sc_token).strip()
        if not token:raise MetadataUnavailable("soundcloud_authorized_metadata_token_missing")
        if len(token)>4096 or any(c.isspace() for c in token):raise MetadataUnavailable("soundcloud_token_invalid")
        # No tokens in URL or reports. Official API metadata only; no format resolution.
        return parse_soundcloud(_get(SC+"/tracks?"+urlencode({"q":query,"limit":20,"linked_partitioning":"true"}),
                                     "json",{"Authorization":"OAuth "+token}))
    raise MetadataUnavailable("metadata_provider_denied")

_TRANSLIT = str.maketrans({
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu",
    "я": "ya",
})

# Разделители артистов: запятая, &, /, +, feat., ft., x/х, "и", and ...
_ARTIST_SPLIT_RE = re.compile(
    r"\s*(?:,|;|&|/|\+|×|\bfeat\.?(?=\s|$)|\bft\.?(?=\s|$)|\bfeaturing\b|\bvs\.?(?=\s|$)"
    r"|\bprod\.?(?=\s|$)|\bwith\b|(?<=\s)[xх](?=\s)|(?<=\s)и(?=\s)|(?<=\s)and(?=\s))\s*",
    re.IGNORECASE,
)
# Мусор в названиях: (feat. ...), [Remix], - Remastered 2011, "при уч. ..." и т.п.
_BRACKETS_RE = re.compile(r"\s*[\(\[\{][^\)\]\}]*[\)\]\}]")
_VERSION_TAIL_RE = re.compile(
    r"\s+[-–—]\s+[^-–—]*\b(?:remaster(?:ed)?|radio edit|version|edit|remix|mix|live|acoustic|instrumental|from)\b[^-–—]*$",
    re.IGNORECASE,
)
_FEAT_TAIL_RE = re.compile(r"\s*(?:[-–—]\s*)?\b(?:feat\.?|ft\.?|featuring|при уч(?:астии|\.)?|prod\.?)\s+.*$", re.IGNORECASE)
_JUNK_WORDS_RE = re.compile(r"\b(?:official|audio|video|lyric video|lyrics|explicit|mp3|320\s*kbps|hq|hd)\b", re.IGNORECASE)


def norm(s: str) -> str:
    """lower + ё→е + только буквы/цифры/пробелы + схлопнутые пробелы."""
    s = (s or "").lower().replace("ё", "е")
    s = re.sub(r"[^\w\s]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def translit(s: str) -> str:
    return norm(s).translate(_TRANSLIT)


def split_artists(artist: str) -> list[str]:
    """'Каспийский Груз, Rigos & SLIMUS' -> ['Каспийский Груз', 'Rigos', 'SLIMUS']."""
    parts = [p.strip(" .-–—") for p in _ARTIST_SPLIT_RE.split(artist or "")]
    return list(dict.fromkeys(p for p in parts if p))


def clean_title(title: str) -> str:
    """Название без скобок, feat-хвостов, версий и знаков препинания ('18+' -> '18')."""
    t = title or ""
    t = _BRACKETS_RE.sub("", t)
    t = _VERSION_TAIL_RE.sub("", t)
    t = _FEAT_TAIL_RE.sub("", t)
    t = _JUNK_WORDS_RE.sub(" ", t)
    t = re.sub(r"[^\w\s]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    if t:
        return t
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", title or "")).strip()


def first_words(s: str, n: int = 3) -> str:
    return " ".join((s or "").split()[:n])


def build_search_queries(artist: str, title: str, limit: int = 5) -> list[str]:
    """Варианты поисковых запросов от точного к мягкому (без дублей)."""
    artists = [a for a in split_artists(artist) if norm(a) != "unknown"]
    main = artists[0] if artists else ""
    ctitle = clean_title(title)
    short = first_words(ctitle, 3) if len(ctitle.split()) >= 4 else ""

    raw: list[str] = []
    if main:
        raw.append(f"{main} {ctitle}")                      # 1) главный артист + чистое название
    if len(artists) > 1:
        raw.append(f"{' '.join(artists)} {ctitle}")         # 2) все артисты + название
    if main and short:
        raw.append(f"{main} {short}")                       # 3) артист + первые слова названия
    if len(artists) > 1:
        raw.append(f"{artists[1]} {ctitle}")                # 4) фит-артист + название
    if len(norm(ctitle)) >= 5:
        raw.append(ctitle)                                  # 5) только название (если оно не слишком короткое)
    if not raw:
        raw.append(ctitle or title or "")

    out, seen = [], set()
    for q in raw:
        q = re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", q)).strip()
        key = norm(q)
        if q and key not in seen:
            seen.add(key)
            out.append(q)
    return out[:limit]


def _has_word(hay: str, needle: str) -> bool:
    if not needle:
        return False
    return re.search(rf"(?<!\w){re.escape(needle)}(?!\w)", hay) is not None


def _segments(raw: str) -> list[str]:
    parts = re.split(r"\s[-–—|:•]\s|[()\[\]]|\s{2,}", raw or "")
    return [n for n in (norm(p) for p in parts) if n]


def _fuzzy_in(needle: str, segs: list[str], thr: float) -> bool:
    return any(SequenceMatcher(None, needle, seg).ratio() >= thr for seg in segs)


def match_track(candidate_text: str, artist: str, title: str) -> bool:
    """Подходит ли кандидат (заголовок страницы / заголовок трека) под запрошенный артист+название.

    Требуем совпадение И названия, И (любого из) артистов — иначе короткие названия
    вроде '18' или 'Тюльпан' цепляют чужие треки.
    """
    cand = norm(candidate_text)
    if not cand:
        return False
    cand_tr = translit(cand)
    segs = _segments(candidate_text)
    segs_tr = [translit(s) for s in segs]

    # --- название ---
    ctitle = norm(clean_title(title))
    t_norms = [n for n in dict.fromkeys([ctitle, norm(title)]) if n]
    words = ctitle.split()
    if len(words) >= 4:
        t_norms.append(" ".join(words[:3]))
    title_ok = any(
        _has_word(cand, t) or _has_word(cand_tr, translit(t))
        or _fuzzy_in(t, segs, 0.84) or _fuzzy_in(translit(t), segs_tr, 0.84)
        for t in t_norms
    )
    if not title_ok:
        return False

    # --- артист ---
    a_norms = [n for n in dict.fromkeys([norm(a) for a in split_artists(artist)] + [norm(artist)]) if n]
    if not a_norms or norm(artist) == "unknown":
        return True
    return any(
        _has_word(cand, a) or _has_word(cand_tr, translit(a))
        or _fuzzy_in(a, segs, 0.82) or _fuzzy_in(translit(a), segs_tr, 0.82)
        for a in a_norms
    )


# ============================================================
# ОТСЕВ «НЕ ТЕХ» ВЕРСИЙ: по маркерам в названии и по длительности
# ============================================================
# '*' на конце — основа слова (ускорен* ловит «ускоренная», «ускоренный»...).
BAD_WORDS = [
    '8d', '8 d', '8-d', '8d audio', 'echo', 'эхо', 'cover', 'instrumental', 'минус', 'кавер',
    'slowed', 'reverb', 'speed up', 'sped up', 'speedup', 'nightcore', 'найткор',
    'ускорен*', 'замедлен*', 'remix', 'ремикс*', 'mashup', 'karaoke', 'караоке', 'live',
]


def _compile_bad_patterns():
    pats = []
    for bad in BAD_WORDS:
        core = norm(bad.rstrip("*"))
        if core:
            tail = r"\w*" if bad.endswith("*") else r"(?!\w)"
            pats.append(re.compile(rf"(?<!\w){re.escape(core)}{tail}"))
    return pats


_BAD_PATTERNS = _compile_bad_patterns()


def has_bad_marker(text: str, requested_title: str = "") -> bool:
    """True, если в тексте есть маркер другой версии (slowed, 8D, remix, live...),
    которого нет в самом запрошенном названии (трек 'Echo' или '... (Remix)' не режем)."""
    t, req = norm(text), norm(requested_title)
    return any(p.search(t) and not p.search(req) for p in _BAD_PATTERNS)


_UNCENSORED_LABEL = re.compile(r"\b(?:без\s+(?:цензуры|запик\w*)|no\s+(?:censorship|bleeps?))\b")
_CENSORED_LABEL = re.compile(
    r"\b(?:clean(?:\s+(?:edit|version))?|censored|radio\s+edit|цензурирован\w*|"
    r"запик\w*|без\s+мата|с\s+цензурой)\b"
)


def has_censored_label(text: str, requested_title: str = "") -> bool:
    label = _UNCENSORED_LABEL.sub("", norm(text))
    base_title = re.split(r"[\[(]|\s+[-–—]\s+", requested_title, maxsplit=1)[0]
    requested = {match[0] for match in _CENSORED_LABEL.finditer(norm(base_title))}
    return any(match[0] not in requested for match in _CENSORED_LABEL.finditer(label))



def candidate_checks(card, provider, token, stop):
    title = re.sub(r"\s*\((?:explicit|clean)\)\s*$", "", card["title"], flags=re.I)
    artists = ", ".join(card["artists"])
    queries = [card["artists"][0] + " " + title]
    queries.extend(build_search_queries(artists, title))
    results = {}
    attempted = set()
    for query in queries:
        if len(attempted) >= 3 or (stop and stop()):
            break
        key = norm(query)
        if not key or key in attempted or len(query) > 250:
            continue
        attempted.add(key)
        try:
            rows = search(provider, query, sc_token=token)
        except MetadataUnavailable as exc:
            if not results:
                raise
            return list(results.values()), str(exc)
        for row in rows:
            sid = row["source_id"]
            if sid in results:
                continue
            status = evaluate(card, row)
            results[sid] = {**row, "match": status}
        if any(item["match"] == "metadata_match_version_review" for item in results.values()):
            break
    if not attempted and not (stop and stop()):
        raise MetadataUnavailable("metadata_query")
    return list(results.values()), None


def review_order(row):
    tier = {"metadata_match_version_review": 0, "similar_title_review": 1}
    return tier.get(row["match"], 2)


def evaluate(card,row):
    from v4_inventory import sources
    def label(value):
        return sources.norm(re.sub(r"\s*\((?:explicit|clean)\)\s*$","",value,flags=re.I))
    title = card["title"]
    candidate = row["title"]
    if has_bad_marker(candidate, title):
        return "version_conflict"
    if card["explicit"] is True and has_censored_label(candidate, title):
        return "explicit_conflict"
    if row["provider"] == "soundcloud" and row["duration_ms"] < 60000 <= card["duration_ms"]:
        return "short_candidate_review"
    if label(title) != label(candidate):
        if (sources._matches_duration(card["duration_ms"], row["duration_ms"])
                and match_track(row["artist"] + " - " + candidate, ", ".join(card["artists"]), title)):
            return "similar_title_review"
        return "title_mismatch"
    # Exact joined credits; no fuzzy single-artist substitution.
    if sources.norm(", ".join(card["artists"]))!=sources.norm(row["artist"]):return "credits_mismatch"
    if not sources._matches_duration(card["duration_ms"],row["duration_ms"]):return "duration_mismatch"
    # Explicit/version cannot be inferred merely from matching names/timing.
    if row["explicit"] is None or card["explicit"] is None:return "metadata_match_version_review"
    if row["explicit"]!=("explicit" if card["explicit"] else "clean"):return "explicit_conflict"
    return "metadata_match_version_review"

def choose_cards(state,priority_path,ids=None,count=5):
    import v4_inventory as inventory
    sid,_,byid=inventory._catalog(Path(state),priority_path)
    ex=inventory._active(Path(state))
    selected=[]
    if ids:
        if not 2<=len(ids)<=5 or len(set(ids))!=len(ids) or not all(YID.fullmatch(x) for x in ids):
            raise MetadataUnavailable("metadata_ids")
        items=[byid.get(y) for y in ids]
    else:
        items=sorted((x for x in byid.values() if x.get("rank") is not None),key=lambda x:x["rank"])
    for c in items:
        if not c or c["category"] in ("processed","quarantine") or c["yandex_track_id"] in ex["yandex_track_ids"] or c["recording_id"] in ex["recording_ids"]:
            if ids:raise MetadataUnavailable("metadata_excluded_id")
            continue
        selected.append(c)
        if len(selected)>=count:break
    return sid,selected

def run(state,priority_path,ids=None,emit=print,*,sc_token=None,stop=None):
    sid,cards=choose_cards(state,priority_path,ids)
    result=[]
    cooldown=set()
    for c in cards:
        if stop and stop():break
        row={"yandex_track_id":c["yandex_track_id"],"recording_id":c["recording_id"],
             "title":c["title"],"artists":c["artists"],"duration_ms":c["duration_ms"],
             "providers":{},"queue_ready":False,"audio_version":None,"file_available":False}
        for provider in ("hitmo","soundcloud"):
            if stop and stop():break
            if provider in cooldown:row["providers"][provider]={"status":"skipped_after_provider_error","rows":[]};continue
            try:
                checks, error = candidate_checks(c, provider, sc_token, stop)
                checks.sort(key=review_order)
                row["providers"][provider] = {"status": error or "metadata_only", "rows": checks}
                if error:
                    cooldown.add(provider)
            except MetadataUnavailable as e:
                row["providers"][provider]={"status":str(e),"rows":[]};cooldown.add(provider)
            except Exception:
                row["providers"][provider]={"status":"metadata_unavailable","rows":[]};cooldown.add(provider)
            emit(provider+" "+c["yandex_track_id"]+": "+row["providers"][provider]["status"])
        result.append(row)
    report={"schema":"freedom.source-metadata-review.v1","catalog_snapshot_id":sid,"created_at":int(time.time()),
            "records":result,"queue_ready":False,"audio_files_received":0}
    # exclusive file; no authorizations, jobs or engine state are modified
    import v4_inventory as inventory
    folder=inventory.sources._safe_dir(Path(state))/"Review"
    if not folder.exists():folder.mkdir()
    folder=inventory.sources._safe_dir(folder)
    path=folder/("metadata-review-"+str(time.time_ns())+".json")
    with path.open("x",encoding="utf-8") as f:json.dump(report,f,ensure_ascii=True,indent=2)
    return path,report
