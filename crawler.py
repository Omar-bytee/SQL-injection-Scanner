import re
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, urlunparse

import requests
from bs4 import BeautifulSoup

def _same_host(base: str, new: str) -> bool:
    return urlparse(base).netloc == urlparse(new).netloc

def _normalize_url(u: str) -> str:

    p = urlparse(u)
    p = p._replace(fragment="", query="")
    netloc = p.netloc
    if netloc.endswith(":80") and p.scheme == "http":
        netloc = netloc[:-3]
    if netloc.endswith(":443") and p.scheme == "https":
        netloc = netloc[:-4]
    p = p._replace(netloc=netloc)
    
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    p = p._replace(path=path)
    return urlunparse(p)

def _endpoint_key(url: str, method: str, params: List[str]) -> Tuple[str, str, Tuple[str, ...]]:
    norm = _normalize_url(url)
    return (method.upper(), norm, tuple(sorted(set(params))))

def crawl(base_url: str, max_depth: int = 2, dedup: bool = True) -> List[Dict]:
    visited: Set[str] = set()
    to_visit: List[Tuple[str, int]] = [(base_url, 0)]
    endpoints: List[Dict] = []
    seen_keys: Set[Tuple[str, str, Tuple[str, ...]]] = set()

    session = requests.Session()
    session.headers.update({"User-Agent": "SQLiScanner-Crawler/2.0"})

    while to_visit:
        url, depth = to_visit.pop()
        if url in visited or depth > max_depth:
            continue
        visited.add(url)

        try:
            resp = session.get(url, timeout=6, allow_redirects=True)
            # Ignore non-HTML
            ct = resp.headers.get("Content-Type", "").lower()
            if "html" not in ct:
                continue
            soup = BeautifulSoup(resp.text, "html.parser")
        except Exception:
            continue

        # Follow links
        for a in soup.find_all("a", href=True):
            new_url = urljoin(url, a["href"])
            if _same_host(base_url, new_url):
                to_visit.append((new_url, depth + 1))

        parsed = urlparse(url)
        if parsed.query:
            qs = parse_qs(parsed.query)
            params = list(qs.keys())
            if params:
                ep = {"url": _normalize_url(url), "method": "GET", "params": params}
                key = _endpoint_key(ep["url"], ep["method"], ep["params"])
                if not dedup or key not in seen_keys:
                    endpoints.append(ep)
                    seen_keys.add(key)

        
        for form in soup.find_all("form"):
            method = form.get("method", "get").upper()
            action = form.get("action", "")
            form_url = urljoin(url, action)

            params: List[str] = []
            
            for inp in form.find_all("input"):
                t = (inp.get("type") or "").lower()
                name = inp.get("name")
                
                if not name:
                    continue
                if t in ("submit", "button", "image", "reset"):
                    continue
                params.append(name)
           
            for sel in form.find_all("select"):
                name = sel.get("name")
                if name:
                    params.append(name)
            
            for ta in form.find_all("textarea"):
                name = ta.get("name")
                if name:
                    params.append(name)

            if params:
                ep = {"url": _normalize_url(form_url), "method": method, "params": list(sorted(set(params)))}
                key = _endpoint_key(ep["url"], ep["method"], ep["params"])
                if not dedup or key not in seen_keys:
                    endpoints.append(ep)
                    seen_keys.add(key)

        
        for script in soup.find_all("script"):
            content = script.string or ""
            for match in re.findall(r"(\/[A-Za-z0-9_\-\/\.]+(?:\?[A-Za-z0-9_\-=&%]+)?)", content):
                new_url = urljoin(url, match)
                if not _same_host(base_url, new_url):
                    continue
                q = parse_qs(urlparse(new_url).query)
                params = list(q.keys())
                ep = {"url": _normalize_url(new_url), "method": "GET", "params": params}
                key = _endpoint_key(ep["url"], ep["method"], ep["params"])
                if not dedup or key not in seen_keys:
                    endpoints.append(ep)
                    seen_keys.add(key)

    return endpoints
