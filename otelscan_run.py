#!/usr/bin/env python3
# OTel genai blob scanner (runs inside GitHub Actions runner)
# Inputs (env): PART, PREFIXES (comma list of 2-hex prefixes), CONC, BUDGET_MIN, GH_TOKEN, GH_REPO, OFFSET_DONE
import os, sys, json, time, base64, hmac, hashlib, urllib.parse, re, asyncio, random

import requests
import aiohttp

ACCOUNT = "ksiegoboty"
KEY = os.environ.get("AZ_KEY","")
BASE = f"https://{ACCOUNT}.blob.core.windows.net"
GH_TOKEN = os.environ.get("GH_TOKEN", "")
GH_REPO = os.environ.get("GH_REPO", "")
PART = os.environ.get("PART", "p0")
CONC = int(os.environ.get("CONC", "256"))
BUDGET_MIN = float(os.environ.get("BUDGET_MIN", "300"))
PREFIXES = [p for p in os.environ.get("PREFIXES", "").split(",") if p]
RESUME_SKIP = [p for p in os.environ.get("SKIP_PREFIXES", "").split(",") if p]

def sign(method, path, query=None):
    h = {"x-ms-date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
         "x-ms-version": "2021-08-06"}
    canon_headers = "".join(f"{k}:{v}\n" for k, v in sorted(h.items()) if k.startswith("x-ms-"))
    canon_res = f"/{ACCOUNT}{path}"
    if query:
        items = []
        for k in sorted(query):
            v = query[k]
            vals = v if isinstance(v, (list, tuple)) else [v]
            for vv in sorted(vals):
                items.append(f"{k.lower()}:{vv}")
        canon_res += "\n" + "\n".join(items)
    sts = f"{method}\n\n\n\n\n\n\n\n\n\n\n\n{canon_headers}{canon_res}"
    sig = base64.b64encode(hmac.new(base64.b64decode(KEY), sts.encode(), hashlib.sha256).digest()).decode()
    h["Authorization"] = f"SharedKey {ACCOUNT}:{sig}"
    return h

def enc_path(path):
    return "/".join(urllib.parse.quote(p, safe="") for p in path.split("/"))

# ---------------- scanning ----------------
STRONG = [b"sk-ant-", b"sk-proj-", b"sk-svcacct", b"sk-admin-", b"sk-or-v1", b"xai-", b"AIza", b"gsk_",
          b"pplx-", b"hf_", b"AKIA", b"ASIA", b"BEGIN PRIVATE", b"BEGIN RSA", b"service_account",
          b"private_key_id", b"client_email", b"api_key", b"apikey", b"API_KEY", b"api-key", b"x-api-key",
          b"_TOKEN", b"_SECRET", b"secret_key", b"client_secret", b"refresh_token", b"Bearer", b"bearer",
          b"aiplatform", b"generativelanguage", b"openai.azure", b"GOCSPX-", b"ya29.", b"ghp_", b"xox",
          b"AccountKey=", b"SharedAccessSignature", b"Authorization", b"authorization", b"sk-", b"SERVICE_ACCOUNT"]

PAT = re.compile(rb"(sk-ant-[A-Za-z0-9_\-]{20,200}"
                 rb"|sk-proj-[A-Za-z0-9_\-]{20,300}"
                 rb"|sk-svcacct-[A-Za-z0-9_\-]{20,300}"
                 rb"|sk-admin-[A-Za-z0-9_\-]{20,300}"
                 rb"|sk-or-v1-[A-Za-z0-9]{32,120}"
                 rb"|xai-[A-Za-z0-9_\-]{20,200}"
                 rb"|AIza[0-9A-Za-z_\-]{30,60}"
                 rb"|gsk_[A-Za-z0-9]{30,80}"
                 rb"|pplx-[A-Za-z0-9]{30,80}"
                 rb"|hf_[A-Za-z0-9]{25,80}"
                 rb"|AKIA[0-9A-Z]{16}"
                 rb"|ASIA[0-9A-Z]{16}"
                 rb"|GOCSPX-[A-Za-z0-9_\-]{20,60}"
                 rb"|ya29\.[A-Za-z0-9_\-]{20,200}"
                 rb"|ghp_[A-Za-z0-9]{30,80}"
                 rb"|xox[baprs]-[A-Za-z0-9\-]{10,80}"
                 rb"|sk-[A-Za-z0-9]{40,60})")

ASSIGN = re.compile(rb'(?i)["\']?([A-Za-z0-9_\-]{2,40}(?:API_KEY|APIKEY|API-KEY|BASE_URL|BASEURL|_TOKEN|_SECRET|SECRET_KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|CLIENT_ID|PASSWORD|ACCOUNT_KEY))["\']?\s*[:=]\s*["\']([^"\'\\\s,}]{6,300})')
BEARER = re.compile(rb'(?i)(?:authorization|x-api-key|x-goog-api-key)["\']?\s*[:=]\s*["\']?(?:bearer\s+)?([A-Za-z0-9._\-]{12,300})')
SAJSON = re.compile(rb'"type"\s*:\s*"service_account"')
B64RUN = re.compile(rb'[A-Za-z0-9+/]{60,4000}={0,2}')
HEXRUN = re.compile(rb'\b[0-9a-fA-F]{64,4000}\b')

def ctx(b, i, j, w=100):
    try:
        s = b[max(0, i - w):min(len(b), j + w)].decode("utf-8", "replace")
    except Exception:
        s = ""
    s = s.replace("\n", "\\n").replace("\r", "").replace("\t", " ")
    return s[:600]

def scan_bytes(b):
    if not b:
        return []
    low = b.lower()
    if not any(m.lower() in low for m in STRONG):
        return []
    hits = []
    seen = set()
    def add(t, v, i, j, extra=""):
        v = v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
        key = (t, v[:200])
        if key in seen:
            return
        seen.add(key)
        hits.append({"t": t, "v": v[:300], "ctx": ctx(b, i, j), "x": extra})

    for m in PAT.finditer(b):
        add("pat", m.group(1), m.start(), m.end())
        if len(hits) > 80:
            break
    if len(hits) <= 80:
        for m in ASSIGN.finditer(b):
            add("assign", m.group(2), m.start(), m.end(), extra=m.group(1).decode("utf-8", "replace")[:60])
            if len(hits) > 140:
                break
    if len(hits) <= 140:
        for m in BEARER.finditer(b):
            add("bearer", m.group(1), m.start(), m.end())
            if len(hits) > 180:
                break
    if SAJSON.search(b) or b"BEGIN PRIVATE KEY" in b or b"BEGIN RSA PRIVATE KEY" in b:
        for k in (b'"type": "service_account"', b"BEGIN PRIVATE KEY", b"BEGIN RSA PRIVATE KEY",
                  b"private_key_id", b"client_email", b"aiplatform.googleapis.com", b"project_id"):
            i = b.find(k)
            if i >= 0:
                add("sajson", b[max(0, i - 40):i + 400], i, i + len(k))
        if len(hits) > 240:
            hits = hits[:240]
    # base64 / hex decode (one level) for hidden keys
    if len(hits) < 200:
        cnt = 0
        for m in B64RUN.finditer(b):
            cnt += 1
            if cnt > 400:
                break
            s = m.group(0)
            if len(s) < 48:
                continue
            try:
                d = base64.b64decode(s + b"=" * (-len(s) % 4), validate=False)
            except Exception:
                continue
            dl = d.lower()
            if any(x in dl for x in (b'sk-', b'aiza', b'service_account', b'api_key', b'private_key', b'bearer', b'xai-', b'gsk_')):
                for mm in list(PAT.finditer(d))[:6]:
                    add("pat_b64", mm.group(1), m.start(), m.end())
                if SAJSON.search(d):
                    add("sajson_b64", d[:500], m.start(), m.end())
    if len(hits) < 220:
        cnt = 0
        for m in HEXRUN.finditer(b):
            cnt += 1
            if cnt > 200:
                break
            try:
                d = bytes.fromhex(m.group(0).decode())
            except Exception:
                continue
            dl = d.lower()
            if any(x in dl for x in (b'sk-', b'aiza', b'service_account', b'api_key', b'private_key', b'xai-')):
                for mm in list(PAT.finditer(d))[:6]:
                    add("pat_hex", mm.group(1), m.start(), m.end())
    return hits[:240]

# ---------------- blob ops ----------------
def list_prefix(prefix):
    marker = None
    out = []
    while True:
        q = {"restype": "container", "comp": "list", "prefix": prefix, "maxresults": "5000"}
        if marker:
            q["marker"] = marker
        path = enc_path("/otel")
        url = BASE + path + "?" + urllib.parse.urlencode(q)
        r = requests.get(url, headers=sign("GET", path, q), timeout=90)
        if r.status_code != 200:
            print("list err", prefix, r.status_code, r.text[:200], flush=True)
            break
        names = re.findall(r"<Name>([^<]+)</Name>", r.text)
        sizes = re.findall(r"<Content-Length>(\d+)</Content-Length>", r.text)
        for n, s in zip(names, sizes):
            out.append((n, int(s)))
        m = re.search(r"<NextMarker>([^<]+)</NextMarker>", r.text)
        marker = m.group(1) if m else None
        if not marker:
            break
    return out

def gh_put(path, data):
    if not (GH_TOKEN and GH_REPO):
        return
    try:
        H = {"Authorization": "Bearer " + GH_TOKEN, "Accept": "application/vnd.github+json"}
        api = f"https://api.github.com/repos/{GH_REPO}/contents/{path}"
        r = requests.get(api, headers=H, timeout=30)
        sha = r.json().get("sha") if r.status_code == 200 else None
        body = {"message": f"progress {PART}", "branch": "main",
                "content": base64.b64encode(data).decode()}
        if sha:
            body["sha"] = sha
        requests.put(api, headers=H, json=body, timeout=60)
    except Exception as e:
        print("gh_put err", e, flush=True)

async def main():
    t0 = time.time()
    deadline = t0 + BUDGET_MIN * 60
    work = [(p, [x for x in PREFIXES if x not in RESUME_SKIP]) for p in [0]]
    todolist = []
    print(f"PART={PART} repos={GH_REPO} prefixes={len(PREFIXES)-len(RESUME_SKIP)} conc={CONC} budget={BUDGET_MIN}min", flush=True)
    # list all prefixes first (fast, ~0.3s each)
    for p in PREFIXES:
        if p in RESUME_SKIP:
            continue
        objs = list_prefix(f"genai/{p}")
        print(f"prefix {p}: {len(objs)} objects", flush=True)
        todolist.extend(objs)
    print(f"TARGET={len(todolist)} objects, {sum(s for _, s in todolist)/1e9:.2f} GB", flush=True)
    done_prefixes = list(RESUME_SKIP)
    st = {"target": len(todolist), "n": 0, "b": 0, "hitobj": 0, "hits": 0, "errors": 0}
    hits_path = f"hits_{PART}.jsonl"
    fh = open(hits_path, "a", encoding="utf-8")
    fprog = open(f"progress_{PART}.json", "w")
    q = asyncio.Queue()
    for nm, sz in todolist:
        q.put_nowait((nm, sz))
    lock = asyncio.Lock()
    last_write = [time.time()]
    sem = asyncio.Semaphore(CONC)
    conn = aiohttp.TCPConnector(limit=CONC + 32, limit_per_host=CONC + 32, ttl_dns_cache=600, enable_cleanup_closed=True)
    timeout = aiohttp.ClientTimeout(total=180, connect=20, sock_read=120)
    async with aiohttp.ClientSession(connector=conn, timeout=timeout) as s:
        async def one(nm, sz):
            enc = enc_path("/otel/" + nm)
            h = sign("GET", enc, None)
            b = b""
            err = 0
            for at in range(3):
                try:
                    async with s.get(BASE + enc, headers=h) as r:
                        if r.status == 200:
                            b = await r.read()
                            break
                        if r.status == 404:
                            b = b""
                            break
                        err = r.status
                        await asyncio.sleep(0.4 + at)
                except Exception as e:
                    err = -1
                    await asyncio.sleep(0.4 + at)
            hh = scan_bytes(b) if b else []
            async with lock:
                st["n"] += 1
                st["b"] += len(b)
                if err:
                    st["errors"] += 1
                if hh:
                    st["hitobj"] += 1
                    st["hits"] += len(hh)
                    fh.write(json.dumps({"name": nm, "size": sz, "hits": hh}, ensure_ascii=False) + "\n")
                    fh.flush()
                    print("HIT", nm, sz, json.dumps(hh[:3], ensure_ascii=False)[:600], flush=True)
                if st["n"] % 1000 == 0:
                    dt = time.time() - t0
                    print(f"{st['n']}/{st['target']} {st['b']/1e6:.0f}MB {st['n']/dt:.1f}obj/s "
                          f"{(st['b']/1e6)/dt:.1f}MB/s hits={st['hits']} err={st['errors']} left={q.qsize()}", flush=True)
                    fprog.seek(0); fprog.write(json.dumps({**st, "elapsed": round(dt)})); fprog.truncate()
                    if time.time() - last_write[0] > 120:
                        fprog.flush()
                        gh_put(f"progress_{PART}.json", open(f"progress_{PART}.json", "rb").read())
                        last_write[0] = time.time()

        async def worker():
            while True:
                try:
                    nm, sz = q.get_nowait()
                except asyncio.QueueEmpty:
                    return
                if time.time() > deadline:
                    return
                await one(nm, sz)

        await asyncio.gather(*[worker() for _ in range(CONC)])

    fprog.seek(0); fprog.write(json.dumps({**st, "elapsed": round(time.time() - t0), "finished": q.empty()})); fprog.truncate()
    fprog.close(); fh.close()
    again = open(f"progress_{PART}.json", "rb").read()
    gh_put(f"progress_{PART}.json", again)
    print(f"DONE n={st['n']}/{st['target']} bytes={st['b']/1e9:.2f}GB hits={st['hits']} hitobj={st['hitobj']} "
          f"errors={st['errors']} elapsed={time.time()-t0:.0f}s finished={q.empty()}", flush=True)

if __name__ == "__main__":
    asyncio.run(main())
