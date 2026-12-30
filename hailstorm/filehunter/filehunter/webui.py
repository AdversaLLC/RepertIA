"""Interactive review UI: a local web page (no dependencies, no internet).

Security: listens on 127.0.0.1 only, every API call needs a random per-run token
(so another website open in your browser cannot drive it), files are served only
by review id (never by arbitrary path), and the Host header must be local.
"""
from __future__ import annotations

import html
import json
import mimetypes
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .review import TEXT_TYPES, Session, _text

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>filehunter review</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--line:#deded8;--acc:#2f5fd0;--ok:#1e7a46;--warn:#a35a00;--bad:#b3261e;--card:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#161616;--fg:#ececea;--mut:#9a9a94;--line:#2c2c2a;--acc:#7aa2ff;--ok:#5fc48c;--warn:#f0a94a;--bad:#ff7b72;--card:#1f1f1e}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:center;flex-wrap:wrap}
h1{font-size:17px;margin:0}#sum{color:var(--mut);flex:1;min-width:300px;white-space:pre-line}
nav{display:flex;gap:4px;padding:8px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
nav button{border:1px solid var(--line);background:var(--card);color:var(--fg);padding:6px 12px;border-radius:999px;cursor:pointer}
nav button[aria-selected=true]{background:var(--acc);color:#fff;border-color:var(--acc)}
.bar{display:flex;gap:8px;padding:10px 20px;align-items:center;flex-wrap:wrap}
input[type=search]{padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);min-width:240px}
main{padding:0 20px 40px}table{width:100%;border-collapse:collapse;background:var(--card)}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600;color:var(--mut);font-size:12px}
td.p{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}
.tag{display:inline-block;padding:1px 7px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.deleted{color:var(--ok);border-color:var(--ok)}.changed{color:var(--warn);border-color:var(--warn)}.bad{color:var(--bad);border-color:var(--bad)}
.act{border:1px solid var(--acc);color:var(--acc);background:none;border-radius:6px;padding:3px 9px;margin:0 4px 4px 0;cursor:pointer}
.act:hover{background:var(--acc);color:#fff}.mut{color:var(--mut)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px}
.card img{width:100%;height:130px;object-fit:contain;background:repeating-conic-gradient(#8881 0 25%,transparent 0 50%) 0/16px 16px;border-radius:4px}
.card .k{font-weight:600}.card small{display:block;color:var(--mut);word-break:break-all}
dialog{max-width:min(1000px,95vw);width:100%;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--fg)}
pre{white-space:pre-wrap;font:12px/1.4 ui-monospace,monospace;max-height:65vh;overflow:auto}
.add{color:var(--ok)}.del{color:var(--bad)}#toast{position:fixed;bottom:16px;right:16px;background:var(--fg);color:var(--bg);padding:10px 14px;border-radius:8px;display:none;max-width:60vw}
</style></head><body>
<header><h1>filehunter review</h1><div id="sum">Loading…</div><button class="act" onclick="undo()">Undo last action</button></header>
<nav id="tabs"></nav>
<div class="bar"><input type="search" id="q" placeholder="Filter by name, path, project…" oninput="render()">
<label class="mut"><input type="checkbox" id="showHidden" onchange="render()"> show files already on the drive and duplicates</label></div>
<main id="view"></main>
<dialog id="dlg"><div style="display:flex;justify-content:space-between;align-items:center"><b id="dlgT"></b><button class="act" onclick="dlg.close()">Close</button></div><div id="dlgB"></div></dialog>
<div id="toast"></div>
<script>
const TOKEN="__TOKEN__";let S=null,tab="restore";
const TABS=[["restore","Deleted, restorable"],["changed","Changed vs drive"],["photos","Photos"],["icons","Icons & UI graphics"],["projects","Code by project"],["repair","Needs repair"],["encrypted","Encrypted"],["all","Everything"]];
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const hs=n=>{const u=["B","KB","MB","GB","TB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(1):n)+" "+u[i]};
async function api(p,body){const r=await fetch(p+(p.includes("?")?"&":"?")+"t="+TOKEN,body?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{});return r.json()}
function toast(m){const t=document.getElementById("toast");t.textContent=m;t.style.display="block";clearTimeout(t._h);t._h=setTimeout(()=>t.style.display="none",5000)}
async function load(){S=await api("/api/state");document.getElementById("sum").textContent=S.summary;
 document.getElementById("tabs").innerHTML=TABS.map(([k,l])=>`<button aria-selected="${k==tab}" onclick="tab='${k}';load()">${l} (${count(k)})</button>`).join("");render()}
const vis=i=>document.getElementById("showHidden").checked||!["on-drive","duplicate"].includes(i.status);
function pick(k){const it=S.items;return({restore:it.filter(i=>i.status=="deleted"),changed:it.filter(i=>i.status=="changed"),
 photos:it.filter(i=>i.image&&["photo","screenshot"].includes(i.image.kind)),icons:it.filter(i=>i.image&&["icon","thumbnail","graphic"].includes(i.image.kind)),
 projects:it.filter(i=>i.provenance&&i.provenance.project),repair:it.filter(i=>i.actions.includes("repair")),encrypted:it.filter(i=>i.encrypted&&i.encrypted.kind),all:it})[k]}
function count(k){return pick(k).filter(vis).length}
function q(){return document.getElementById("q").value.toLowerCase()}
function match(i){const s=(i.path+" "+i.original+" "+i.live_path+" "+(i.provenance.project||"")+" "+(i.provenance.path||"")+" "+i.type).toLowerCase();return !q()||s.includes(q())}
function buttons(i){return i.actions.map(a=>`<button class="act" onclick="act(${i.id},'${a}')">${({restore:"Restore","revert":"Revert to this version","save-copy":"Keep both",repair:"Repair copy",decrypt:"Decrypt…"})[a]}</button>`).join("")+
 (i.live_path&&i.status=="changed"&&i.diff?`<button class="act" onclick="diff(${i.id})">Show diff</button>`:"")+(i.done.length?`<div class="mut">${i.done.map(esc).join("<br>")}</div>`:"")}
function name(i){return esc(i.original||i.path.split(/[\\/]/).pop())}
function integ(i){return i.integrity&&i.integrity!="ok"?`<span class="tag bad">${esc(i.integrity)}</span> <span class="mut">${esc(i.integrity_note)}</span>`:(i.integrity=="ok"?'<span class="tag">verified</span>':"")}
function rows(list){return `<table><thead><tr><th>File</th><th>Status</th><th>Type / size</th><th>Where it came from</th><th>Actions</th></tr></thead><tbody>`+
 list.map(i=>`<tr><td class="p">${name(i)}<br><span class="mut">${esc(i.path)}</span></td>
 <td><span class="tag ${i.status}">${esc(i.status)}</span>${i.live_path?`<div class="mut p">live: ${esc(i.live_path)}</div>`:""}${i.diff?`<div class="mut">${esc(i.diff)}</div>`:""}</td>
 <td>${esc(i.label)}<br><span class="mut">${hs(i.size)}</span><br>${integ(i)}${i.image&&i.image.kind?`<div class="mut">${esc(i.image.kind)} ${i.image.width}×${i.image.height}</div>`:""}</td>
 <td>${prov(i)}${i.encrypted&&i.encrypted.kind?`<div class="tag bad">${esc(i.encrypted.kind)}</div>`:""}</td><td>${buttons(i)}</td></tr>`).join("")+`</tbody></table>`}
function prov(i){const p=i.provenance;if(!p||!p.project)return '<span class="mut">—</span>';
 return `<b>${esc(p.project)}</b>${p.path?` <span class="p">/${esc(p.path)}</span>`:""}<br><span class="mut">${esc(p.how)} (${Math.round(p.confidence*100)}%) ${esc(p.detail||"")}</span>${p.remote?`<br><a href="${esc(p.remote)}" target="_blank" rel="noopener">${esc(p.remote)}</a>`:""}`}
function gallery(list){return `<div class="grid">`+list.map(i=>`<div class="card"><img loading="lazy" src="/file?id=${i.id}&t=${TOKEN}" alt="">
 <div class="k">${esc(i.image.kind)} <span class="mut">${Math.round(i.image.confidence*100)}%</span></div><small>${name(i)} · ${i.image.width}×${i.image.height} · ${hs(i.size)}</small>
 <small title="${esc(i.image.reasons.join('; '))}">${esc(i.image.reasons.slice(0,2).join("; "))}</small><span class="tag ${i.status}">${esc(i.status)}</span><div>${buttons(i)}</div></div>`).join("")+`</div>`}
function projects(list){const g={};list.forEach(i=>(g[i.provenance.project]=g[i.provenance.project]||[]).push(i));
 return Object.entries(g).sort((a,b)=>b[1].length-a[1].length).map(([k,v])=>`<h3>${esc(k)} <span class="mut">${v.length} files${v[0].provenance.remote?` · <a href="${esc(v[0].provenance.remote)}" target="_blank" rel="noopener">${esc(v[0].provenance.remote)}</a>`:""}</span></h3>`+rows(v)).join("")}
function render(){if(!S)return;const list=pick(tab).filter(vis).filter(match);const v=document.getElementById("view");
 if(!list.length){v.innerHTML='<p class="mut">Nothing here.</p>';return}
 v.innerHTML=(tab=="photos"||tab=="icons")?gallery(list):tab=="projects"?projects(list):rows(list)}
async function act(id,a){let body={id,action:a};const i=S.items[id];
 if(a=="decrypt"){body.password=prompt("Password for "+(i.original||i.path)+" (used once, not stored)");if(body.password===null)return}
 if(a=="revert"&&!confirm("Replace the live file\n"+i.live_path+"\nwith the recovered version? The current file is backed up first and Undo puts it back."))return;
 const r=await api("/api/act",body);toast(r.message);load()}
async function undo(){const r=await api("/api/undo",{});toast(r.message);load()}
async function diff(id){const r=await api("/api/diff?id="+id);const d=document.getElementById("dlg");document.getElementById("dlgT").textContent="Recovered (+) vs live (−): "+(S.items[id].original||S.items[id].path);
 document.getElementById("dlgB").innerHTML="<pre>"+r.diff.split("\n").map(l=>l.startsWith("+")?`<span class="add">${esc(l)}</span>`:l.startsWith("-")?`<span class="del">${esc(l)}</span>`:esc(l)).join("\n")+"</pre>";d.showModal()}
load();
</script></body></html>"""


def make_handler(session: Session, token: str):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _ok_host(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def _json(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _auth(self, qs):
            return self._ok_host() and secrets.compare_digest((qs.get("t") or [""])[0], token)

        def do_GET(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            if u.path == "/":
                if not self._ok_host():
                    return self._json({"error": "bad host"}, 403)
                b = PAGE.replace("__TOKEN__", token).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
                self.end_headers()
                self.wfile.write(b)
                return
            if not self._auth(qs):
                return self._json({"error": "forbidden"}, 403)
            if u.path == "/api/state":
                from dataclasses import asdict
                return self._json({"summary": session.summary(), "items": [asdict(i) for i in session.items]})
            if u.path == "/api/diff":
                it = session.item(int(qs["id"][0]))
                if it.type not in TEXT_TYPES or not it.live_path:
                    return self._json({"diff": "(binary file: no line diff)"})
                import difflib
                d = difflib.unified_diff(_text(it.live_path).splitlines(), _text(it.path).splitlines(),
                                         "live", "recovered", lineterm="", n=2)
                return self._json({"diff": "\n".join(list(d)[:4000]) or "(identical text)"})
            if u.path == "/file":
                it = session.item(int(qs["id"][0]))
                if it.size > 50 << 20:
                    return self._json({"error": "too large to preview"}, 413)
                ctype = mimetypes.guess_type("x." + {"jpeg": "jpg"}.get(it.type, it.type))[0] or "application/octet-stream"
                data = open(it.path, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                return
            self._json({"error": "not found"}, 404)

        def do_POST(self):
            u = urlparse(self.path)
            if not self._auth(parse_qs(u.query)):
                return self._json({"error": "forbidden"}, 403)
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0) or 2) or b"{}")
            if u.path == "/api/act":
                ok, msg = session.act(int(body["id"]), body["action"], body.get("dest", ""), body.get("password", ""))
                return self._json({"ok": ok, "message": msg})
            if u.path == "/api/undo":
                ok, msg = session.undo_last()
                return self._json({"ok": ok, "message": msg})
            self._json({"error": "not found"}, 404)
    return H


def serve(session: Session, port: int = 0, open_browser: bool = True, block: bool = True):
    token = secrets.token_urlsafe(24)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(session, token))
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"Review UI: {url}   (Ctrl+C to stop; only this computer can reach it)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    if block:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, url, token
