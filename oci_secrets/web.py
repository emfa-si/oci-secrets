"""Server-rendered console for OCI Vault, usable from a phone without JavaScript."""

from __future__ import annotations

import email
import email.policy
import hmac
import html
import logging
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .auth import (
    Session,
    check_csrf,
    csrf_token,
    new_oauth_state,
    new_session,
    parse_oauth_state,
    parse_session,
    pkce_challenge,
)
from .config import Config
from .mirror import Mirror, MirrorStatus
from .oidc import OidcClient, OidcError, OidcIdentityNotAllowed, identity_from_claims
from .vault import SecretInfo, VersionInfo, VaultError

log = logging.getLogger("oci_secrets.web")

COOKIE_NAME = "oci_secrets_session"
OAUTH_COOKIE_NAME = "oci_secrets_oauth"
MAX_FORM_OVERHEAD = 65536
SAFE_NEXT = "/"
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/favicon-32x32.png": ("favicon-32x32.png", "image/png"),
    "/favicon-16x16.png": ("favicon-16x16.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
    "/apple-touch-icon-precomposed.png": ("apple-touch-icon.png", "image/png"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/site.webmanifest": ("site.webmanifest", "application/manifest+json"),
}

STYLE = """
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;padding:1rem;background:#f6f7f9;color:#1a1a1a;line-height:1.4}
main{max-width:42rem;margin:0 auto}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.5rem}
a{color:#0b57d0}
.card{background:#fff;border:1px solid #d8dde3;border-radius:8px;padding:1rem;margin:1rem 0}
label{display:block;font-weight:600;margin-top:.8rem}
input,textarea,button{font:inherit;width:100%;box-sizing:border-box;padding:.6rem;margin-top:.25rem;border:1px solid #aab3bd;border-radius:6px}
textarea{min-height:8rem}
button{background:#0b57d0;color:#fff;border:0;margin-top:1rem;cursor:pointer}
button.secondary{background:#5f6b7a}button.small{width:auto;padding:.3rem .6rem;margin:0}
button.danger{background:#b42318;color:#fff}
pre{white-space:pre-wrap;word-break:break-all;background:#eef1f5;padding:.7rem;border-radius:6px;max-height:60vh;overflow:auto}
.msg{padding:.7rem;border-radius:6px;margin:.8rem 0}.ok{background:#e7f4ea;border:1px solid #9fd0aa}.warn{background:#fff4d6;border:1px solid #e0b84a}
.err{background:#fde8e8;border:1px solid #e09a9a}.muted{color:#5f6b7a;font-size:.9rem}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.5rem .35rem;border-bottom:1px solid #e1e5ea;vertical-align:top}
form.inline{display:inline}
.search-row{display:flex;gap:.5rem;align-items:center;margin:1rem 0 .4rem}
.search-row input[type=search]{flex:1;min-width:8rem;width:auto;margin-top:0}
.search-row a.plus{display:flex;align-items:center;justify-content:center;width:2.75rem;height:2.75rem;flex:0 0 auto;border-radius:50%;background:#0b57d0;color:#fff;text-decoration:none;font-size:1.75rem;line-height:1;font-weight:600}
.list-meta{display:flex;gap:.5rem;align-items:center;margin:.25rem 0 .75rem;min-height:1.5rem}
.list-meta button{width:auto;margin:0;padding:.3rem .65rem}
.secret-item{display:flex;align-items:center;justify-content:space-between;gap:.6rem;padding:.75rem .9rem;border-bottom:1px solid #e1e5ea;overflow-wrap:anywhere;-webkit-touch-callout:none;-webkit-user-select:none;user-select:none}
.secret-item:last-child{border-bottom:0}
.secret-item a{font-weight:600;text-decoration:none;min-width:0;overflow-wrap:anywhere}
.copy-secret{width:auto;flex:0 0 auto;margin:0;padding:.35rem .65rem;white-space:nowrap}
.secret-head{display:flex;align-items:center;justify-content:space-between;gap:.6rem}
.secret-head p{margin:0}
.secret-item.creating{background:#fff4d6}
.secret-item.creating a{color:#7a4b00}
#secretNoMatches{margin:0;border-radius:0}
#loadingOverlay{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:rgba(246,247,249,.86);z-index:10001;font-size:1.15rem;font-weight:600;color:#1a1a1a;text-align:center;padding:1rem}
#copyToast{position:fixed;left:50%;bottom:1.2rem;transform:translateX(-50%);background:#1a1a1a;color:#fff;padding:.55rem .9rem;border-radius:8px;z-index:10002;font-size:.95rem;max-width:90vw;text-align:center;box-shadow:0 4px 14px rgba(0,0,0,.25)}
.copy-name{-webkit-touch-callout:none;-webkit-user-select:none;user-select:none}
.modal{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.45);z-index:10000;padding:1rem}
.modal-card{background:#fff;border-radius:10px;padding:1.2rem;max-width:22rem;width:100%;box-shadow:0 10px 30px rgba(0,0,0,.25)}
.modal-card p{margin:0 0 .5rem;font-weight:600;overflow-wrap:anywhere}
.modal-actions{display:flex;gap:.6rem;justify-content:flex-end;margin-top:1rem}
.modal-actions button{width:auto;margin:0;padding:.55rem 1rem}
[hidden]{display:none!important}
"""


@dataclass
class Request:
    method: str
    path: str
    query: Dict[str, List[str]] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    client_ip: str = "127.0.0.1"
    now: float = field(default_factory=time.time)


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def html_response(body: str, status: int = 200, headers: Optional[Dict[str, str]] = None) -> Response:
    merged = {"Content-Type": "text/html; charset=utf-8"}
    if headers:
        merged.update(headers)
    return Response(status, body.encode("utf-8"), merged)


def redirect(location: str, status: int = 303) -> Response:
    return Response(status, b"", {"Location": location})


def text_response(body: str, status: int = 200) -> Response:
    return Response(status, body.encode("utf-8"), {"Content-Type": "text/plain; charset=utf-8"})


def page(
    title: str,
    inner: str,
    *,
    csrf: str = "",
    user: str = "Signed in",
    title_copy_name: Optional[str] = None,
) -> str:
    nav = ""
    if csrf:
        nav = (
            f'<p class="muted">{esc(user or "Signed in")} · '
            f'<form class="inline" method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<button class="small secondary" type="submit">Log out</button></form></p>'
        )
    copy_script = (
        '<script>(function(){'
        'function allowedType(ct){ct=(ct||"").toLowerCase();'
        'return ct.indexOf("text/plain")===0||ct.indexOf("application/octet-stream")===0;}'
        'function fallback(text){var ta=document.createElement("textarea");ta.value=text;'
        'ta.setAttribute("readonly","");ta.setAttribute("aria-hidden","true");'
        'ta.contentEditable="true";ta.readOnly=false;ta.style.position="fixed";'
        'ta.style.top="-1000px";ta.style.left="-1000px";ta.style.opacity="0";ta.style.fontSize="16px";'
        'document.body.appendChild(ta);ta.focus();ta.select();'
        'try{ta.setSelectionRange(0,ta.value.length);}catch(e){}'
        'var ok=false;try{ok=document.execCommand("copy");}catch(e){}'
        'document.body.removeChild(ta);return ok;}'
        'function flash(btn,msg){var orig=btn.getAttribute("data-label")||"Copy";'
        'btn.textContent=msg;clearTimeout(btn._copyTimer);'
        'btn._copyTimer=setTimeout(function(){btn.textContent=orig;},1500);}'
        'function copyNow(text,btn){var p=null;'
        'try{if(navigator.clipboard&&window.isSecureContext)p=navigator.clipboard.writeText(text);}catch(e){}'
        'if(p&&p.then){p.then(function(){btn.disabled=false;flash(btn,"Copied");},'
        'function(){var ok=fallback(text);btn.disabled=false;flash(btn,ok?"Copied":"Copy failed");});}'
        'else{var ok=fallback(text);btn.disabled=false;flash(btn,ok?"Copied":"Copy failed");}}'
        'function getSync(url){try{var x=new XMLHttpRequest();x.open("GET",url,false);x.send(null);'
        'if(x.status!==200)return null;if(!allowedType(x.getResponseHeader("content-type")))return null;'
        'return x.responseText;}catch(e){return null;}}'
        'var btns=document.querySelectorAll(".copy-secret");'
        'Array.prototype.forEach.call(btns,function(btn){'
        'btn.setAttribute("data-label",btn.textContent);'
        'btn.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();'
        'if(btn.disabled)return;var name=btn.getAttribute("data-copy-secret")||"";'
        'btn.disabled=true;'
        'var url="/secrets/"+encodeURIComponent(name)+"/value?raw=1";'
        'var sync=getSync(url);if(sync!==null){copyNow(sync,btn);return;}'
        'fetch(url,{method:"GET",credentials:"same-origin",cache:"no-store"})'
        '.then(function(r){if(!r.ok)throw new Error("http");'
        'if(!allowedType(r.headers.get("content-type")||""))throw new Error("type");'
        'return r.text();})'
        '.then(function(text){copyNow(text,btn);})'
        '.catch(function(){btn.disabled=false;flash(btn,"Copy failed");});});});'
        '})();</script>'
    )
    title_copy_attr = ""
    if title_copy_name is not None:
        title_copy_attr = f' class="copy-name" data-copy-name="{esc(title_copy_name)}"'
    loading_script = (
        '<script>(function(){var o=document.getElementById("loadingOverlay");if(!o)return;'
        'function show(){o.hidden=false;}'
        'document.addEventListener("submit",function(){show();},true);'
        'document.addEventListener("click",function(e){'
        'var t=e.target&&e.target.closest?e.target.closest("a[href],button"):null;'
        'if(!t||t.hasAttribute("data-no-loading"))return;'
        'if(t.tagName==="A"){var h=t.getAttribute("href")||"";'
        'if(h&&h.charAt(0)!=="#"&&h.indexOf("download=1")<0)show();}'
        'else if(t.tagName==="BUTTON"&&(t.type==="submit"||t.closest("form"))){show();}'
        '});window.addEventListener("pageshow",function(){o.hidden=true;});})();</script>'
    )
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta name=\"theme-color\" content=\"#0b1020\">"
        "<meta name=\"apple-mobile-web-app-title\" content=\"secrets\">"
        "<meta name=\"apple-mobile-web-app-capable\" content=\"yes\">"
        "<meta name=\"mobile-web-app-capable\" content=\"yes\">"
        "<link rel=\"icon\" href=\"/favicon.ico\" sizes=\"any\">"
        "<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/favicon-32x32.png\">"
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"/icon.svg\">"
        "<link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"/apple-touch-icon.png\">"
        "<link rel=\"manifest\" href=\"/site.webmanifest\">"
        f"<title>{esc(title)} — secrets</title><style>{STYLE}</style></head>"
        f"<body><div id=\"loadingOverlay\" hidden role=\"status\" aria-live=\"polite\">Loading…</div>"
        f"<main>{nav}<h1{title_copy_attr}>{esc(title)}</h1>{inner}</main>{loading_script}{copy_script}</body></html>"
    )


def parse_form(content_type: str, body: bytes) -> Tuple[Dict[str, str], Dict[str, Tuple[str, bytes]]]:
    """Return `(fields, files)`. Raises ValueError on an unsupported or broken body."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype == "application/x-www-form-urlencoded":
        decoded = urllib.parse.parse_qs(
            body.decode("utf-8", errors="replace"), keep_blank_values=True
        )
        return {key: values[-1] for key, values in decoded.items()}, {}
    if ctype == "multipart/form-data":
        header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
        try:
            message = email.message_from_bytes(header + body, policy=email.policy.default)
            if not message.is_multipart():
                raise ValueError("not multipart")
            fields: Dict[str, str] = {}
            files: Dict[str, Tuple[str, bytes]] = {}
            for part in message.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if not name:
                    continue
                payload = part.get_payload(decode=True) or b""
                filename = part.get_filename()
                if filename is not None:
                    files[name] = (filename, payload)
                else:
                    fields[name] = payload.decode("utf-8", errors="replace")
            return fields, files
        except ValueError:
            raise
        except Exception:
            raise ValueError("bad multipart body") from None
    raise ValueError("unsupported content type")


def cookie_value(headers: Dict[str, str], name: str) -> Optional[str]:
    raw = headers.get("cookie", "")
    for part in raw.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == name:
            return value
    return None


def parse_multipart_for_tests(fields: Dict[str, str], files: Dict[str, Tuple[str, bytes]], boundary: str = "X") -> Tuple[str, bytes]:
    chunks: List[bytes] = []
    for key, value in fields.items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode()
        )
    for key, (filename, content) in files.items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n".encode()
            + content
            + b"\r\n"
        )
    chunks.append(f"--{boundary}--\r\n".encode())
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def delete_dialog(csrf: str) -> str:
    script = (
        '<script>(function(){'
        'var dlg=document.getElementById("deleteDialog");'
        'var form=document.getElementById("deleteForm");'
        'var text=document.getElementById("deleteDialogText");'
        'var cancel=document.getElementById("deleteCancel");'
        'var ok=document.getElementById("deleteOk");'
        'var toast=document.getElementById("copyToast");'
        'var pending=null;'
        'function showToast(msg){if(!toast)return;toast.textContent=msg;toast.hidden=false;'
        'clearTimeout(toast._t);toast._t=setTimeout(function(){toast.hidden=true;},1600);}'
        'function fallbackCopy(text){var ta=document.createElement("textarea");ta.value=text;'
        'ta.setAttribute("readonly","");ta.setAttribute("aria-hidden","true");'
        'ta.contentEditable="true";ta.readOnly=false;ta.style.position="fixed";'
        'ta.style.top="-1000px";ta.style.left="-1000px";ta.style.opacity="0";ta.style.fontSize="16px";'
        'document.body.appendChild(ta);ta.focus();ta.select();'
        'try{ta.setSelectionRange(0,ta.value.length);}catch(e){}'
        'var copied=false;try{copied=document.execCommand("copy");}catch(e){}'
        'document.body.removeChild(ta);return copied;}'
        'function copyName(name){function done(copied){showToast(copied?"Secret name copied":"Copy failed");}'
        'try{if(navigator.clipboard&&window.isSecureContext){'
        'navigator.clipboard.writeText(name).then(function(){done(true);},function(){done(fallbackCopy(name));});return;}}catch(e){}'
        'done(fallbackCopy(name));}'
        'function setButtons(deleteMode){cancel.hidden=!deleteMode;ok.textContent="OK";}'
        'function openMessage(msg){pending=null;text.textContent=msg;setButtons(false);dlg.hidden=false;}'
        'function openDelete(name){pending=name;text.textContent="Delete secret "+name+"?";setButtons(true);dlg.hidden=false;}'
        'function closeDelete(){dlg.hidden=true;pending=null;}'
        'function requestDelete(name,state){state=(state||"ACTIVE").toUpperCase();'
        'if(state!=="ACTIVE"){openMessage("Secret "+name+" is still being created/updated ("+state+"). Wait until it is active to delete.");}'
        'else{openDelete(name);}}'
        'if(cancel)cancel.addEventListener("click",closeDelete);'
        'if(ok)ok.addEventListener("click",function(){'
        'if(!pending){closeDelete();return;}'
        'form.action="/secrets/"+encodeURIComponent(pending)+"/delete";'
        'dlg.hidden=true;'
        'var lo=document.getElementById("loadingOverlay");if(lo)lo.hidden=false;'
        'setTimeout(function(){form.submit();},120);});'
        'var btn=document.getElementById("deleteSecretBtn");'
        'if(btn)btn.addEventListener("click",function(){requestDelete(btn.getAttribute("data-delete-secret")||"",btn.getAttribute("data-secret-state")||"ACTIVE");});'
        'var items=document.querySelectorAll(".secret-item[data-secret-name]");'
        'function bind(item){'
        'function fromCopy(e){return !!(e.target&&e.target.closest&&e.target.closest(".copy-secret"));}'
        'var name=item.getAttribute("data-secret-name");var timer=null;var sx=0;var sy=0;var suppress=false;var longDone=false;'
        'function clearPress(){if(timer){clearTimeout(timer);timer=null;}}'
        'function openDelete(){longDone=true;suppress=true;clearPress();requestDelete(name,item.getAttribute("data-state")||"ACTIVE");}'
        'function copyLong(){longDone=true;suppress=true;clearPress();copyName(name);}'
        'function start(x,y){sx=x;sy=y;suppress=false;longDone=false;clearPress();timer=setTimeout(function(){timer=null;copyLong();},600);}'
        'function move(x,y,e){if(longDone)return;if(timer&&(Math.abs(x-sx)>10||Math.abs(y-sy)>10)){clearPress();}'
        'if(x-sx<-60&&Math.abs(y-sy)<50){if(e&&e.cancelable&&e.preventDefault)e.preventDefault();openDelete();}}'
        'function end(){clearPress();setTimeout(function(){suppress=false;},250);}'
        'item.addEventListener("touchstart",function(e){if(fromCopy(e))return;var t=e.touches&&e.touches[0]?e.touches[0]:e;start(t.clientX,t.clientY);},{passive:true});'
        'item.addEventListener("touchmove",function(e){if(fromCopy(e))return;var t=e.touches&&e.touches[0]?e.touches[0]:e;move(t.clientX,t.clientY,e);},{passive:false});'
        'item.addEventListener("touchend",end);item.addEventListener("touchcancel",end);'
        'item.addEventListener("mousedown",function(e){if(fromCopy(e))return;start(e.clientX,e.clientY);});'
        'item.addEventListener("mousemove",function(e){if(timer)move(e.clientX,e.clientY,e);});'
        'item.addEventListener("mouseup",end);item.addEventListener("mouseleave",end);'
        'item.addEventListener("contextmenu",function(e){if(fromCopy(e))return;e.preventDefault();if(!longDone)copyLong();});'
        'var a=item.querySelector("a");'
        'if(a)a.addEventListener("click",function(e){if(suppress){e.preventDefault();suppress=false;}});'
        '}'
        'Array.prototype.forEach.call(items,bind);'
        'var named=document.querySelectorAll("[data-copy-name]");'
        'function bindName(el){'
        'var nm=el.getAttribute("data-copy-name")||"";var t=null;var sx=0;var sy=0;var done=false;'
        'function clear(){if(t){clearTimeout(t);t=null;}}'
        'function fire(){if(done)return;done=true;clear();copyName(nm);}'
        'el.addEventListener("touchstart",function(e){var p=e.touches&&e.touches[0]?e.touches[0]:e;done=false;clear();sx=p.clientX;sy=p.clientY;t=setTimeout(fire,600);},{passive:true});'
        'el.addEventListener("touchmove",function(e){var p=e.touches&&e.touches[0]?e.touches[0]:e;if(t&&(Math.abs(p.clientX-sx)>10||Math.abs(p.clientY-sy)>10))clear();},{passive:true});'
        'el.addEventListener("touchend",clear);el.addEventListener("touchcancel",clear);'
        'el.addEventListener("mousedown",function(e){done=false;clear();sx=e.clientX;sy=e.clientY;t=setTimeout(fire,600);});'
        'el.addEventListener("mousemove",function(e){if(t&&(Math.abs(e.clientX-sx)>10||Math.abs(e.clientY-sy)>10))clear();});'
        'el.addEventListener("mouseup",clear);el.addEventListener("mouseleave",clear);'
        'el.addEventListener("contextmenu",function(e){e.preventDefault();fire();});'
        '}'
        'Array.prototype.forEach.call(named,bindName);'
        'document.addEventListener("click",function(e){if(!dlg.hidden&&e.target===dlg)closeDelete();});'
        '})();</script>'
    )
    return (
        f'<form id="deleteForm" method="post" action="" hidden>'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}"></form>'
        '<div id="deleteDialog" class="modal" hidden role="dialog" aria-modal="true" aria-labelledby="deleteDialogText">'
        '<div class="modal-card"><p id="deleteDialogText">Delete secret?</p>'
        '<div class="modal-actions">'
        '<button type="button" class="secondary" id="deleteCancel" data-no-loading>Cancel</button>'
        '<button type="button" class="danger" id="deleteOk" data-no-loading>OK</button>'
        '</div></div></div>'
        '<div id="copyToast" hidden role="status" aria-live="polite"></div>' + script
    )


class App:
    def __init__(
        self,
        config: Config,
        vault,
        mirror: Mirror,
        *,
        oidc=None,
        clock=time.time,
    ) -> None:
        self.config = config
        self.vault = vault
        self.mirror = mirror
        self.clock = clock
        self.oidc = oidc if oidc is not None else OidcClient.from_config(config)

    # ---------- helpers ----------

    def _session(self, req: Request) -> Optional[Session]:
        token = cookie_value(req.headers, COOKIE_NAME)
        if not token:
            return None
        return parse_session(self.config.session_secret, token, req.now)

    def _session_cookie(self, token: str, max_age: int) -> str:
        cookie = (
            f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        )
        if self.config.cookie_secure:
            cookie += "; Secure"
        return cookie

    def _clear_cookie(self) -> str:
        cookie = f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        if self.config.cookie_secure:
            cookie += "; Secure"
        return cookie

    def _oauth_cookie(self, token: str, max_age: int) -> str:
        cookie = (
            f"{OAUTH_COOKIE_NAME}={token}; Path=/auth; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        )
        if self.config.cookie_secure:
            cookie += "; Secure"
        return cookie

    def _clear_oauth_cookie(self) -> str:
        cookie = f"{OAUTH_COOKIE_NAME}=; Path=/auth; HttpOnly; SameSite=Lax; Max-Age=0"
        if self.config.cookie_secure:
            cookie += "; Secure"
        return cookie

    def _query_one(self, req: Request, key: str, default: str = "") -> str:
        values = req.query.get(key)
        return values[-1] if values else default

    def _error(
        self,
        status: int,
        title: str,
        message: str,
        *,
        csrf: Optional[str] = None,
        identity: str = "",
    ) -> Response:
        authenticated = csrf is not None
        inner = f'<div class="card err">{esc(message)}</div>'
        if authenticated:
            inner += '<p><a href="/">Back to secrets</a></p>'
        else:
            inner += '<p><a href="/login">Sign in</a></p>'
        rendered = page(
            title,
            inner,
            csrf=csrf or "",
            user=identity or "Signed in",
        )
        return html_response(rendered, status)

    def _vault_failure(
        self, exc: VaultError, csrf: Optional[str] = None, identity: str = ""
    ) -> Response:
        code = (exc.code or "VaultError")[:80]
        log.warning("vault request failed status=%s code=%s", exc.status, code)
        if exc.status == 404:
            return self._error(
                404,
                "Vault not found",
                f"The vault answered {code} (HTTP 404). The secret may not exist, or the service identity may lack the read secret-versions grant.",
                csrf=csrf,
                identity=identity,
            )
        if exc.status == 409:
            if code == "IncorrectState":
                return self._error(409, "Still creating", "The secret is still being created or changing state; wait until it is active and try again.", csrf=csrf, identity=identity)
            return self._error(409, "Conflict", "The vault refused the change: a conflict exists.", csrf=csrf, identity=identity)
        if exc.status == 400:
            return self._error(400, "Rejected", "The vault rejected the request.", csrf=csrf, identity=identity)
        if exc.status in (401, 403):
            return self._error(502, "Vault refused", "The vault refused the service's identity.", csrf=csrf, identity=identity)
        return self._error(502, "Vault error", f"The vault request failed ({code}).", csrf=csrf, identity=identity)

    def _value_from_form(
        self,
        fields: Dict[str, str],
        files: Dict[str, Tuple[str, bytes]],
        csrf: Optional[str] = None,
    ) -> Tuple[Optional[bytes], Optional[Response]]:
        upload = files.get("file")
        has_file = upload is not None and bool(upload[0])
        text_value = fields.get("value", "")
        if has_file and text_value != "":
            return None, self._error(400, "Invalid input", "Send text or a file, not both.", csrf=csrf)
        if has_file:
            data = upload[1]
            if not data:
                return None, self._error(400, "Invalid input", "The uploaded file is empty.", csrf=csrf)
        else:
            if text_value == "":
                return None, self._error(400, "Invalid input", "A text value or a file is required.", csrf=csrf)
            data = text_value.encode("utf-8")
        if len(data) > self.config.max_upload_bytes:
            return None, self._error(413, "Too large", "The value exceeds the configured limit.", csrf=csrf)
        return data, None

    def _known_notice(self, req: Request) -> Optional[str]:
        notice = self._query_one(req, "notice")
        if notice == "created":
            return "Secret created in the vault."
        if notice == "version":
            number = self._query_one(req, "n")
            if re.fullmatch(r"\d{1,6}", number):
                return f"New version {number} saved in the vault."
            return "New version saved in the vault."
        if notice == "deleted":
            return "Secret deletion scheduled."
        return None

    def _mirror_warning(self, secret_name: str) -> Optional[str]:
        statuses = self.mirror.status_for(secret_name)
        bad = [item for item in statuses if item.state != "ok"]
        if not bad:
            return None
        summary = "; ".join(
            f"{item.target}: {item.state} ({item.detail})" for item in bad
        )
        return (
            "Saved in the vault, but the k3s mirror reported a warning: " + summary
        )

    # ---------- pages ----------

    def _list_page(self, req: Request, csrf: str, identity: str) -> Response:
        try:
            secrets = self.vault.list_secrets()
        except VaultError as exc:
            return self._vault_failure(exc, csrf, identity)
        notice = self._known_notice(req)
        inner = ""
        if notice:
            inner += f'<div class="msg ok">{esc(notice)}</div>'
        rows = []
        for item in secrets:
            quoted = urllib.parse.quote(item.name, safe="")
            state = str(item.lifecycle_state or "ACTIVE").upper()
            creating = " creating" if state != "ACTIVE" else ""
            rows.append(
                f'<div class="secret-item{creating}" data-secret-name="{esc(item.name)}" '
                f'data-state="{esc(state)}" data-filter="{esc(item.name.casefold())}">'
                f'<a href="/secrets/{quoted}">{esc(item.name)}</a>'
                f'<button type="button" class="small secondary copy-secret" '
                f'data-copy-secret="{esc(item.name)}" data-no-loading>Copy</button></div>'
            )
        inner += (
            '<div class="search-row">'
            '<input id="secretFilter" type="search" placeholder="Filter secrets" '
            'aria-label="Filter secrets" autocomplete="off" autocapitalize="off">'
            '<a id="secretAdd" class="plus" href="/new" aria-label="Create secret" title="Create secret">+</a>'
            '</div>'
            '<div class="list-meta">'
            '<button id="secretFilterClear" class="secondary" type="button" data-no-loading hidden>Clear</button>'
            f'<span id="secretFilterCount" class="muted">{len(rows)} secret{"s" if len(rows) != 1 else ""}</span>'
            '</div>'
        )
        if rows:
            inner += (
                '<div class="card" id="secretList">' + "".join(rows)
                + '<div id="secretNoMatches" class="msg" hidden>No secrets match this filter.</div></div>'
            )
            inner += (
                '<script>(function(){var f=document.getElementById("secretFilter");'
                'var c=document.getElementById("secretFilterClear");'
                'var n=document.getElementById("secretFilterCount");'
                'var none=document.getElementById("secretNoMatches");'
                'var rows=Array.prototype.slice.call(document.querySelectorAll(".secret-item"));'
                'function apply(){var q=(f.value||"").trim().toLowerCase();var shown=0;'
                'rows.forEach(function(r){var hit=!q||(r.getAttribute("data-filter")||"").indexOf(q)>=0;'
                'r.hidden=!hit;if(hit)shown++;});'
                'n.textContent=q?(shown+" of "+rows.length+" match"):(rows.length+" secret"+(rows.length===1?"":"s"));'
                'c.hidden=!q;if(none)none.hidden=shown>0||rows.length===0;}'
                'f.addEventListener("input",apply);'
                'c.addEventListener("click",function(){f.value="";apply();f.focus();});apply();})();</script>'
            )
            inner += delete_dialog(csrf)
        else:
            inner += '<div class="card">No secrets in this vault.</div>'
        inner += (
            '<script>(function(){var sy=null,sx=0,reloaded=false;'
            'document.addEventListener("touchstart",function(e){if(e.touches.length!==1)return;'
            'sy=e.touches[0].clientY;sx=e.touches[0].clientX;},{passive:true});'
            'document.addEventListener("touchmove",function(e){if(reloaded||sy===null||e.touches.length!==1)return;'
            'var dy=sy-e.touches[0].clientY;var dx=Math.abs(e.touches[0].clientX-sx);'
            'if(dy>80&&dx<60){reloaded=true;var lo=document.getElementById("loadingOverlay");'
            'if(lo)lo.hidden=false;window.location.reload();}},{passive:true});})();</script>'
        )
        return html_response(page("OCI Vault — PROD", inner, csrf=csrf, user=identity))

    def _new_page(self, csrf: str, identity: str) -> Response:
        inner = (
            '<p><a href="/">← All secrets</a></p>'
            '<div class="card"><form method="post" action="/secrets" enctype="multipart/form-data">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            '<label>Name<input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,199}" '
            'autocapitalize="off" autocorrect="off"></label>'
            '<label>Description (optional)<input name="description" maxlength="400"></label>'
            '<label>Value (paste text)<textarea name="value" spellcheck="false" autocapitalize="off"></textarea></label>'
            '<label>or upload a file<input type="file" name="file"></label>'
            '<button type="submit">Create secret</button></form></div>'
        )
        return html_response(page("New secret", inner, csrf=csrf, user=identity))

    def _detail_page(self, req: Request, name: str, csrf: str, identity: str) -> Response:
        try:
            info = self.vault.get_secret(name)
        except VaultError as exc:
            return self._vault_failure(exc, csrf, identity)
        if info is None:
            return self._error(404, "Not found", "That secret is not in this vault.", csrf=csrf, identity=identity)
        try:
            versions = self.vault.list_versions(info.id)
        except VaultError as exc:
            return self._vault_failure(exc, csrf, identity)
        notice = self._known_notice(req)
        inner = ""
        if notice:
            inner += f'<div class="msg ok">{esc(notice)}</div>'
        warning = self._mirror_warning(name)
        if warning:
            inner += f'<div class="msg warn">{esc(warning)}</div>'
        quoted = urllib.parse.quote(name, safe="")
        inner += (
            f'<p><a href="/">← All secrets</a></p><div class="card">'
            f'<div class="secret-head"><p><strong class="copy-name" data-copy-name="{esc(info.name)}">{esc(info.name)}</strong></p>'
            f'<button type="button" class="small secondary copy-secret" '
            f'data-copy-secret="{esc(name)}" data-no-loading>Copy</button></div>'
            f'<p>{esc(info.description or "No description.")}</p>'
            f'<p class="muted">State {esc(info.lifecycle_state or "ACTIVE")} · current version '
            f'{esc(info.current_version_number if info.current_version_number is not None else "unknown")} · '
            f'created {esc((info.time_created or "unknown").replace("T", " ")[:19])}</p>'
            f'<p><a href="/secrets/{quoted}/value">Reveal latest</a> · '
            f'<a href="/secrets/{quoted}/value?download=1">Download latest</a></p></div>'
        )
        rows = []
        for version in versions:
            stages = ", ".join(version.stages)
            rows.append(
                f"<tr><td>{esc(version.version_number)}</td><td>{esc(stages)}</td>"
                f"<td>{esc(version.time_created)}</td>"
                f'<td><a href="/secrets/{quoted}/value?version={esc(version.version_number)}">Reveal</a> · '
                f'<a href="/secrets/{quoted}/value?version={esc(version.version_number)}&amp;download=1">Download</a></td></tr>'
            )
        if rows:
            inner += (
                '<h2>Versions</h2><div class="card"><table><thead><tr>'
                "<th>Version</th><th>Stages</th><th>Created</th><th></th></tr></thead><tbody>"
                + "".join(rows) + "</tbody></table></div>"
            )
        inner += (
            '<h2>Add a new version</h2><div class="card"><form method="post" '
            f'action="/secrets/{quoted}/versions" enctype="multipart/form-data">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            '<label>Value (paste text)<textarea name="value" spellcheck="false" autocapitalize="off"></textarea></label>'
            '<label>or upload a file<input type="file" name="file"></label>'
            '<button type="submit">Save new version</button></form></div>'
            '<h2>Delete secret</h2><div class="card">'
            f'<button type="button" class="danger" id="deleteSecretBtn" data-delete-secret="{esc(name)}" '
            f'data-secret-state="{esc(str(info.lifecycle_state or "ACTIVE").upper())}">Delete secret</button>'
            '</div>'
        )
        statuses = self.mirror.status_for(name)
        if statuses:
            inner += '<h2>k3s mirror</h2><div class="card">'
            for status in statuses:
                css = "ok" if status.state == "ok" else "warn"
                inner += (
                    f'<p class="msg {css}">{esc(status.target)} — {esc(status.state)} '
                    f'({esc(status.detail)}) at {esc(status.at)}</p>'
                )
            inner += "</div>"
        inner += delete_dialog(csrf)
        return html_response(page(info.name, inner, csrf=csrf, user=identity, title_copy_name=info.name))

    def _value_page(self, req: Request, name: str, csrf: str, identity: str) -> Response:
        try:
            info = self.vault.get_secret(name)
        except VaultError as exc:
            return self._vault_failure(exc, csrf, identity)
        if info is None:
            return self._error(404, "Not found", "That secret is not in this vault.", csrf=csrf, identity=identity)
        version_raw = self._query_one(req, "version")
        version: Optional[int] = None
        if version_raw:
            if not re.fullmatch(r"\d{1,9}", version_raw):
                return self._error(400, "Invalid input", "Version must be a number.", csrf=csrf)
            version = int(version_raw)
        try:
            data, number = self.vault.get_value(info.id, version)
        except VaultError as exc:
            return self._vault_failure(exc, csrf, identity)
        quoted = urllib.parse.quote(name, safe="")
        if self._query_one(req, "raw") in ("1", "true", "yes"):
            return Response(
                200,
                data,
                {"Content-Type": "text/plain; charset=utf-8"},
            )
        if self._query_one(req, "download") in ("1", "true", "yes"):
            filename = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "secret"
            return Response(
                200,
                data,
                {
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": f'attachment; filename="{filename}"',
                },
            )
        try:
            text = data.decode("utf-8")
            shown = f"<pre>{esc(text)}</pre>"
        except UnicodeDecodeError:
            shown = f'<p class="muted">Binary content, {len(data)} bytes. Use download.</p>'
        inner = (
            f'<p><a href="/secrets/{quoted}">← {esc(name)}</a></p>'
            f'<div class="card"><p class="muted">Version {esc(number)} · {len(data)} bytes</p>'
            f"{shown}"
            f'<p><a href="/secrets/{quoted}/value?download=1">Download latest</a></p></div>'
        )
        return html_response(page(f"{name} — value", inner, csrf=csrf, user=identity))

    # ---------- mutations ----------

    def _safe_sync(self, name: str) -> None:
        try:
            self.mirror.sync_secret(name)
        except Exception as exc:  # noqa: BLE001 - vault write already succeeded
            log.warning("mirror sync %s failed %s", name, type(exc).__name__)

    def _create(self, req: Request, fields: Dict[str, str], files, csrf: str) -> Response:
        name = fields.get("name", "").strip()
        if not self.config.name_allowed(name):
            return self._error(400, "Invalid input", "That secret name is not allowed.", csrf=csrf)
        description = fields.get("description", "").strip()
        if len(description) > 400:
            return self._error(400, "Invalid input", "The description is too long.", csrf=csrf)
        data, failure = self._value_from_form(fields, files, csrf)
        if failure:
            return failure
        assert data is not None
        try:
            existing = self.vault.get_secret(name)
            if existing is not None:
                return self._error(
                    409, "Already exists", "A secret with that name already exists; add a version instead.", csrf=csrf
                )
            self.vault.create_secret(name, description, data)
        except VaultError as exc:
            return self._vault_failure(exc, csrf)
        self._safe_sync(name)
        quoted = urllib.parse.quote(name, safe="")
        return redirect(f"/secrets/{quoted}?notice=created")

    def _delete(self, name: str, csrf: str) -> Response:
        try:
            info = self.vault.get_secret(name)
            if info is None:
                return self._error(404, "Not found", "That secret is not in this vault.", csrf=csrf)
            self.vault.delete_secret(info.id)
        except VaultError as exc:
            return self._vault_failure(exc, csrf)
        try:
            statuses = self.mirror.delete_secret(name)
            bad = [item for item in statuses if item.state != "ok"]
            if bad:
                log.warning("mirror delete %s warnings %s", name, len(bad))
        except Exception as exc:  # noqa: BLE001 - vault deletion already succeeded
            log.warning("mirror delete %s failed %s", name, type(exc).__name__)
        return redirect("/?notice=deleted")

    def _add_version(self, req: Request, name: str, fields: Dict[str, str], files, csrf: str) -> Response:
        if not self.config.name_allowed(name):
            return self._error(400, "Invalid input", "That secret name is not allowed.", csrf=csrf)
        data, failure = self._value_from_form(fields, files, csrf)
        if failure:
            return failure
        assert data is not None
        try:
            info = self.vault.get_secret(name)
            if info is None:
                return self._error(404, "Not found", "That secret is not in this vault.", csrf=csrf)
            number = self.vault.add_version(info.id, data)
        except VaultError as exc:
            return self._vault_failure(exc, csrf)
        self._safe_sync(name)
        quoted = urllib.parse.quote(name, safe="")
        suffix = f"&n={number}" if number else ""
        return redirect(f"/secrets/{quoted}?notice=version{suffix}")

    # ---------- routing ----------

    def handle(self, req: Request) -> Response:
        try:
            response = self._dispatch(req)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback or value
            log.error("unhandled %s on %s %s", type(exc).__name__, req.method, req.path)
            response = self._error(500, "Error", "Internal error.")
        response.headers = dict(response.headers)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Content-Length", str(len(response.body)))
        return response

    def _static(self, filename: str, content_type: str) -> Response:
        try:
            body = (STATIC_DIR / filename).read_bytes()
        except OSError:
            log.warning("static asset missing %s", filename)
            return text_response("not found\n", 404)
        return Response(
            200,
            body,
            {"Content-Type": content_type, "Cache-Control": "public, max-age=86400"},
        )

    def _dispatch(self, req: Request) -> Response:
        session = self._session(req)
        initial_csrf = (
            csrf_token(self.config.session_secret, session.nonce) if session is not None else None
        )
        if len(req.body) > self.config.max_upload_bytes + MAX_FORM_OVERHEAD:
            return self._error(413, "Too large", "The request is too large.", csrf=initial_csrf)

        if req.path == "/healthz":
            if req.method != "GET":
                return text_response("method not allowed\n", 405)
            return text_response("ok\n")

        if req.path in STATIC_FILES:
            if req.method not in ("GET", "HEAD"):
                return text_response("method not allowed\n", 405)
            return self._static(*STATIC_FILES[req.path])

        if req.path == "/login":
            if req.method != "GET":
                return text_response("method not allowed\n", 405)
            if session is not None:
                return redirect("/")
            return redirect("/auth/login")

        if req.path == "/auth/login":
            if req.method != "GET":
                return text_response("method not allowed\n", 405)
            if session is not None:
                return redirect("/")
            return self._start_login(req)

        if req.path == "/auth/callback":
            if req.method != "GET":
                return text_response("method not allowed\n", 405)
            return self._callback(req)

        if session is None:
            if req.method == "GET":
                return redirect("/auth/login")
            return text_response("authentication required\n", 401)
        nonce = session.nonce
        identity = session.identity
        csrf = initial_csrf or ""

        if req.method == "POST":
            try:
                fields, files = parse_form(req.headers.get("content-type", ""), req.body)
            except ValueError:
                return self._error(400, "Invalid input", "The form could not be read.", csrf=csrf)
            if not check_csrf(self.config.session_secret, nonce, fields.get("csrf", "")):
                return self._error(403, "Forbidden", "The form token is missing or invalid.", csrf=csrf)
        else:
            fields, files = {}, {}

        path = req.path.rstrip("/") or "/"
        if path == "/" and req.method == "GET":
            return self._list_page(req, csrf, identity)
        if path == "/logout" and req.method == "POST":
            response = redirect("/auth/login")
            response.headers["Set-Cookie"] = self._clear_cookie()
            return response
        if path == "/new" and req.method == "GET":
            return self._new_page(csrf, identity)
        parts = [urllib.parse.unquote(part) for part in path.strip("/").split("/") if part]
        if len(parts) >= 2 and parts[0] == "secrets":
            name = parts[1]
            if not self.config.name_allowed(name):
                return self._error(400, "Invalid input", "That secret name is not allowed.", csrf=csrf)
            if len(parts) == 2 and req.method == "GET":
                return self._detail_page(req, name, csrf, identity)
            if len(parts) == 3 and parts[2] == "delete" and req.method == "POST":
                return self._delete(name, csrf)
            if len(parts) == 3 and parts[2] == "versions" and req.method == "POST":
                return self._add_version(req, name, fields, files, csrf)
            if len(parts) == 3 and parts[2] == "value" and req.method == "GET":
                return self._value_page(req, name, csrf, identity)
        if path == "/secrets" and req.method == "POST":
            return self._create(req, fields, files, csrf)
        return self._error(404, "Not found", "No such page.", csrf=csrf)

    def _start_login(self, req: Request) -> Response:
        token, state = new_oauth_state(self.config.session_secret, 600, req.now)
        try:
            url = self.oidc.authorization_url(
                state.state, state.nonce, pkce_challenge(state.code_verifier)
            )
        except OidcError as exc:
            log.warning("oidc start failed %s", exc.safe_detail())
            return self._error(
                502,
                "Sign-in unavailable",
                f"Oracle sign-in could not be started ({exc.safe_detail()}).",
            )
        response = Response(302, b"", {"Location": url})
        response.headers["Set-Cookie"] = self._oauth_cookie(token, 600)
        return response

    def _callback(self, req: Request) -> Response:
        cookie = cookie_value(req.headers, OAUTH_COOKIE_NAME)
        state = parse_oauth_state(self.config.session_secret, cookie or "", req.now)
        if state is None:
            return self._error(400, "Sign-in failed", "The sign-in state is missing or expired.")
        if self._query_one(req, "error"):
            log.warning("oidc provider returned an error")
            return self._error(401, "Sign-in failed", "Oracle sign-in was cancelled or refused.")
        code = self._query_one(req, "code")
        returned_state = self._query_one(req, "state")
        if not code or not returned_state or not hmac.compare_digest(returned_state, state.state):
            return self._error(400, "Sign-in failed", "The sign-in response did not match the request.")
        try:
            claims = self.oidc.exchange_code(code, state.code_verifier, state.nonce)
            identity = identity_from_claims(claims, self.config.oidc_allowed_users)
        except OidcIdentityNotAllowed:
            return self._error(403, "Not allowed", "That Oracle identity is not allowed to use this console.")
        except OidcError as exc:
            log.warning("oidc callback failed %s", exc.safe_detail())
            return self._error(
                502,
                "Sign-in failed",
                f"Oracle sign-in could not be completed ({exc.safe_detail()}).",
            )
        token, _ = new_session(
            self.config.session_secret, self.config.session_ttl_seconds, identity, req.now
        )
        response = redirect("/")
        response.headers["Set-Cookie"] = [
            self._session_cookie(token, self.config.session_ttl_seconds),
            self._clear_oauth_cookie(),
        ]
        return response


class Handler(BaseHTTPRequestHandler):
    server_version = "secrets"
    sys_version = ""

    def _handle(self) -> None:
        app: App = getattr(self.server, "app")
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        headers = {key.lower(): value for key, value in self.headers.items()}
        length_raw = headers.get("content-length", "0")
        try:
            length = int(length_raw)
        except ValueError:
            length = -1
        if length < 0 or length > app.config.max_upload_bytes + MAX_FORM_OVERHEAD:
            self.send_response(413)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        body = self.rfile.read(length) if length > 0 else b""
        request = Request(
            method=self.command,
            path=parsed.path or "/",
            query=query,
            headers=headers,
            body=body,
            client_ip=self.client_address[0],
            now=time.time(),
        )
        response = app.handle(request)
        self.send_response(response.status)
        for key, value in response.headers.items():
            if isinstance(value, (list, tuple)):
                for item in value:
                    self.send_header(key, item)
            else:
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and response.body:
            self.wfile.write(response.body)

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle()

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        log.info("%s %s", self.client_address[0], fmt % args)

    def log_request(self, code="-", size="-") -> None:  # noqa: A003
        # Never log the query string: /auth/callback carries the one-time code and state.
        path = urllib.parse.urlsplit(getattr(self, "path", "")).path
        log.info("%s %s %s -> %s", self.client_address[0], getattr(self, "command", "?"), path, code)


def make_server(host: str, port: int, app: App) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.app = app  # type: ignore[attr-defined]
    return server
