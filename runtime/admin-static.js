"use strict";
const { displayName } = require('../lib/instance.cjs');
/**
 * First-party Auth Manager console assets (console rework). Served from the
 * auth service itself under a strict CSP (script/style 'self'), so
 * everything is plain CSS/JS with zero external dependencies. All dynamic
 * DOM goes through createElement/textContent - never innerHTML with data.
 *
 * Structure: shared helpers at top scope; one isolated IIFE per view
 * (dashboard, sign-ins, users, applications, sign-in appearance, audit),
 * plus theme + session (sign-out) wiring. The sign-in page reuses
 * ADMIN_CSS + ADMIN_THEME_JS.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.ADMIN_JS = exports.ADMIN_EDITOR_HTML = exports.ADMIN_THEME_JS = exports.ADMIN_CSS = void 0;
exports.ADMIN_CSS = `
@font-face{font-family:"Geist";src:url("/ui/fonts/geist-v1-latin.woff2") format("woff2");font-style:normal;font-weight:100 900;font-display:swap}
@font-face{font-family:"Geist Mono";src:url("/ui/fonts/geist-mono-v1-latin.woff2") format("woff2");font-style:normal;font-weight:100 900;font-display:swap}
:root{
  --font-ui:"Geist","Arial",sans-serif;
  --font-data:"Geist Mono","SFMono-Regular",Consolas,monospace;
  --bg:#ffffff;--card:#ffffff;--card-2:#f4f4f5;--border:#e4e4e7;--border-strong:#a1a1aa;
  --text:#09090b;--muted:#71717a;--accent:#18181b;--accent-hover:#27272a;--accent-text:#fafafa;
  --signal:#18181b;--warning:#52525b;--nav:#ffffff;--nav-muted:#71717a;
  --ok:#18181b;--bad:#18181b;--input-bg:#ffffff;--hover:#f4f4f5;
  color-scheme:light}
:root[data-theme=dark]{
  --bg:#09090b;--card:#09090b;--card-2:#18181b;--border:#27272a;--border-strong:#52525b;
  --text:#fafafa;--muted:#a1a1aa;--accent:#fafafa;--accent-hover:#e4e4e7;--accent-text:#09090b;
  --signal:#fafafa;--warning:#d4d4d8;--nav:#09090b;--nav-muted:#a1a1aa;
  --ok:#fafafa;--bad:#fafafa;--input-bg:#09090b;--hover:#18181b;color-scheme:dark}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){
  --bg:#09090b;--card:#09090b;--card-2:#18181b;--border:#27272a;--border-strong:#52525b;
  --text:#fafafa;--muted:#a1a1aa;--accent:#fafafa;--accent-hover:#e4e4e7;--accent-text:#09090b;
  --signal:#fafafa;--warning:#d4d4d8;--nav:#09090b;--nav-muted:#a1a1aa;
  --ok:#fafafa;--bad:#fafafa;--input-bg:#09090b;--hover:#18181b;color-scheme:dark}}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{min-height:100%}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font-family:var(--font-ui);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
body.nav-open{overflow:hidden}
::selection{background:var(--text);color:var(--bg)}
:focus-visible{outline:2px solid var(--text)!important;outline-offset:2px!important}
*{scrollbar-width:thin;scrollbar-color:var(--border-strong) transparent}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:var(--border-strong);border:3px solid transparent;background-clip:content-box}

/* Console frame and navigation */
.console-masthead{position:sticky;top:0;z-index:50;height:56px;display:flex;align-items:center;justify-content:space-between;gap:2rem;padding:0 1rem;background:var(--bg);color:var(--text);border-bottom:1px solid var(--border)}
.masthead-lockup,.provider-lockup{display:flex;align-items:center;gap:.7rem}.provider-name{display:flex;flex-direction:column;line-height:1.08}.provider-name strong{font-size:.9rem;font-weight:600;letter-spacing:-.015em}.provider-name span{margin-top:.16rem;color:var(--muted);font-family:var(--font-data);font-size:.58rem;font-weight:500;letter-spacing:.04em;text-transform:uppercase}
.masthead-edition{display:flex;align-items:center;gap:.5rem;color:var(--muted);font-family:var(--font-data);font-size:.61rem;text-transform:uppercase}.masthead-edition span{margin-right:.25rem}
.mobile-nav-toggle{display:none;min-width:40px;min-height:40px;padding:.45rem;background:transparent;color:var(--text);border:1px solid var(--border)}
.mobile-nav-toggle span,.mobile-nav-toggle::before,.mobile-nav-toggle::after{content:"";display:block;width:20px;height:1px;background:currentColor}.mobile-nav-toggle span{margin:5px 0}
.console-frame{display:flex;min-height:calc(100vh - 56px)}
.sidebar{position:sticky;top:56px;width:224px;height:calc(100dvh - 56px);flex:none;display:flex;flex-direction:column;padding:.75rem .65rem;background:var(--nav);border-right:1px solid var(--border)}
.sidebar-caption{margin:.85rem .6rem .3rem;color:var(--nav-muted);font-family:var(--font-data);font-size:.57rem;font-weight:550;letter-spacing:.05em;text-transform:uppercase}.sidebar-caption:first-child{margin-top:.2rem}
.side-nav{display:flex;flex-direction:column;flex:1;gap:.18rem;overflow-y:auto}
.side-nav .nav-btn{display:grid;grid-template-columns:1.35rem 1fr;gap:.5rem;align-items:center;width:100%;min-height:36px;padding:.45rem .55rem;background:transparent;color:var(--nav-muted);border:1px solid transparent;border-radius:6px;text-align:left;font:inherit;cursor:pointer}
.side-nav .nav-btn:hover{background:var(--hover);color:var(--text)}.side-nav .nav-btn.active{background:var(--text);color:var(--bg);border-color:var(--text)}
.nav-icon{display:flex;align-items:center;justify-content:center;color:currentColor}.nav-icon svg{width:15px;height:15px;stroke-width:1.7}.nav-label{font-size:.8rem;font-weight:500}
.side-foot{padding-top:.75rem;border-top:1px solid var(--border)}
#whoami{display:block;min-width:0;margin-bottom:.55rem;color:var(--nav-muted);font-family:var(--font-data);font-size:.68rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.foot-actions{display:grid}.foot-actions .nav-btn{min-height:34px;padding:.38rem .5rem;background:transparent;color:var(--nav-muted);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:.72rem}.foot-actions .nav-btn:hover{color:var(--text);background:var(--hover)}
.nav-scrim{display:none}

/* Operational page hierarchy */
.view-wrap{flex:1;min-width:0;max-width:1440px;padding:clamp(1.5rem,3vw,2.75rem)}
.view-kicker{display:none}.view-head{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap;margin:0 0 .35rem}
.view-head h1{margin:0;font-size:1.55rem;font-weight:600;line-height:1.2;letter-spacing:-.03em}.view-head>h2{margin:0;font-size:1rem;font-weight:600}.view-sub{max-width:72ch;margin:.4rem 0 1.5rem;color:var(--muted);font-size:.82rem}
.panel{margin:0 0 1rem;padding:1rem;background:var(--card);border:1px solid var(--border);border-radius:8px}.panel>h2:first-child{margin-top:0}
.panel h2,.panel-label{display:block;margin:0 0 .8rem;color:var(--text);font-size:.84rem;font-weight:600;letter-spacing:-.01em}
#user-detail h2{display:block;margin:.1rem 0 .6rem;color:var(--text);font-family:var(--font-ui);font-size:1.35rem;font-weight:560;letter-spacing:-.025em;text-transform:none}#user-detail h2::before{display:none}
h3{margin:.15rem 0 .45rem;font-size:1.12rem;font-weight:560;letter-spacing:-.02em}

/* Controls */
label{display:block;margin:.78rem 0 .32rem;font-size:.76rem;font-weight:540}
input[type=text],input[type=password],input[type=number],input[type=url],input[type=datetime-local],select,textarea{width:100%;min-height:38px;padding:.5rem .62rem;background:var(--input-bg);color:var(--text);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:.84rem}
input:hover,select:hover,textarea:hover{border-color:var(--border-strong)}input:focus,select:focus,textarea:focus{outline:none;border-color:var(--text);box-shadow:0 0 0 2px var(--bg),0 0 0 4px var(--text)}textarea{resize:vertical;line-height:1.5}
select{appearance:none;padding-right:2rem;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 12 12'%3E%3Cpath d='M2.5 4.5 6 8l3.5-3.5' fill='none' stroke='%2371717a' stroke-width='1.6'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right .6rem center;background-size:11px}
.color-row{display:flex;align-items:center;justify-content:space-between;gap:.55rem;margin-bottom:.48rem}.color-row span{font-size:.78rem}.color-row input[type=color]{width:46px;height:30px;padding:2px;border:1px solid var(--border-strong);background:var(--input-bg);cursor:pointer}.color-row select{width:92px}
button{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;min-height:38px;padding:.5rem .82rem;background:var(--text);color:var(--bg);border:1px solid var(--text);border-radius:6px;font:inherit;font-size:.8rem;font-weight:560;cursor:pointer}
button:hover{background:var(--accent-hover)}button:active{transform:translateY(1px)}button:disabled{opacity:.45;cursor:not-allowed;transform:none}
button.secondary{background:var(--card);color:var(--text);border-color:var(--border-strong)}button.secondary:hover{background:var(--hover)}button.mini{min-height:30px;padding:.28rem .56rem;font-size:.7rem}
button.remove{min-height:28px;padding:.12rem .4rem;background:transparent;color:var(--muted);border:0;font-size:1rem}button.remove:hover{background:color-mix(in srgb,var(--bad) 10%,transparent);color:var(--bad)}
button[data-act="delete"],button.danger{background:var(--card);color:var(--text);border-color:var(--text)}button[data-act="delete"]:hover,button.danger:hover{background:var(--text);color:var(--bg)}

/* Ledger summaries and tables */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));margin:0 0 1.2rem;border-block:1px solid var(--border)}
.stat{min-height:92px;padding:.9rem;border-right:1px solid var(--border)}.stat:last-child{border-right:0}.stat .num{font-family:var(--font-data);font-size:1.65rem;font-weight:500;line-height:1.1;font-variant-numeric:tabular-nums;letter-spacing:-.04em}.stat .lbl{margin-top:.45rem;color:var(--muted);font-size:.7rem}.stat .foot{margin-top:.18rem;color:var(--muted);font-size:.68rem}
.data-table{width:100%;min-width:680px;border-collapse:collapse;font-size:.8rem}.data-table th{padding:.55rem .62rem;text-align:left;color:var(--muted);border-bottom:1px solid var(--border);font-size:.68rem;font-weight:500;white-space:nowrap}.data-table td{padding:.62rem;border-bottom:1px solid var(--border);vertical-align:top}.data-table tbody tr:hover td{background:var(--hover)}
#sessions-list,#users-results,#audit-list{overflow-x:auto}.mono{font-family:var(--font-data);font-size:.74rem}.cell-muted{color:var(--muted);font-size:.76rem}.audit-risk-high td:first-child{box-shadow:inset 3px 0 var(--text)}.audit-risk-medium td:first-child{box-shadow:inset 1px 0 var(--border-strong)}.audit-detail{max-width:620px;white-space:pre-wrap;word-break:break-word;color:var(--muted);font:11px/1.45 var(--font-data)}
.chip{display:inline-flex;align-items:center;gap:.35rem;margin:.15rem .3rem .15rem 0;padding:.14rem .48rem;background:var(--card-2);border:1px solid var(--border);border-radius:999px;font-size:.69rem}.chip b{font-weight:600;font-variant-numeric:tabular-nums}.chip.danger{background:var(--text);color:var(--bg);border-color:var(--text)}.chip.ok{background:var(--card);color:var(--text);border-color:var(--border-strong)}
.badge,.required-tag{display:inline-flex;padding:.12rem .42rem;color:var(--muted);background:var(--card-2);border:1px solid var(--border);border-radius:999px;font-family:var(--font-data);font-size:.59rem;font-weight:520;letter-spacing:.03em;text-transform:uppercase}.badge.ok,.badge.bad,.status-ok,.status-bad{color:var(--text)}

/* View-specific composition */
.filters{display:flex;align-items:center;flex-wrap:wrap;gap:.5rem;margin:0 0 .9rem}.filters input[type=text]{max-width:250px}.filters label{display:flex;align-items:center;gap:.38rem;margin:0;color:var(--muted);font-weight:500}.filters select{width:auto}.notice{margin:.45rem 0 0;color:var(--muted);font-size:.8rem;line-height:1.5}.notice.mono{font-size:.73rem}
.block-row{display:flex;align-items:center;gap:.6rem;margin-bottom:.45rem;padding:.62rem .7rem;background:var(--card);border:1px solid var(--border);border-radius:6px;cursor:grab}.block-row:hover{border-color:var(--border-strong)}.block-row.selected{border-color:var(--text);box-shadow:0 0 0 1px var(--text)}.block-row.dragging{opacity:.42}.block-row .label{flex:1;min-width:0}.block-row .title{font-weight:560;font-size:.81rem}.block-row .hint{color:var(--muted);font-size:.69rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.props .field{margin-bottom:.72rem}
.layout{display:grid;grid-template-columns:250px minmax(0,1fr) 320px;gap:1rem;align-items:start}.palette button{width:100%;margin-bottom:.42rem;justify-content:flex-start;background:transparent;color:var(--text);border-color:var(--border-strong)}.palette button:hover{background:var(--hover)}
.preview-frame{width:100%;max-width:900px;height:680px;background:var(--card-2);border:1px solid var(--border);border-radius:8px}.guide{margin-top:.7rem;padding:.85rem .95rem;background:var(--card-2);border:1px solid var(--border);border-radius:6px;font-size:.79rem}.guide ol{margin:.4rem 0 .35rem 1.15rem;padding:0}.guide li{margin:.28rem 0}.guide code{padding:.05rem .28rem;background:var(--hover);font-family:var(--font-data);font-size:.7rem}.secret-result,.secret-rotation{display:flex;align-items:center;flex-wrap:wrap;gap:.5rem}.secret-result .secret-value{max-width:100%;overflow:auto;white-space:nowrap}.secret-result .notice,.secret-rotation .notice{width:100%;margin:.15rem 0 0}
.access-mapping{display:flex;align-items:end;gap:.6rem;flex-wrap:wrap;margin:.75rem 0}.access-mapping label:first-child{flex:1;min-width:220px}.access-mapping label{display:grid;gap:.3rem}.reg-form{display:grid;grid-template-columns:repeat(4,1fr);gap:.7rem .8rem;align-items:end;margin-bottom:.4rem}.reg-form .field{margin:0}.reg-form .field-span2{grid-column:span 2}.reg-form button{min-height:39px}[data-per-client]{display:flex;gap:.4rem;flex-wrap:wrap;margin:0 0 .8rem}#local-accounts .block-row,#dash-editor .block-row{cursor:default}
.scope-field{margin:0;padding:.65rem .75rem;border:1px solid var(--border);border-radius:6px}.scope-field legend{padding:0 .25rem;font-size:.76rem;font-weight:540}.scope-field label{display:grid;grid-template-columns:auto 1fr 2fr;gap:.45rem;align-items:center;margin:.35rem 0;font-size:.76rem}.scope-field label span{color:var(--muted);font-size:.7rem}

/* Configuration and policy */
.identity-grid,.policy-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}.identity-grid .panel,.policy-grid .panel{margin:0}.provider-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;margin-bottom:1rem}.provider-heading h2{display:block;margin:0 0 .25rem;color:var(--text);font-family:var(--font-ui);font-size:1.2rem;font-weight:610;letter-spacing:-.025em;text-transform:none}.provider-heading h2::before{display:none}.provider-heading p{margin:0;color:var(--muted);font-size:.76rem}.config-list{margin:0}.config-row{display:grid;grid-template-columns:minmax(120px,.72fr) minmax(0,1.28fr);gap:1rem;padding:.68rem 0;border-top:1px solid var(--border)}.config-row:first-child{border-top:0}.config-row dt{color:var(--muted);font-size:.73rem}.config-row dd{min-width:0;margin:0;text-align:right;font-family:var(--font-data);font-size:.7rem;overflow-wrap:anywhere}.config-row dd.state-bad{color:var(--bad)}.config-row dd.state-warn{color:var(--warning)}.config-row dd.state-ok{color:var(--ok)}
.policy-stack{display:grid;gap:0}.policy-line{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:1rem;align-items:start;padding:.72rem 0;border-top:1px solid var(--border)}.policy-line:first-child{border-top:0}.policy-line strong{display:block;font-size:.79rem}.policy-line span{display:block;margin-top:.12rem;color:var(--muted);font-size:.71rem}.policy-value{font-family:var(--font-data);font-size:.67rem;text-align:right}.managed-note{display:flex;align-items:flex-start;gap:.7rem;margin-top:1rem;padding:.75rem 0;border-top:1px solid var(--border);font-size:.76rem}.managed-note strong{white-space:nowrap}.loading-line{color:var(--muted);font-family:var(--font-data);font-size:.72rem}

/* Feedback */
#toast{position:fixed;right:1.2rem;bottom:1.2rem;z-index:80;display:none;max-width:440px;padding:.78rem 1rem;background:var(--text);color:var(--bg);border:1px solid var(--text);border-radius:6px;font-size:.81rem;box-shadow:0 12px 32px rgba(0,0,0,.16)}#toast.bad{background:var(--bg);color:var(--text);box-shadow:0 0 0 2px var(--text)}
.error{display:grid;grid-template-columns:auto 1fr;gap:.6rem;margin:0 0 1.1rem;padding:.72rem .82rem;background:var(--card);color:var(--text);border:1px solid var(--text);font-size:.85rem}.error::before{content:"Error";font-family:var(--font-data);font-size:.65rem;font-weight:650;text-transform:uppercase}
.impact-dialog{width:min(calc(100% - 2rem),520px);padding:0;background:var(--card);color:var(--text);border:1px solid var(--border-strong);border-radius:10px;box-shadow:0 24px 72px rgba(0,0,0,.3)}.impact-dialog::backdrop{background:rgba(0,0,0,.58)}.impact-form{display:grid;gap:1rem;padding:1.25rem}.impact-form h2{margin:0;font-size:1.25rem}.impact-form p{margin:0;color:var(--muted);line-height:1.55}.impact-field{display:grid;gap:.35rem}.impact-field[hidden]{display:none}.impact-actions{display:flex;justify-content:flex-end;gap:.6rem}.impact-actions .danger{background:var(--text);border-color:var(--text);color:var(--bg)}

.device-card{padding:1rem 0;border-top:1px solid var(--border)}.device-card:first-child{border-top:0}.device-heading{display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap}.device-heading h3{margin:0;font-size:1rem}.device-heading p{margin:.25rem 0}.device-history{margin-top:.8rem}.device-history>summary{cursor:pointer;font-weight:600;padding:.35rem 0}.device-history table td{vertical-align:top}.device-history p{overflow-wrap:anywhere}

/* Administrative sign-in */
.login-body{background:var(--bg)}.identity-login{width:min(100% - 2rem,960px);min-height:100dvh;margin:auto;padding:1.25rem 0 4rem}.login-top{display:flex;align-items:center;justify-content:space-between;padding-bottom:1rem;border-bottom:1px solid var(--border)}.login-top .provider-lockup{gap:.6rem}.login-top .provider-name span{display:none}
.auth-card{width:min(100%,380px);margin:clamp(4rem,12vh,7rem) auto 0;padding:0;background:transparent}.auth-card h1{margin:0 0 .55rem;font-size:1.65rem;font-weight:600;line-height:1.2;letter-spacing:-.035em}.auth-card .sub{margin:0 0 1.75rem;color:var(--muted);font-size:.84rem}.auth-card form>button{width:100%;margin-top:1.25rem;min-height:42px}.cf-turnstile{margin:1.05rem 0 .15rem}.theme-text{min-width:38px;min-height:34px;padding:.25rem .55rem;background:transparent;color:var(--muted);border:1px solid var(--border);border-radius:6px;font-family:var(--font-data);font-size:.72rem}.theme-text:hover{background:var(--hover);color:var(--text)}

@media(max-width:1180px){.layout{grid-template-columns:1fr 1fr}.layout .props{grid-column:span 2}.reg-form{grid-template-columns:1fr 1fr}.reg-form .field-span2{grid-column:span 2}}
@media(max-width:900px){
  .console-masthead{height:60px;padding:0 1rem}.console-masthead .provider-name span,.masthead-edition>span{display:none}.mobile-nav-toggle{display:block}.console-frame{min-height:calc(100vh - 60px)}
  .sidebar{position:fixed;z-index:70;top:60px;bottom:0;left:0;height:auto;width:min(84vw,300px);transform:translateX(-105%);transition:transform .18s ease;background:var(--nav);box-shadow:8px 0 24px rgba(0,0,0,.18)}.sidebar.open{transform:none}
  .nav-scrim{position:fixed;z-index:60;inset:60px 0 0;display:block;background:rgba(0,0,0,.55);border:0;border-radius:0;padding:0}.view-wrap{padding:1.4rem 1rem 3rem}
  .identity-login{width:min(100% - 2rem,680px)}.auth-card{margin-top:4.5rem}
}
@media(max-width:720px){.identity-grid,.policy-grid{grid-template-columns:1fr}.config-row{grid-template-columns:1fr}.config-row dd{text-align:left}.policy-line{grid-template-columns:1fr}.policy-value{text-align:left}}
@media(max-width:620px){.stats{grid-template-columns:1fr 1fr}.stat:nth-child(even){border-right:0}.layout{grid-template-columns:1fr}.layout .props{grid-column:auto}.reg-form{grid-template-columns:1fr}.reg-form .field-span2{grid-column:auto}.view-head{align-items:flex-start}.view-head h1{font-size:1.5rem}.view-head select{width:100%}.preview-frame{height:590px}}
@media(max-width:340px){.identity-login{width:100%;padding-inline:.625rem}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
`;
exports.ADMIN_THEME_JS = `'use strict';
/* Light/dark theme bootstrap: explicit data-theme attribute resolved from
   the stored preference or the OS preference. Runs before paint on every
   console surface (login page included). */
(function () {
  var KEY = 'authmgr-theme';
  function stored() {
    try { return localStorage.getItem(KEY); } catch (e) { return null; }
  }
  function systemDark() {
    return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  }
  function resolved() {
    var pref = stored();
    if (pref === 'dark' || pref === 'light') return pref;
    return systemDark() ? 'dark' : 'light';
  }
  function apply() {
    document.documentElement.setAttribute('data-theme', resolved());
  }
  function set(pref) {
    try { localStorage.setItem(KEY, pref); } catch (e) { /* private mode */ }
    apply();
  }
  window.AuthMgrTheme = {
    apply: apply,
    set: set,
    get: resolved,
    toggle: function () { set(resolved() === 'dark' ? 'light' : 'dark'); }
  };
  apply();
  if (window.matchMedia) {
    var mq = window.matchMedia('(prefers-color-scheme: dark)');
    var listener = function () { var pref = stored(); if (pref !== 'dark' && pref !== 'light') apply(); };
    if (mq.addEventListener) mq.addEventListener('change', listener);
    else if (mq.addListener) mq.addListener(listener);
  }
  function bindLoginToggle() {
    var button = document.getElementById('btn-login-theme');
    if (!button) return;
    var label = function () {
      var mode = resolved();
      button.textContent = mode === 'dark' ? '☀' : '☾';
      button.setAttribute('aria-label', mode === 'dark' ? 'Use light theme' : 'Use dark theme');
      button.setAttribute('title', mode === 'dark' ? 'Use light theme' : 'Use dark theme');
      button.setAttribute('aria-pressed', mode === 'dark' ? 'true' : 'false');
    };
    button.addEventListener('click', function () { window.AuthMgrTheme.toggle(); label(); });
    label();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bindLoginToggle);
  else bindLoginToggle();
})();
`;
exports.ADMIN_EDITOR_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authentication Administration</title>
<link rel="stylesheet" href="/admin/app.css">
<script src="/admin/theme.js"></script>
</head>
<body>
<header class="console-masthead">
  <div class="masthead-lockup">
    <button id="btn-mobile-nav" class="mobile-nav-toggle" type="button" aria-label="Open navigation" aria-controls="console-sidebar" aria-expanded="false"><span></span></button>
    <div class="provider-name"><strong>Authentication</strong><span>IdP Admin</span></div>
  </div>
  <div class="masthead-edition"><span>Administration</span><button id="btn-theme" class="theme-text" type="button" aria-label="Use dark theme" title="Use dark theme">☾</button></div>
</header>
<div class="console-frame">
<aside id="console-sidebar" class="sidebar" inert>
  <nav class="side-nav" aria-label="Console sections">
<p class="sidebar-caption">Configuration</p>
<button id="btn-view-dashboard" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/></svg></span><span class="nav-label">Overview</span></button>
<button id="btn-view-identity" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><circle cx="3" cy="8" r="1.5"/><circle cx="13" cy="3" r="1.5"/><circle cx="13" cy="13" r="1.5"/><path d="M4.5 8h3M8 8l3.5-4M8 8l3.5 4"/></svg></span><span class="nav-label">Identity sources</span></button>
<button id="btn-view-policies" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><path d="M8 1.5 13 3v4.3c0 3.1-1.7 5.5-5 7.2-3.3-1.7-5-4.1-5-7.2V3l5-1.5Z"/><path d="m5.6 8 1.5 1.5 3.4-3.4"/></svg></span><span class="nav-label">Sign-in rules</span></button>
<p class="sidebar-caption">Directory & access</p>
<button id="btn-view-users" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><circle cx="6" cy="5" r="2.5"/><path d="M1.8 13c.4-2.3 1.8-3.5 4.2-3.5s3.8 1.2 4.2 3.5M10 4.2c1.7.2 2.5 1.1 2.5 2.5 0 1.2-.7 2-2 2.4M11.5 10c1.5.5 2.4 1.5 2.7 3"/></svg></span><span class="nav-label">Directory users</span></button>
<button id="btn-view-clients" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><rect x="2" y="2.5" width="12" height="11" rx="2"/><path d="M2 6h12M5 4.2h.1M7 4.2h.1"/></svg></span><span class="nav-label">Applications</span></button>
<button id="btn-view-sessions" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><circle cx="8" cy="8" r="5.5"/><path d="M5 8h2l1-2 1.5 4 1-2H12"/></svg></span><span class="nav-label">Sessions</span></button>
<p class="sidebar-caption">Experience</p>
<button id="btn-view-branding" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><circle cx="8" cy="8" r="2.4"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4"/></svg></span><span class="nav-label">Sign-in pages</span></button>
<p class="sidebar-caption">Evidence</p>
<button id="btn-view-devices" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><rect x="2" y="2" width="12" height="9" rx="1.5"/><path d="M5 14h6M8 11v3m-2-8 1.5 1.5L10 5"/></svg></span><span class="nav-label">Device activity</span></button>
<button id="btn-view-audit" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor"><path d="M3 3h10M3 8h10M3 13h10"/><circle cx="5" cy="3" r="1"/><circle cx="11" cy="8" r="1"/><circle cx="7" cy="13" r="1"/></svg></span><span class="nav-label">Audit</span></button>
  </nav>
  <div class="side-foot">
    <span id="whoami"></span>
    <div class="foot-actions">
      <a class="nav-btn" href="/account">Account security</a>
      <button id="btn-logout" class="nav-btn logout" type="button">Sign out</button>
    </div>
  </div>
</aside>
<button id="nav-scrim" class="nav-scrim" type="button" aria-label="Close navigation" hidden></button>
<main id="console-main" class="view-wrap">

<section id="view-dashboard" hidden>
  <div class="view-head"><h1 tabindex="-1">Overview</h1><span class="badge" id="dash-generated"></span></div>
  <p class="view-sub">Current sessions, sign-in outcomes, registered applications, and recent activity.</p>
  <div class="home-toolbar"><button id="btn-dash-refresh" type="button" class="secondary">Refresh metrics</button><button id="btn-dash-customize" type="button" class="secondary" disabled>Customize overview</button><button type="button" class="secondary" data-home-route="system">Diagnostics</button><button type="button" class="secondary" data-home-route="audit">View activity</button><button type="button" class="secondary" data-home-route="sessions">Sessions</button></div><div id="dash-widgets" class="stats"></div><section class="home-overview-signals" aria-labelledby="home-overview-health-title"><h2 id="home-overview-health-title">Service signals</h2><p class="notice">Connection probes show reachability. Open Diagnostics for evidence and limits.</p><div id="home-overview-health">Loading connection evidence…</div></section>
  <div id="dash-editor" hidden></div>
  <section class="panel" aria-label="Observability coverage"><h2>Evidence coverage</h2><div id="observability-summary" aria-live="polite">Loading evidence coverage…</div><button id="btn-observability-refresh" type="button" class="secondary">Refresh evidence</button></section>
</section>

<section id="view-devices" hidden>
  <div class="view-head"><h1 tabindex="-1">Device activity</h1><button id="devices-refresh" type="button" class="secondary">Refresh</button></div>
  <p class="view-sub">New browsers and unusual sign-ins. Signals help you investigate; they do not block sign-in or verify device ownership.</p>
  <section class="panel" aria-label="Device collection status"><div id="devices-summary" aria-live="polite">Loading device activity…</div></section>
  <form id="devices-filter" class="reg-form">
    <label class="field">Username (optional)<input id="devices-username" type="search" maxlength="104"></label>
    <label class="field">Activity<select id="devices-view"><option value="all">All devices</option><option value="new">New browsers</option><option value="review">Needs review</option></select></label>
    <label class="field">Time range<select id="devices-days"><option value="1">Last 24 hours</option><option value="7" selected>Last 7 days</option><option value="30">Last 30 days</option><option value="365">Last year</option></select></label>
    <button type="submit">Apply filters</button>
  </form>
  <section class="panel"><h2>Devices and browsers</h2><p class="notice">One entry per recognized browser and account, with sign-in history underneath. Counts and history follow the selected time range. Missing browser evidence stays separate. A first observation starts the baseline. Private browsing, cleared cookies, a new browser, cellular service or a VPN can change these signals. A score is a review hint, not evidence of compromise.</p><div id="devices-events" class="table-wrap" aria-live="polite"></div><button id="devices-more" class="secondary" type="button" hidden>Load more</button></section>
  <section class="panel"><h2>Repeated failed attempts</h2><p class="notice">Five or more failed sign-in attempts from one IP address in the last 15 minutes. Usernames are claimed by the requester and are not verified identities. Shared networks may include several people.</p><div id="devices-failures" aria-live="polite"></div><a href="#audit">Review full audit history</a></section>
</section>

<section id="view-identity" hidden>
  <div class="view-head"><h1 tabindex="-1">Identity sources</h1></div>
  <p class="view-sub">Effective credential sources for application and Auth Manager sign-in.</p>
  <p class="view-sub">Enabled application sign-in methods: <strong id="identity-enabled-providers" aria-busy="true"></strong></p>

  <div class="identity-grid">
    <section class="panel">
      <div class="provider-heading"><div><h2>Active Directory</h2><p>Available when enabled for this issuer</p></div></div>
      <dl class="config-list">
        <div class="config-row"><dt>Domain</dt><dd id="identity-domain" aria-busy="true"></dd></div>
        <div class="config-row"><dt>Directory endpoint</dt><dd id="identity-endpoint" aria-busy="true"></dd></div>
        <div class="config-row"><dt>User search base</dt><dd id="identity-search-base" aria-busy="true"></dd></div>
        <div class="config-row"><dt>Transport</dt><dd id="identity-transport" aria-busy="true"></dd></div>
        <div class="config-row"><dt>Certificate verification</dt><dd id="identity-certificate" aria-busy="true"></dd></div>
        <div class="config-row"><dt>Directory browsing</dt><dd id="identity-search-mode" aria-busy="true"></dd></div>
        <div class="config-row"><dt>Configuration owner</dt><dd>Deployment environment</dd></div>
      </dl>
    </section>
    <section class="panel">
      <div class="provider-heading"><div><h2>Auth Manager recovery</h2><p>Local access to this console only</p></div><span class="badge">No OIDC access</span></div>
      <dl class="config-list">
        <div class="config-row"><dt>Activation</dt><dd id="recovery-activation">Explicit Auth Manager sign-in only</dd></div>
        <div class="config-row"><dt>OIDC identities</dt><dd class="state-ok">Never issued</dd></div>
        <div class="config-row"><dt>Account management</dt><dd>Auth Manager</dd></div>
        <div class="config-row"><dt>Configured accounts</dt><dd id="recovery-account-count" aria-busy="true"></dd></div>
      </dl>
      <div class="managed-note"><strong>Credential boundary</strong><span>Recovery credentials open Auth Manager only. They are never checked during an application sign-in and never become OIDC tokens.</span></div>
    </section>
  </div>
</section>

<section id="view-policies" hidden>
  <div class="view-head"><h1 tabindex="-1">Sign-in rules</h1><span class="badge">Read only</span></div>
  <p class="view-sub">Rules enforced by the running service configuration.</p>
  <div class="policy-grid">
    <section class="panel">
      <div class="provider-heading"><div><h2>Authentication</h2><p>Controls before a session is created</p></div></div>
      <div id="authentication-policy" class="policy-stack" aria-busy="true"></div>
    </section>
    <section class="panel">
      <div class="provider-heading"><div><h2>Tokens and claims</h2><p>Trust passed to relying applications</p></div></div>
      <div id="federation-policy" class="policy-stack" aria-busy="true"></div>
    </section>
    <section class="panel">
      <div class="provider-heading"><div><h2>Administrative access</h2><p>Who can sign in to Auth Manager</p></div></div>
      <div id="admin-policy" class="policy-stack" aria-busy="true"></div>
    </section>
    <section class="panel">
      <div class="provider-heading"><div><h2>Policy ownership</h2><p>Where each type of rule changes</p></div></div>
      <dl class="config-list">
        <div class="config-row"><dt>Provider and safeguards</dt><dd>Deployment environment</dd></div>
        <div class="config-row"><dt>Application claims and sessions</dt><dd>Applications</dd></div>
        <div class="config-row"><dt>Sign-in presentation</dt><dd>Sign-in pages</dd></div>
        <div class="config-row"><dt>Recovery accounts</dt><dd>Recovery tooling</dd></div>
      </dl>
      <div class="managed-note"><strong>Current boundary</strong><span>This console shows effective provider policy but does not rewrite environment configuration. That prevents a UI change from silently changing the service trust boundary.</span></div>
    </section>
  </div>
</section>

<section id="view-sessions" hidden>
  <div class="view-head"><h1 tabindex="-1">Sessions</h1></div>
  <p class="view-sub">Active identity-provider sessions. End one session, one user's sessions, or every session for an application.</p>
  <section class="panel">
    <div id="sessions-stats" class="stats"></div>
    <p class="notice">Sign-in source and last observed activity are shown separately. Browser and device descriptions are reported by the client; they do not verify hardware or ownership.</p>
    <div class="filters">
      <label>User <input id="sess-filter-user" type="text"></label>
      <label>Application <input id="sess-filter-app" type="text"></label>
      <label>IP address <input id="sess-filter-ip" type="text"></label>
      <label>Browser or device <input id="sess-filter-device" type="text"></label>
      <select id="sess-filter-amr" aria-label="Filter authentication method"><option value="">All methods</option><option value="ad">Directory</option><option value="urn:home:amr:webauthn">Passkey</option><option value="mfa">MFA verified</option><option value="pwd_changed">Password changed</option><option value="pwd">Password</option></select>
      <button type="button" class="secondary mini" id="btn-sess-refresh">Refresh</button>
      <label><input type="checkbox" id="sess-autorefresh" checked> Auto-refresh (30s)</label>
    </div>
    <div id="sessions-list"></div>
  </section>
</section>

<section id="view-users" hidden>
  <div class="view-head"><h1 tabindex="-1">Directory users</h1></div>
  <p class="view-sub">Manage Active Directory accounts and review sign-in history.</p>
  <section class="panel">
    <div class="filters">
      <label>Name, username, or email <input id="user-query" type="text"></label>
      <button id="btn-user-search" class="secondary" type="button">Search</button>
      <button id="btn-user-create" type="button">Create account</button>
    </div>
    <div id="users-results"></div>
  </section>
  <section class="panel" id="user-detail" hidden></section>
  <section class="panel">
    <h2>Auth Manager recovery accounts</h2>
    <p class="notice">These accounts can open Auth Manager only. Active Directory administrators manage the roster; a recovery administrator can rotate only its own password.</p>
    <form id="recovery-form" class="reg-form">
      <div class="field"><label for="recovery-username">Username</label><input id="recovery-username" autocomplete="off" required></div>
      <div class="field field-span2"><label for="recovery-password">Initial password</label><input id="recovery-password" type="password" autocomplete="new-password" minlength="16" maxlength="256" required></div>
      <button id="btn-recovery-create" type="submit">Create recovery account</button>
    </form>
    <div id="recovery-accounts"></div>
  </section>
</section>

<section id="view-clients" hidden>
  <div class="view-head"><h1 tabindex="-1">Applications</h1></div>
  <p class="view-sub">Connect services to this issuer with OpenID Connect. New registrations work immediately; client secrets are shown once.</p>
  <section class="panel">
    <h2>Register application</h2>
    <form id="client-form" class="reg-form">
      <div class="field"><label for="client-name">Application name</label><input id="client-name" required></div>
      <div class="field field-span2"><label for="client-uris">Redirect URIs</label><textarea id="client-uris" rows="2" aria-describedby="client-uris-help" required></textarea><p id="client-uris-help" class="notice">Enter one exact URI per line.</p></div>
      <fieldset class="field field-span2 scope-field"><legend>Claims and access</legend><label><input type="checkbox" name="client-scope" value="openid" checked disabled> OpenID identifier <span>Required</span></label><label><input type="checkbox" name="client-scope" value="profile" checked> Profile <span>Name and username</span></label><label><input type="checkbox" name="client-scope" value="email" checked> Email <span>Directory email</span></label><label><input type="checkbox" name="client-scope" value="groups"> Groups <span>AD group names; enable only when needed</span></label><label><input type="checkbox" name="client-scope" value="amr"> Authentication method <span>AD session evidence</span></label><label><input type="checkbox" name="client-scope" value="offline_access"> Refresh session <span>For clients such as Headlamp</span></label></fieldset>
      <div class="field field-span2"><label for="client-post-logout">Post-logout redirect URIs (optional)</label><textarea id="client-post-logout" rows="2" aria-describedby="client-post-logout-help"></textarea><p id="client-post-logout-help" class="notice">Enter one exact URI per line.</p></div>
      <div class="field field-span2"><label for="client-backchannel">Back-channel logout URI (optional)</label><input id="client-backchannel"></div>
      <div class="field"><label for="client-ttl">Session lifetime</label><select id="client-ttl"><option value="">Default (7 days)</option><option value="3600">1 hour</option><option value="28800">8 hours</option><option value="43200">12 hours</option><option value="86400">1 day</option><option value="604800">7 days</option><option value="1209600">14 days</option></select></div>
      <button type="submit">Register application</button>
    </form>
  </section>
  <div id="clients-list"></div>
  <section class="panel">
    <h2>Application directory</h2>
    <p class="notice">Only published entries appear at the identity-provider root. OIDC registrations are never published automatically.</p>
    <form id="catalog-form" class="reg-form">
      <input id="catalog-id" type="hidden">
      <div class="field"><label for="catalog-name">Name</label><input id="catalog-name" required></div>
      <div class="field"><label for="catalog-slug">Slug</label><input id="catalog-slug" required></div>
      <div class="field field-span2"><label for="catalog-description">Description</label><input id="catalog-description" maxlength="240"></div>
      <div class="field field-span2"><label for="catalog-url">Launch URL</label><input id="catalog-url" type="url" required></div>
      <div class="field"><label for="catalog-kind">Type</label><select id="catalog-kind"><option value="oidc">${displayName} services</option><option value="external">Other service</option><option value="upcoming">Coming soon</option></select></div>
      <div class="field"><label for="catalog-client">OIDC application</label><select id="catalog-client"><option value="">None</option></select></div>
      <div class="field"><label for="catalog-visibility">Visibility</label><select id="catalog-visibility"><option value="hidden">Hidden draft</option><option value="public">Published</option></select></div>
      <div class="field"><label for="catalog-sort">Sort order</label><input id="catalog-sort" type="number" value="0"></div>
      <button type="submit">Save directory entry</button><button id="btn-catalog-cancel" class="secondary" type="button" hidden>Cancel edit</button>
    </form>
    <div id="catalog-list"></div>
  </section>
</section>

<section id="view-audit" hidden>
  <div class="view-head"><h1 tabindex="-1">Audit log</h1></div>
  <p class="view-sub">Search and export identity and security events.</p>
  <section class="panel">
    <div class="filters">
      <label>Search <input id="audit-query" type="text"></label>
      <label>User or subject <input id="audit-user" type="text"></label>
      <label>Action <input id="audit-action" type="text"></label>
      <label>IP address <input id="audit-ip" type="text"></label>
      <select id="audit-outcome" aria-label="Filter outcome"><option value="">All outcomes</option><option>success</option><option>failure</option><option>denied</option><option>pending</option><option>skipped</option></select>
      <select id="audit-risk" aria-label="Filter risk"><option value="">All risk</option><option>low</option><option>medium</option><option>high</option></select>
      <select id="audit-evidence" aria-label="Filter source evidence"><option value="">All source evidence</option><option value="missing">Missing IP or browser</option><option value="complete">IP and browser captured</option></select>
      <label>From <input id="audit-from" type="datetime-local"></label>
      <label>To <input id="audit-to" type="datetime-local"></label>
      <button id="btn-audit-refresh" class="secondary mini" type="button">Apply filters</button>
      <button id="btn-audit-csv" class="secondary mini" type="button">Export CSV</button>
      <button id="btn-audit-ndjson" class="secondary mini" type="button">Export NDJSON</button>
    </div>
    <div id="audit-list"></div>
    <button id="btn-audit-more" class="secondary" type="button" hidden>Load more</button>
  </section>
</section>

<div id="view-branding" hidden>
  <div class="view-head">
    <h1 tabindex="-1">Sign-in pages</h1>
    <select id="profile-select" aria-label="Application profile"></select>
    <select id="branding-template" aria-label="Sign-in page template"><option value="split">Split</option><option value="focused">Focused</option><option value="compact">Compact</option></select>
    <select id="preview-kind" aria-label="Preview state"><option value="login">Sign in</option><option value="change-password">Password change</option><option value="error">Error</option></select>
    <button id="btn-preview" class="secondary" type="button">Preview</button>
    <button id="btn-publish" type="button" disabled>Publish</button>
  </div>
  <p class="view-sub">Arrange and style the sign-in page users see for the selected application. Publish goes live within ~30 seconds.</p>
  <section class="panel">
    <h2>Copy for selected preview state</h2>
    <div class="reg-form">
      <div class="field field-span2"><label for="state-copy-heading">Heading</label><input id="state-copy-heading" type="text" maxlength="120"></div>
      <div class="field field-span2"><label for="state-copy-body">Supporting text</label><textarea id="state-copy-body" rows="2" maxlength="300"></textarea></div>
    </div>
    <p class="notice">Choose Sign in, Password change, or Error above, then edit that state's copy. Empty fields use the built-in text.</p>
  </section>
  <div class="layout">
    <section class="panel palette">
      <h2>Add content</h2>
      <div id="palette"></div>
      <h2 style="margin-top:1rem">Theme</h2>
      <div id="theme-controls"></div>
      <button id="btn-reset" class="secondary" disabled type="button" style="width:100%;margin-top:.75rem">Reset draft to default</button>
    </section>
    <section class="panel">
      <h2>Layout — drag rows to reorder</h2>
      <div id="canvas"></div>
      <p class="notice" id="form-warning" hidden>The layout needs exactly one Sign-in Form block.</p>
    </section>
    <section class="panel props">
      <h2 id="props-title">Properties</h2>
      <div id="props"><p class="notice">Select a block to edit it.</p></div>
    </section>
  </div>
  <section class="panel" style="margin-top:1rem">
    <h2>Live preview</h2>
    <iframe id="preview" class="preview-frame" title="Sign-in page preview"></iframe>
    <p class="notice">The preview uses the live sign-in renderer. Human verification is disabled in preview.</p>
  </section>
  <section class="panel">
    <h2>Published history</h2>
    <div id="branding-revisions"></div>
  </section>
</div>

</main>
</div>
<div id="toast" role="status" aria-live="polite" aria-atomic="true"></div>
<dialog id="impact-dialog" class="impact-dialog" aria-labelledby="impact-title" aria-describedby="impact-description">
  <form id="impact-form" class="impact-form" method="dialog">
    <h2 id="impact-title">Confirm action</h2>
    <p id="impact-description"></p>
    <label id="impact-field" class="impact-field" for="impact-value" hidden><span id="impact-label"></span><input id="impact-value"></label>
    <p id="impact-evidence" class="notice"></p>
    <div class="impact-actions"><button id="impact-cancel" class="secondary" type="button">Cancel</button><button id="impact-confirm" type="submit">Continue</button></div>
  </form>
</dialog>
<script src="/admin/app.js"></script>
</body>
</html>`;
exports.ADMIN_JS = `'use strict';
/* Shared helpers (top scope so every view IIFE can use them). */
var el = function (id) { return document.getElementById(id); };
var esc = function (value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
  });
};
var toastTimer = null;
var setStatus = function (text, bad) {
  var toast = el('toast');
  if (toast) {
    toast.textContent = text || '';
    toast.className = bad ? 'bad' : '';
    toast.setAttribute('role', bad ? 'alert' : 'status');
    toast.setAttribute('aria-live', bad ? 'assertive' : 'polite');
    toast.style.display = text ? 'block' : 'none';
    if (toastTimer) clearTimeout(toastTimer);
    if (text) {
      toastTimer = setTimeout(function () { toast.style.display = 'none'; }, bad ? 8000 : 4000);
    }
  }
};
var pendingRequests = 0;
var setBusy = function (busy) {
  var main = el('console-main');
  if (!main) return;
  main.setAttribute('aria-busy', busy ? 'true' : 'false');
};
var verifyAdminAction = function (id) {
  return new Promise(function (resolve, reject) {
    var dialog = document.createElement('dialog');
    var title = document.createElement('h2'); title.textContent = 'Verify this change';
    var text = document.createElement('p'); text.textContent = 'Use your existing passkey, authenticator, or phone approval. Your account stays signed in.';
    var button = document.createElement('button'); button.textContent = 'Verify my identity';
    var cancel = document.createElement('button'); cancel.textContent = 'Cancel';
    dialog.append(title, text, button, cancel); document.body.appendChild(dialog); dialog.showModal();
    title.id='verify-action-title';text.id='verify-action-description';dialog.setAttribute('aria-labelledby',title.id);dialog.setAttribute('aria-describedby',text.id);var previousFocus=document.activeElement;
    var popup; var timer; var closeTimer; var finished=false;
    var finish = function (error) {if(finished)return;finished=true;clearTimeout(timer);clearInterval(closeTimer);window.removeEventListener('message',message);dialog.remove();if(previousFocus&&previousFocus.isConnected)previousFocus.focus();if(error)reject(error);else resolve(id);};
    var message = function (event) {if(event.origin===window.location.origin && event.source===popup && event.data && event.data.type==='auth-action-verified' && event.data.id===id)finish();};
    window.addEventListener('message',message);
    timer=setTimeout(function(){finish(new Error('Verification expired. Submit the change again.'));},300000);
    cancel.onclick=function(){finish(new Error('Change cancelled.'));};
    dialog.addEventListener('cancel',function(){finish(new Error('Change cancelled.'));});
    button.onclick=function(){
      popup=window.open('about:blank','auth-action-verification','width=600,height=750');
      if(!popup){finish(new Error('Allow the verification window, then try again.'));return;}
      closeTimer=setInterval(function(){if(popup.closed)finish(new Error('Verification window closed. Your change was not submitted.'));},500);
      button.disabled=true;
      fetch('/admin/api/verify',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({intentId:id})}).then(function(response){
        if(!response.ok || !response.url.includes('/mfa/'))throw new Error('Verification could not start. Submit the change again.');
        popup.location.href=response.url;
      }).catch(function(error){popup.close();finish(error);});
    };
  });
};
var api = function (method, path, body, actionId) {
  // Keep an isolated request snapshot for the exact-action MFA retry. Callers
  // clear their password fields and payload immediately after starting it.
  body = body ? JSON.parse(JSON.stringify(body)) : undefined;
  pendingRequests += 1;
  setBusy(true);
  return fetch(path, {
    method: method,
    headers: Object.assign(body ? { 'Content-Type': 'application/json' } : {}, actionId ? { 'X-Auth-Action': actionId } : {}),
    credentials: 'same-origin',
    body: body ? JSON.stringify(body) : undefined
  }).then(function (response) {
    return response.json().catch(function () { return {}; }).then(function (data) {
      if(response.status===428 && data.intentId && !actionId){return verifyAdminAction(data.intentId).then(function(id){return api(method,path,body,id);});}
      if (!response.ok) {
        var message = data.error || data.detail || ('Request failed (' + response.status + ')');
        if (data.detail && data.error) message = data.error + ': ' + data.detail;
        if (data.issues && data.issues.length) message += ': ' + data.issues.join('; ');
        var failure = new Error(message); failure.status = response.status; if (response.status === 401) document.dispatchEvent(new CustomEvent('authmgr:expired')); throw failure;
      }
      return data;
    });
  }).finally(function () {
    if (body) ['adminPassword','password','newPassword','confirmPassword'].forEach(function (key) { if (key in body) body[key] = ''; });
    pendingRequests = Math.max(0, pendingRequests - 1);
    setBusy(pendingRequests > 0);
  });
};
var requestImpact = function (options) {
  return new Promise(function (resolve) {
    var dialog = el('impact-dialog');
    var form = el('impact-form');
    var cancel = el('impact-cancel');
    var confirm = el('impact-confirm');
    var field = el('impact-field');
    var input = el('impact-value');
    var previous = document.activeElement;
    var settled = false;
    el('impact-title').textContent = options.title || 'Confirm action';
    el('impact-description').textContent = options.description || '';
    el('impact-evidence').textContent = options.evidence || 'The audit trail records the acting administrator and outcome.';
    confirm.textContent = options.confirmLabel || 'Continue';
    confirm.className = options.destructive ? 'danger' : '';
    field.hidden = !options.inputLabel;
    el('impact-label').textContent = options.inputLabel || '';
    input.value = options.defaultValue || '';
    input.type = options.inputType === 'password' ? 'password' : 'text';
    input.autocomplete = options.inputType === 'password' ? 'new-password' : 'off';
    input.required = Boolean(options.inputRequired);
    var finish = function (result) {
      if (settled) return;
      settled = true;
      form.removeEventListener('submit', submit);
      cancel.removeEventListener('click', cancelClick);
      dialog.removeEventListener('cancel', cancelDialog);
      if (dialog.open) dialog.close();
      if (previous && previous.focus) previous.focus();
      resolve(result);
    };
    var submit = function (event) { event.preventDefault(); finish({ confirmed: true, value: input.value }); };
    var cancelClick = function () { finish({ confirmed: false, value: null }); };
    var cancelDialog = function (event) { event.preventDefault(); finish({ confirmed: false, value: null }); };
    form.addEventListener('submit', submit);
    cancel.addEventListener('click', cancelClick);
    dialog.addEventListener('cancel', cancelDialog);
    dialog.showModal();
    if (options.inputLabel) input.focus(); else cancel.focus();
  });
};
var timeAgo = function (iso) {
  if (!iso) return '-';
  var seconds = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return seconds + 's ago';
  if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
  if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
  return Math.floor(seconds / 86400) + 'd ago';
};
var timeAhead = function (iso) {
  if (!iso) return '-';
  var seconds = Math.floor((new Date(iso).getTime() - Date.now()) / 1000);
  if (seconds <= 0) return 'expired';
  if (seconds < 3600) return 'in ' + Math.floor(seconds / 60) + 'm';
  if (seconds < 86400) return 'in ' + Math.floor(seconds / 3600) + 'h';
  return 'in ' + Math.floor(seconds / 86400) + 'd';
};
var fmtWhen = function (iso) {
  if (!iso) return '-';
  try { return new Date(iso).toLocaleString(); } catch (e) { return String(iso); }
};

/* ---- Theme toggle -------------------------------------------------------- */
(function () {
  var button = el('btn-theme');
  if (!button) return;
  var label = function () {
    var mode = window.AuthMgrTheme ? window.AuthMgrTheme.get() : 'light';
    button.textContent = mode === 'dark' ? '☀' : '☾';
    button.setAttribute('aria-label', mode === 'dark' ? 'Use light theme' : 'Use dark theme');
    button.setAttribute('title', mode === 'dark' ? 'Use light theme' : 'Use dark theme');
    button.setAttribute('aria-pressed', mode === 'dark' ? 'true' : 'false');
  };
  button.addEventListener('click', function () {
    if (window.AuthMgrTheme) window.AuthMgrTheme.toggle();
    label();
  });
  label();
})();

/* Horizontal navigation is always available, including mobile. */
el('console-sidebar').inert=false;
/* ---- Sign out ------------------------------------------------------------ */
(function () {
  var button = el('btn-logout');
  if (!button) return;
  button.addEventListener('click', function () {
    button.disabled = true;
    fetch('/admin/logout', { method: 'POST', credentials: 'same-origin' })
      .then(function (response) { if (!response.ok) throw new Error('Sign out was not confirmed'); window.location.href = '/admin'; })
      .catch(function () { button.disabled = false; button.textContent = 'Retry sign out'; button.title = 'Session termination failed. Please retry.'; });
  });
})();

/* ---- View switching ------------------------------------------------------ */
(function () {
  var views = {
    history:{section:'view-history',button:'btn-view-history',event:'authmgr:show-history'},
    alerts:{section:'view-alerts',button:'btn-view-alerts',event:'authmgr:show-alerts'},
    settings:{section:'view-settings',button:'btn-view-settings',event:'authmgr:show-settings'},
    directory:{section:'view-directory',button:'btn-view-directory',event:'authmgr:show-directory'},
    recovery:{section:'view-recovery',button:'btn-view-recovery',event:'authmgr:show-recovery'},
    dashboard: { section: 'view-dashboard', button: 'btn-view-dashboard', event: 'authmgr:show-dashboard' },
    identity: { section: 'view-identity', button: 'btn-view-identity', event: 'authmgr:show-identity' },
    policies: { section: 'view-policies', button: 'btn-view-policies', event: 'authmgr:show-policies' },
    sessions: { section: 'view-sessions', button: 'btn-view-sessions', event: 'authmgr:show-sessions' },
    users: { section: 'view-users', button: 'btn-view-users', event: 'authmgr:show-users' },
    clients: { section: 'view-clients', button: 'btn-view-clients', event: 'authmgr:show-clients' },
    branding: { section: 'view-branding', button: 'btn-view-branding', event: 'authmgr:show-branding' },
    devices: { section: 'view-devices', button: 'btn-view-devices', event: 'authmgr:show-devices' },
    audit: { section: 'view-audit', button: 'btn-view-audit', event: 'authmgr:show-audit' }
  };
  var current = null;
  function viewFromLocation() {
    var name = window.location.hash.replace(/^#/, '');
    return views[name] ? name : 'dashboard';
  }
  function writeLocation(name) {
    var hash = '#' + name;
    if (window.location.hash !== hash) window.history.pushState(null, '', hash);
  }
  function show(name, moveFocus, updateLocation) {
    if (!views[name]) name = 'dashboard';
    if (current === name) {
      if (updateLocation) writeLocation(name);
      document.dispatchEvent(new CustomEvent(views[name].event));
      return;
    }
    current = name;
    Object.keys(views).forEach(function (key) {
      var active = key === name;
      var section = el(views[key].section);
      var button = el(views[key].button);
      section.hidden = !active;
      button.classList.toggle('active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    if (window.AuthMgrNavClose) window.AuthMgrNavClose();
    if (moveFocus) {
      var heading = el(views[name].section).querySelector('h1');
      if (heading) heading.focus();
    }
    if (updateLocation) writeLocation(name);
    document.dispatchEvent(new CustomEvent(views[name].event));
    document.dispatchEvent(new CustomEvent('authmgr:view-change', { detail: { name: name } }));
  }
  Object.keys(views).forEach(function (key) {
    el(views[key].button).addEventListener('click', function () { show(key, true, true); });
  });
  window.addEventListener('hashchange', function () { show(viewFromLocation(), true, false); });
  window.addEventListener('popstate', function () { show(viewFromLocation(), true, false); });
  setTimeout(function () { show(viewFromLocation(), false, false); }, 0);
})();

/* ---- Dashboard ------------------------------------------------------------ */
(function () {
  var REGISTRY = {
    active_sessions: 'Active sessions',
    distinct_users: 'Users signed in',
    signins_24h: 'Sign-ins (24h)',
    failed_signins_24h: 'Failed sign-ins (24h)',
    high_risk_signins_24h: 'Sign-ins to review (24h)',
    registered_apps: 'Applications',
    recent_activity: 'Recent activity'
  };
  var DEFAULT_LAYOUT = ['high_risk_signins_24h', 'failed_signins_24h', 'active_sessions', 'distinct_users', 'signins_24h', 'recent_activity', 'registered_apps'];
  var layout = DEFAULT_LAYOUT.slice();
  var data = null;
  var dashboardState = 'loading';
  var customizing = false;
  var draft = [];

  function countText(value) { return typeof value === 'number' ? String(value) : 'Unavailable'; }
  function widgetBody(key) {
    var wrap = document.createElement('div');
    if (!data || !data.widgets) return wrap;
    var w = data.widgets;
    if (key === 'active_sessions') {
      addStat(wrap, countText(w.active_sessions.count), 'Active sessions', 'Application sessions; Admin and Account are separate');
    } else if (key === 'distinct_users') {
      addStat(wrap, countText(w.distinct_users.count), 'Users signed in', 'Accounts in application sessions');
    } else if (key === 'signins_24h') {
      var counts = w.signins_24h.bySurface;
      addStat(wrap, countText(w.signins_24h.success), 'Completed sign-ins (24h)', counts ? 'Applications ' + countText(counts.application) + ' · Admin ' + countText(counts.admin) + ' · Account ' + countText(counts.account) : 'Unavailable');
    } else if (key === 'high_risk_signins_24h') {
      addStat(wrap, countText(w.high_risk_signins_24h.count), 'Sign-ins to review (24h)', 'Observational browser signals; review in Activity');
    } else if (key === 'failed_signins_24h') {
      addStat(wrap, countText(w.failed_signins_24h.count), 'Failed sign-ins (24h)', 'Application, Admin, Account and passkey attempts');
    } else if (key === 'registered_apps') {
      addStat(wrap, countText(w.registered_apps.enabled), 'Applications', countText(w.registered_apps.total) + ' registered total');
    } else if (key === 'recent_activity') {
      var title = document.createElement('div');
      title.className = 'lbl';
      title.style.textTransform = 'uppercase';
      title.textContent = 'Recent activity';
      wrap.appendChild(title);
      var list = document.createElement('div');
      (w.recent_activity || []).slice(0, 5).forEach(function (row) {
        var line = document.createElement('div');
        line.className = 'cell-muted';
        line.style.marginTop = '.3rem';
        line.textContent = row.action + ' - ' + row.username + (row.outcome ? ' (' + row.outcome + ')' : '') + ', ' + timeAgo(row.createdAt);
        list.appendChild(line);
      });
      if (!(w.recent_activity || []).length) {
        var empty = document.createElement('div');
        empty.className = 'cell-muted';
        empty.textContent = w.recent_activity === null ? 'Recent activity is unavailable.' : 'No events recorded.';
        list.appendChild(empty);
      }
      wrap.appendChild(list);
    }
    return wrap;
  }
  function addStat(host, num, label, foot) {
    var numEl = document.createElement('div');
    numEl.className = 'num';
    numEl.textContent = num;
    var lbl = document.createElement('div');
    lbl.className = 'lbl';
    lbl.textContent = label;
    host.appendChild(numEl);
    host.appendChild(lbl);
    if (foot) {
      var footEl = document.createElement('div');
      footEl.className = 'foot';
      footEl.textContent = foot;
      host.appendChild(footEl);
    }
  }

  function renderWidgets() {
    var host = el('dash-widgets');
    host.className = customizing ? 'stats' + ' widget-list' : 'stats';
    host.textContent = '';
    if (!data || !data.widgets) {
      var notice = document.createElement('div');
      notice.className = 'panel dashboard-state';
      var message = document.createElement('p');
      message.className = 'notice';
      message.textContent = dashboardState === 'loading'
        ? 'Loading operational data…'
        : 'Operational data is unavailable. Counts are not shown.';
      notice.appendChild(message);
      if (dashboardState === 'unavailable') {
        var retry = document.createElement('button');
        retry.type = 'button'; retry.className = 'secondary mini'; retry.textContent = 'Retry';
        retry.addEventListener('click', loadDashboard);
        notice.appendChild(retry);
      }
      host.appendChild(notice);
      var unavailableGenerated = el('dash-generated');
      if (unavailableGenerated) unavailableGenerated.textContent = '';
      return;
    }
    var source = customizing ? draft : layout;
    source.forEach(function (key) {
      var card = document.createElement('div');
      card.className = 'stat';card.dataset.dashboardWidget=key;card.setAttribute('role','group');card.setAttribute('aria-label',REGISTRY[key]);
      card.appendChild(widgetBody(key));
      host.appendChild(card);
    });
    var generated = el('dash-generated');
    if (generated) { generated.textContent = data && data.generatedAt ? 'Observed ' + new Date(data.generatedAt).toLocaleString() : ''; generated.dataset.observedAt = data && data.generatedAt || ''; }
  }

  function renderEditor() {
    var host = el('dash-editor');
    host.textContent = '';
    if (!customizing) { host.hidden = true; return; }
    host.hidden = false;
    var intro=document.createElement('p');intro.className='home-editor-intro';intro.textContent='Choose what appears and change its order. Save applies this layout to your account only.';host.appendChild(intro);
    draft.forEach(function (key, index) {
      var row = document.createElement('div');
      row.className = 'block-row';row.dataset.dashboardWidget=key;row.tabIndex=-1;row.setAttribute('role','group');row.setAttribute('aria-label',REGISTRY[key]);
      var label = document.createElement('div');
      label.className = 'label';
      label.textContent = REGISTRY[key] || key;
      row.appendChild(label);
      var up = document.createElement('button');
      up.type = 'button'; up.className = 'secondary mini'; up.textContent = 'Up';
      up.disabled = index === 0;up.setAttribute('aria-label','Move '+REGISTRY[key]+' up');
      up.addEventListener('click', function () { draft.splice(index - 1, 0, draft.splice(index, 1)[0]); renderEditor();focusDashboardRow(key); });
      var down = document.createElement('button');
      down.type = 'button'; down.className = 'secondary mini'; down.textContent = 'Down';
      down.disabled = index === draft.length - 1;down.setAttribute('aria-label','Move '+REGISTRY[key]+' down');
      down.addEventListener('click', function () { draft.splice(index + 1, 0, draft.splice(index, 1)[0]); renderEditor();focusDashboardRow(key); });
      var remove = document.createElement('button');
      remove.type = 'button'; remove.className = 'secondary mini'; remove.textContent = 'Hide';remove.setAttribute('aria-label','Hide '+REGISTRY[key]);
      remove.disabled = draft.length <= 1;
      remove.addEventListener('click', function () { draft.splice(index, 1); renderEditor();focusDashboardRow(draft[Math.min(index,draft.length-1)]); });
      row.appendChild(up); row.appendChild(down); row.appendChild(remove);
      host.appendChild(row);
    });
    Object.keys(REGISTRY).forEach(function (key) {
      if (draft.indexOf(key) >= 0) return;
      var row = document.createElement('div');
      row.className = 'block-row';
      var label = document.createElement('div');
      label.className = 'label';
      label.textContent = '+ ' + (REGISTRY[key] || key);
      row.appendChild(label);
      var add = document.createElement('button');
      add.type = 'button'; add.className = 'secondary mini'; add.textContent = 'Show';add.setAttribute('aria-label','Show '+REGISTRY[key]);
      add.addEventListener('click', function () { draft.push(key); renderEditor();focusDashboardRow(key); });
      row.appendChild(add);
      host.appendChild(row);
    });
    var actions = document.createElement('div');
    actions.className = 'filters';
    actions.style.marginTop = '.6rem';
    var save = document.createElement('button');
    save.type = 'button'; save.textContent = 'Save layout';save.dataset.dashboardSave='1';
    save.addEventListener('click',persistDashboardLayout);
    var reset=document.createElement('button');reset.type='button';reset.className='secondary';reset.textContent='Reset draft';reset.addEventListener('click',function(){draft=DEFAULT_LAYOUT.slice();renderEditor();focusDashboardRow(draft[0]);});
    var cancel = document.createElement('button');
    cancel.type = 'button'; cancel.className = 'secondary';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', function () { customizing = false;draft=[];renderWidgets();renderEditor();dashboardControls();if(el('dash-editor').closest('#home-task-dialog[open]'))window.HomeAdmin.closeTask(); });
    actions.appendChild(cancel);actions.appendChild(reset);actions.appendChild(save);
    host.appendChild(actions);
  }

  // Overview preferences use the existing per-admin API, separate from policies.
  var dashboardPending = null, dashboardSaving = false;
  function dashboardLayout(value) {
    if (!Array.isArray(value) || !value.length || value.length > Object.keys(REGISTRY).length) return null;
    if (new Set(value).size !== value.length || value.some(function(key){return !Object.prototype.hasOwnProperty.call(REGISTRY,key);})) return null;
    return value.slice();
  }
  function dashboardControls() {
    el('btn-dash-customize').disabled = dashboardState !== 'ready' || !!dashboardPending || dashboardSaving;
    el('btn-dash-refresh').disabled = !!dashboardPending || dashboardSaving || customizing;
  }
  function dashboardEditorError(message) {
    var host=el('dash-editor'),status=el('home-task-status');
    if (host.closest('#home-task-dialog[open]') && status) {
      status.textContent=message;status.hidden=false;status.setAttribute('role','alert');
    } else setStatus(message,true);
  }
  function focusDashboardRow(key) {
    var rows=el('dash-editor').querySelectorAll('[data-dashboard-widget]');
    Array.from(rows).find(function(row){return row.dataset.dashboardWidget===key;})?.focus();
  }
  function persistDashboardLayout() {
    if (dashboardSaving || !customizing || dashboardState !== 'ready') return Promise.resolve(false);
    var submitted=dashboardLayout(draft);
    if (!submitted) {dashboardEditorError('Choose at least one metric or activity view.');return Promise.resolve(false);}
    dashboardSaving=true;dashboardControls();
    var host=el('dash-editor');host.setAttribute('aria-busy','true');
    host.querySelectorAll('button').forEach(function(button){button.disabled=true;});
    return api('PUT','/admin/api/dashboard/layout',{widgets:submitted}).then(function(payload){
      var saved=dashboardLayout(payload.widgets);
      if (!saved || JSON.stringify(saved)!==JSON.stringify(submitted)) throw new Error('The saved layout could not be confirmed. Refresh Overview to check it.');
      layout=saved;draft=[];customizing=false;dashboardSaving=false;dashboardControls();renderWidgets();renderEditor();
      if (host.closest('#home-task-dialog[open]')) window.HomeAdmin.closeTask();
      setStatus('Overview layout saved for your account.');return true;
    }).catch(function(error){
      dashboardSaving=false;
      if (customizing) {renderEditor();host.querySelector('[data-dashboard-save]')?.focus();}
      dashboardEditorError(error.message||'The layout could not be saved. Your draft is still available.');return false;
    }).finally(function(){dashboardSaving=false;host.removeAttribute('aria-busy');dashboardControls();});
  }
  function loadDashboard() {
    // The existing periodic refresh must never replace an open layout draft.
    if (customizing || dashboardSaving) return Promise.resolve();
    if (dashboardPending) return dashboardPending;
    dashboardState='loading';data=null;renderWidgets();
    dashboardPending=api('GET','/admin/api/dashboard').then(function(payload){
      var saved=payload.layout===undefined?DEFAULT_LAYOUT.slice():dashboardLayout(payload.layout);
      if (!saved || !payload.data || !payload.data.widgets) throw new Error('Overview data or its saved layout is unavailable.');
      data=payload.data;layout=saved;dashboardState='ready';renderWidgets();renderEditor();
    }).catch(function(error){data=null;dashboardState='unavailable';renderWidgets();setStatus(error.message,true);})
      .finally(function(){dashboardPending=null;dashboardControls();});
    dashboardControls();return dashboardPending;
  }
  el('btn-dash-refresh').addEventListener('click',loadDashboard);
  el('btn-dash-customize').addEventListener('click',function(){
    if (dashboardState!=='ready' || dashboardSaving || dashboardPending) return;
    draft=layout.slice();customizing=true;renderEditor();dashboardControls();
    window.HomeAdmin.openTask(el('dash-editor'),'Customize overview','dashboard-layout');
  });
  document.addEventListener('home:task-close',function(){
    if (!customizing || el('dash-editor').closest('#home-task-dialog[open]')) return;
    customizing=false;draft=[];renderEditor();dashboardControls();
  });

  document.addEventListener('authmgr:show-dashboard', loadDashboard);
})();

/* ---- Identity sources and effective sign-in policy ----------------------- */
(function () {
  var configuration = null;
  var loading = null;

  function text(id, value) {
    var node = el(id);
    if (node) {
      node.textContent = String(value == null ? '' : value);
      node.removeAttribute('aria-busy');
    }
  }

  function duration(ms) {
    var minutes = Math.round(Number(ms || 0) / 60000);
    if (minutes < 60) return minutes + ' min';
    var hours = Math.round(minutes / 60);
    return hours + ' hr';
  }

  function policyLine(title, detail, value, state) {
    var row = document.createElement('div');
    row.className = 'policy-line' + (state ? ' ' + state : '');
    var body = document.createElement('div');
    var heading = document.createElement('strong');
    heading.textContent = title;
    var description = document.createElement('span');
    description.textContent = detail;
    body.appendChild(heading);
    body.appendChild(description);
    var evidence = document.createElement('div');
    evidence.className = 'policy-value';
    evidence.textContent = value;
    row.appendChild(body);
    row.appendChild(evidence);
    return row;
  }

  function renderIdentity(data) {
    var source = data.source;
    text('identity-enabled-providers', (data.enabledProviders || []).join(', ') || 'none');
    text('identity-domain', source.domain);
    text('identity-endpoint', source.endpoint);
    text('identity-search-base', source.searchBase);
    text('identity-transport', source.transport);
    text('identity-certificate', source.certificateVerification);
    text('identity-search-mode', source.directorySearch);
    text('recovery-activation', data.recovery.activation);
    text('recovery-account-count', data.recovery.accountCount == null ? 'Unavailable' : data.recovery.accountCount);

    var transport = el('identity-transport');
    var certificate = el('identity-certificate');
    if (transport) transport.className = source.transport === 'LDAPS' ? 'state-ok' : 'state-bad';
    if (certificate) certificate.className = source.certificateVerification === 'required' ? 'state-ok' : source.certificateVerification === 'disabled' ? 'state-warn' : 'state-bad';
  }

  function renderPolicies(data) {
    var safeguards = data.safeguards;
    var federation = data.federation;
    var admin = data.administration;
    var authHost = el('authentication-policy');
    var federationHost = el('federation-policy');
    var adminHost = el('admin-policy');
    authHost.textContent = '';
    federationHost.textContent = '';
    adminHost.textContent = '';
    authHost.removeAttribute('aria-busy');
    federationHost.removeAttribute('aria-busy');
    adminHost.removeAttribute('aria-busy');

    authHost.appendChild(policyLine('Human verification', safeguards.turnstile === 'required' ? 'Required before password credentials are evaluated.' : 'Human-verification challenge is disabled in the running configuration.', safeguards.turnstile === 'required' ? 'Turnstile' : 'disabled', ''));
    authHost.appendChild(policyLine('IP attempt limit', 'Fixed window across sign-in attempts.', safeguards.ipRateLimit.attempts + ' / ' + duration(safeguards.ipRateLimit.windowMs), ''));
    authHost.appendChild(policyLine('Account lockout', 'Per-username limiter alongside the IP control.', safeguards.accountLockout.attempts + ' / ' + duration(safeguards.accountLockout.windowMs), ''));
    authHost.appendChild(policyLine('Proxy address trust', 'Forwarded addresses are accepted only behind the trusted proxy.', safeguards.trustedProxyHeaders ? 'enabled' : 'disabled', safeguards.trustedProxyHeaders ? '' : 'warn'));
    authHost.appendChild(policyLine('Device evidence', 'Observational only; it never authorizes or blocks a session.', safeguards.deviceEvidence, safeguards.deviceEvidence === 'shadow' ? '' : 'warn'));

    federationHost.appendChild(policyLine('Authentication flow', federation.pkceExceptions && federation.pkceExceptions.length ? 'PKCE compatibility exceptions: ' + federation.pkceExceptions.join(' · ') : 'PKCE is required by the running provider configuration.', federation.flow, ''));
    federationHost.appendChild(policyLine('ID token signing', 'The provider signs identity tokens with its RSA key.', federation.signingAlgorithm, ''));
    federationHost.appendChild(policyLine('Default session', 'Applications can set a bounded session override.', duration(federation.defaultSessionTtlSeconds * 1000), ''));
    federationHost.appendChild(policyLine('Available scopes', 'Each application receives only scopes enabled on its registration.', federation.allowedScopes.join(' · '), ''));
    federationHost.appendChild(policyLine('Authorization data', 'Configured scopes and group mappings determine the claims; relying applications enforce their permissions.', 'per application registration', ''));
    federationHost.appendChild(policyLine('Coordinated sign-out', 'Session termination pushes signed logout tokens to registered apps.', federation.backChannelLogout ? 'enabled' : 'disabled', federation.backChannelLogout ? '' : 'warn'));

    adminHost.appendChild(policyLine('Named operators', 'Explicit Active Directory usernames allowed to attempt console sign-in.', String(admin.namedOperators), admin.namedOperators ? '' : 'warn'));
    adminHost.appendChild(policyLine('Allowed groups', 'Configured Active Directory groups that grant console access.', String(admin.allowedGroups), admin.allowedGroups ? '' : 'warn'));
    adminHost.appendChild(policyLine('Live directory verification', 'Current account state and allowed-group membership are rechecked before each protected request.', admin.directoryVerification, ''));
    adminHost.appendChild(policyLine('Local recovery', 'Auth Manager recovery accounts never become OIDC identities.', admin.localRecoveryEnabled ? 'enabled' : 'disabled', admin.localRecoveryEnabled ? '' : 'warn'));
    adminHost.appendChild(policyLine('Recovery session verification', 'Rotation or disablement invalidates every matching console session.', admin.localRecoveryVerification, ''));
  }

  function loadConfiguration() {
    if (loading) return loading;
    loading = api('GET', '/admin/api/identity-configuration')
      .then(function (data) {
        configuration = data;
        renderIdentity(data);
        renderPolicies(data);
        return data;
      })
      .catch(function (error) {
        ['identity-domain', 'identity-endpoint', 'identity-search-base', 'identity-transport',
          'identity-certificate', 'identity-search-mode', 'recovery-account-count'].forEach(function (id) {
          text(id, 'Unavailable');
        });
        ['authentication-policy', 'federation-policy', 'admin-policy'].forEach(function (id) {
          var host = el(id);
          if (!host) return;
          host.removeAttribute('aria-busy');
          host.textContent = 'Configuration unavailable.';
        });
        setStatus(error.message, true);
        throw error;
      })
      .finally(function () { loading = null; });
    return loading;
  }

  document.addEventListener('authmgr:show-identity', function () { loadConfiguration().catch(function () {}); });
  document.addEventListener('authmgr:show-policies', function () { loadConfiguration().catch(function () {}); });
})();

/* ---- Live sign-ins (session control plane, ADR-0014) --------------------- */
(function () {
  var cache = [];
  var aggregates = null;
  var timer = null;

  function deviceLabel(context) {
    if (!context) return '-';
    var known = context.deviceCookieId ? context.deviceCookieId.slice(0, 8) : '';
    var hash = context.deviceId ? String(context.deviceId).slice(0, 10) : '';
    if (known && hash) return known + '-' + hash;
    return known || hash || '-';
  }

  function browserEvidence(context) {
    var ua = String((context && context.userAgent) || '');
    if (!ua) return {label:'Not captured'};
    var browser = /Edg(?:A|iOS)?\\//.test(ua) ? 'Edge' : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : 'Unidentified client';
    var os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS / iPadOS' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Unidentified OS';
    var kind = /iPad|Tablet/.test(ua) ? 'Tablet' : /Mobile|iPhone/.test(ua) ? 'Phone' : /Windows|Macintosh|X11/.test(ua) ? 'Computer' : 'Unidentified client';
    return { browser: browser, os: os, kind: kind, label: browser + ' · ' + os + ' · ' + kind };
  }

  function matchesFilters(session) {
    var user = (el('sess-filter-user').value || '').trim().toLowerCase();
    var app = (el('sess-filter-app').value || '').trim().toLowerCase();
    var ip = (el('sess-filter-ip').value || '').trim().toLowerCase();
    var device = (el('sess-filter-device').value || '').trim().toLowerCase();
    var amr = el('sess-filter-amr').value;
    if (user && String((session.username || '')+' '+(session.accountId || '')).toLowerCase().indexOf(user) < 0) return false;
    if (app) {
      var joined = (session.clients || []).join(' ').toLowerCase() +
        ' ' + String((session.context && session.context.clientId) || '').toLowerCase();
      if (joined.indexOf(app) < 0) return false;
    }
    if (ip && String((session.context && session.context.ip) || (session.lastSeen && session.lastSeen.ip) || '').toLowerCase().indexOf(ip) < 0) return false;
    if (device && browserEvidence(session.lastSeen || session.context).label.toLowerCase().indexOf(device) < 0) return false;
    if (amr && (session.amr || []).indexOf(amr) < 0) return false;
    return true;
  }

  function destroy(scope, target, confirmText) {
    requestImpact({ title: 'End active sign-in sessions', description: confirmText, confirmLabel: 'End sessions', destructive: true, evidence: 'This revokes provider sessions and attempts relying-party logout delivery. Failed logout pushes remain visible as evidence.' }).then(function (decision) {
      if (!decision.confirmed) return;
      return api('POST', '/admin/api/sessions/destroy', { scope: scope, target: target })
      .then(function (result) {
        var message = 'Ended ' + result.destroyed + ' session(s).';
        if (result.failed) {
          message += ' ' + result.failed + ' FAILED - they are still alive.';
        }
        if (result.pushed) {
          message += ' App logout pushes: ' + result.pushed.delivered + ' delivered';
          if (result.pushed.failed) {
            message += ', ' + result.pushed.failed + ' NOT delivered';
          }
          message += '.';
        }
        setStatus(message, Boolean(result.failed || (result.pushed && result.pushed.failed)));
        return loadSessions();
      })
        .catch(function (error) { setStatus(error.message, true); });
    });
  }

  function renderStats() {
    var host = el('sessions-stats');
    host.textContent = '';
    var cards = [
      [aggregates ? aggregates.totalSessions : 0, 'Active sessions'],
      [aggregates ? aggregates.distinctUsers : 0, 'Users signed in'],
      [aggregates ? aggregates.distinctDevices : 0, 'Observed browser references']
    ];
    cards.forEach(function (entry) {
      var box = document.createElement('div');
      box.className = 'stat';
      var num = document.createElement('div');
      num.className = 'num';
      num.textContent = String(entry[0]);
      var lbl = document.createElement('div');
      lbl.className = 'lbl';
      lbl.textContent = entry[1];
      box.appendChild(num);
      box.appendChild(lbl);
      host.appendChild(box);
    });

    var perClient = (aggregates && aggregates.perClient) || [];
    var stale = document.querySelector('#view-sessions div[data-per-client]');
    if (stale) stale.remove();
    if (perClient.length) {
      var wrap = document.createElement('div');
      wrap.setAttribute('data-per-client', 'true');
      wrap.style.margin = '0 0 .75rem';
      perClient.forEach(function (entry) {
        var chip = document.createElement('span');
        chip.className = 'chip';
        chip.setAttribute('data-client', entry.clientId);
        var name = document.createElement('span');
        name.textContent = entry.clientId + ' ';
        var count = document.createElement('b');
        count.textContent = String(entry.sessions);
        chip.appendChild(name);
        chip.appendChild(count);
        var kill = document.createElement('button');
        kill.type = 'button';
        kill.className = 'secondary mini';
        kill.textContent = 'End all';
        kill.setAttribute('aria-label', 'End all sessions for ' + entry.clientId);
        kill.addEventListener('click', function () {
          destroy('client', entry.clientId,
            'Sign out EVERYONE using ' + entry.clientId + ' right now?');
        });
        chip.appendChild(kill);
        wrap.appendChild(chip);
      });
      host.after(wrap);
    }
  }

  function renderTable() {
    var host = el('sessions-list');
    host.textContent = '';
    var rows = cache.filter(matchesFilters)
      .sort(function (a, b) {
        return new Date(b.loginAt || 0) - new Date(a.loginAt || 0);
      });
    if (!rows.length) {
      var emptyP = document.createElement('p');
      emptyP.className = 'notice';
      emptyP.textContent = 'No active sign-ins match.';
      host.appendChild(emptyP);
      return;
    }

    var table = document.createElement('table');
    table.className = 'data-table';
    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['User', 'Applications', 'Signed in', 'Expires', 'Source / last seen', 'Browser / device', ''].forEach(function (titleText) {
      var th = document.createElement('th');
      th.scope = 'col';
      th.textContent = titleText;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = document.createElement('tbody');
    rows.forEach(function (session) {
      var tr = document.createElement('tr');

      var user = document.createElement('td');
      var userName = document.createElement('div');
      userName.style.fontWeight = '600';
      userName.textContent = session.username || session.accountId || '(anonymous)';
      if (session.username && session.username !== session.accountId) userName.title = 'Account: ' + session.accountId;
      var method = document.createElement('div');
      method.className = 'cell-muted';
      method.textContent = (session.amr || []).join('+') || '-';
      user.appendChild(userName);
      user.appendChild(method);

      var apps = document.createElement('td');
      (session.clients || []).forEach(function (clientId) {
        var chip = document.createElement('span');
        chip.className = 'chip';
        chip.textContent = clientId;
        apps.appendChild(chip);
      });
      if (!(session.clients || []).length) apps.textContent = '-';

      var signedIn = document.createElement('td');
      signedIn.textContent = timeAgo(session.loginAt);
      signedIn.title = session.loginAt || '';

      var expires = document.createElement('td');
      expires.textContent = timeAhead(session.expiresAt);

      var ipCell = document.createElement('td');
      ipCell.className = 'mono';
      ipCell.textContent = 'Sign-in: ' + ((session.context && session.context.ip) || 'Not captured');
      if (session.lastSeen) {var seen=document.createElement('div');seen.className='cell-muted';seen.textContent='Last seen: '+(session.lastSeen.ip || 'Not captured')+' · '+fmtWhen(new Date(session.lastSeen.ts * 1000).toISOString());ipCell.appendChild(seen);}

      var device = document.createElement('td');
      device.className = 'cell-muted';
      var displayContext = session.lastSeen || session.context;
      var ua = (displayContext && displayContext.userAgent) || '';
      var evidence = session.agent || browserEvidence(displayContext);
      var deviceName = document.createElement('div'); deviceName.textContent = evidence.label; device.appendChild(deviceName);
      var deviceId = document.createElement('div'); deviceId.className = 'mono'; deviceId.textContent = displayContext && displayContext.deviceCookieId ? 'Browser reference ' + deviceLabel(displayContext) : 'Browser reference not captured'; device.appendChild(deviceId);
      var provenance=document.createElement('div');provenance.textContent=session.lastSeen?'From last observed activity':'From sign-in';device.appendChild(provenance);
      if (ua) device.title = ua;

      var actions = document.createElement('td');
      actions.style.whiteSpace = 'nowrap';
      if (session.accountId) {
        var killUser = document.createElement('button');
        killUser.type = 'button';
        killUser.className = 'secondary mini';
        killUser.style.marginRight = '.35rem';
        killUser.textContent = 'End all for user';
        killUser.addEventListener('click', function () {
          destroy('user', session.accountId,
            'Sign out ' + session.accountId + ' everywhere (all sessions)?');
        });
        actions.appendChild(killUser);
      }
      var killSession = document.createElement('button');
      killSession.type = 'button';
      killSession.className = 'secondary mini';
      killSession.textContent = 'End session';
      killSession.addEventListener('click', function () {
        destroy('sid', session.sid, 'End this single sign-in session?');
      });
      actions.appendChild(killSession);

      [user, apps, signedIn, expires, ipCell, device, actions].forEach(function (cell) {
        tr.appendChild(cell);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    host.appendChild(table);
  }

  function renderAll() {
    renderStats();
    renderTable();
  }

  function loadSessions() {
    return api('GET', '/admin/api/sessions')
      .then(function (data) {
        cache = data.sessions || [];
        aggregates = data.aggregates || null;
        renderAll();
      })
      .catch(function (error) { setStatus(error.message, true); });
  }

  function stopTimer() {
    if (timer) { clearInterval(timer); timer = null; }
  }
  function restartTimer() {
    stopTimer();
    if (el('sess-autorefresh').checked) {
      timer = setInterval(loadSessions, 30000);
    }
  }

  el('btn-sess-refresh').addEventListener('click', function () { loadSessions(); });
  ['sess-filter-user', 'sess-filter-app', 'sess-filter-ip', 'sess-filter-device'].forEach(function (id) {
    el(id).addEventListener('input', renderTable);
  });
  el('sess-filter-amr').addEventListener('change', renderTable);
  el('sess-autorefresh').addEventListener('change', restartTimer);
  document.addEventListener('authmgr:show-sessions', function () {
    loadSessions();
    restartTimer();
  });
})();

/* ---- Directory users ------------------------------------------------------ */
(function () {
  function chipRow(host, text, cls) {
    var chip = document.createElement('span');
    chip.className = 'chip' + (cls ? ' ' + cls : '');
    chip.textContent = text;
    host.appendChild(chip);
    return chip;
  }

  function renderResults(users) {
    var host = el('users-results');
    host.textContent = '';
    if (!users.length) {
      var p = document.createElement('p');
      p.className = 'notice';
      p.textContent = 'No directory entries match. At least two characters required.';
      host.appendChild(p);
      return;
    }
    var table = document.createElement('table');
    table.className = 'data-table';
    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['User', 'Display name', 'Email', 'State', ''].forEach(function (t) {
      var th = document.createElement('th');
      th.scope = 'col';
      th.textContent = t;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var tbody = document.createElement('tbody');
    users.forEach(function (user) {
      var tr = document.createElement('tr');
      var td = function (text, cls) {
        var cell = document.createElement('td');
        if (cls) cell.className = cls;
        cell.textContent = text || '-';
        tr.appendChild(cell);
        return cell;
      };
      td(user.username, 'mono');
      td(user.displayName);
      td(user.mail);
      var state = document.createElement('td');
      if (user.disabled) chipRow(state, 'disabled', 'danger');
      if (user.lockedOut) chipRow(state, 'locked out', 'danger');
      if (!user.disabled && !user.lockedOut) chipRow(state, 'active', 'ok');
      tr.appendChild(state);
      var actions = document.createElement('td');
      var view = document.createElement('button');
      view.type = 'button';
      view.className = 'secondary mini';
      view.textContent = 'Details';
      view.addEventListener('click', function () { loadUser(user.username); });
      actions.appendChild(view);
      tr.appendChild(actions);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    host.appendChild(table);
  }

  function renderDirectoryForm(host, username, current, locations) {
    var creating = !current;
    var panel = document.createElement('section'); panel.className = 'panel'; host.appendChild(panel);
    var heading = document.createElement('h3'); heading.textContent = creating ? 'Create AD account' : 'Manage AD account'; panel.appendChild(heading);
    var note = document.createElement('p'); note.className = 'notice';
    note.textContent = creating ? 'New accounts start disabled and require a password change. Enable the account when it is ready.' : 'Changes use your AD permissions. Disabling or deleting invalidates this account’s IAM verification sessions.';
    panel.appendChild(note);
    var form = document.createElement('form'); form.className = 'reg-form'; panel.appendChild(form);
    var inputs = {};
    function field(key, title, value, type, required, max) {
      var label = document.createElement('label'); label.textContent = title;
      var input = document.createElement('input'); input.type = type || 'text'; input.value = value || ''; input.required = !!required; input.maxLength = max || 256;
      input.autocomplete = type === 'password' ? (key === 'password' ? 'new-password' : 'current-password') : 'off';
      label.appendChild(input); form.appendChild(label); inputs[key] = input; return input;
    }
    if (creating) {
      field('username', 'Username', '', 'text', true, 20);
      var locationLabel = document.createElement('label'); locationLabel.textContent = 'Account location';
      var location = document.createElement('select'); location.required = true;
      locations.forEach(function (item) { var option = document.createElement('option'); option.value = item.dn; option.textContent = item.dn; location.appendChild(option); });
      locationLabel.appendChild(location); form.appendChild(locationLabel); inputs.containerDn = location;
      field('password', 'Temporary password (at least 14 characters)', '', 'password', true).minLength = 14;
      field('confirmPassword', 'Confirm temporary password', '', 'password', true).minLength = 14;
    } else {
      var dn = document.createElement('p'); dn.className = 'notice'; dn.textContent = current.distinguishedName; form.appendChild(dn);
    }
    ['displayName','givenName','surname','mail'].forEach(function (key, i) { field(key, ['Display name','First name','Surname','Email'][i], current ? current[key] : '', key === 'mail' ? 'email' : 'text', false, key === 'givenName' || key === 'surname' ? 64 : 256); });
    field('adminPassword', 'Your directory administrator password', '', 'password', true);
    var save = document.createElement('button'); save.type = 'submit'; save.textContent = creating ? 'Create disabled account' : 'Save account'; form.appendChild(save);
    var busy = false;
    function perform(action) {
      if (busy || !form.reportValidity()) return;
      if (creating && inputs.password.value !== inputs.confirmPassword.value) { setStatus('Temporary passwords do not match.', true); return; }
      var target = creating ? inputs.username.value.trim() : username;
      var body = { action: action, directoryId: current ? current.directoryId : undefined };
      Object.keys(inputs).forEach(function (key) { if (key !== 'confirmPassword') body[key] = inputs[key].value; });
      if (action === 'state') body.disabled = !current.disabled;
      if (action === 'delete') body.confirmUsername = inputs.confirmUsername.value;
      busy = true; save.disabled = true;
      requestImpact({ title: action === 'delete' ? 'Delete AD account' : action === 'state' ? (body.disabled ? 'Disable AD account' : 'Enable AD account') : creating ? 'Create AD account' : 'Update AD account', description: action === 'delete' ? 'Permanently delete ' + target + ' from Active Directory. Existing files and application data are not deleted.' : 'Apply this change to ' + target + ' in Active Directory.', confirmLabel: action === 'delete' ? 'Delete account' : 'Apply change', destructive: action === 'delete' || (action === 'state' && body.disabled), evidence: 'Active Directory enforces your permissions. The operation is recorded in the audit log.' }).then(function (decision) {
        if (!decision.confirmed || !panel.isConnected) return;
        inputs.adminPassword.value = ''; if (inputs.password) inputs.password.value = ''; if (inputs.confirmPassword) inputs.confirmPassword.value = '';
        return api('POST', creating ? '/admin/api/users' : '/admin/api/users/' + encodeURIComponent(target) + '/management', body).then(function () {
          setStatus(action === 'delete' ? 'Directory account deleted.' : creating ? 'Account created disabled. Review it before enabling.' : 'Directory account updated.');
          if (action === 'delete') { host.textContent = ''; host.hidden = true; return runSearch(); }
          return loadUser(target);
        });
      }).catch(function (error) { setStatus(error.message, true); }).finally(function () { busy = false; save.disabled = false; body.adminPassword = ''; body.password = ''; });
    }
    form.addEventListener('submit', function (event) { event.preventDefault(); perform(creating ? 'create' : 'edit'); });
    if (!creating) {
      var state = document.createElement('button'); state.type = 'button'; state.className = 'secondary'; state.textContent = current.disabled ? 'Enable account' : 'Disable account'; state.addEventListener('click', function () { perform('state'); }); form.appendChild(state);
      field('confirmUsername', 'Type ' + username + ' to confirm deletion', '', 'text', false, 104);
      var remove = document.createElement('button'); remove.type = 'button'; remove.className = 'danger'; remove.textContent = 'Delete account'; remove.addEventListener('click', function () { if (inputs.confirmUsername.value !== username) { setStatus('Type the exact username to confirm deletion.', true); return; } perform('delete'); }); form.appendChild(remove);
    }
  }
  el('btn-user-create').addEventListener('click', function () {
    api('GET', '/admin/api/users/containers').then(function (data) {
      var host = el('user-detail'); host.textContent = ''; host.hidden = false;
      renderDirectoryForm(host, '', null, data.containers || []);
    }).catch(function (error) { setStatus(error.message, true); });
  });
  function renderUserDirectory(host, username) {
    var slot = document.createElement('div'); host.appendChild(slot);
    api('GET', '/admin/api/users/' + encodeURIComponent(username) + '/management').then(function (data) { if (slot.isConnected) renderDirectoryForm(slot, username, data, []); }).catch(function (error) { if (slot.isConnected) setStatus(error.message, true); });
  }

  function renderUserPassword(host, username) {
    var panel = document.createElement('section'); panel.className = 'panel'; host.appendChild(panel);
    var heading = document.createElement('h3'); heading.textContent = 'AD password'; panel.appendChild(heading);
    var notice = document.createElement('p'); notice.className = 'notice'; notice.textContent = 'Checking password-reset availability...'; panel.appendChild(notice);
    var endpoint = '/admin/api/users/' + encodeURIComponent(username) + '/password';
    api('GET', endpoint).then(function (capability) {
      if (!panel.isConnected) return;
      if (!capability.allowed) { notice.textContent = capability.reason; return; }
      notice.textContent = "Reset a forgotten password. This requires your administrator password and invalidates the user's MFA sessions. Passkeys remain enrolled.";
      var form = document.createElement('form');
      function field(name, labelText, autocomplete) {
        var label = document.createElement('label'); label.textContent = labelText;
        var input = document.createElement('input'); input.type = 'password'; input.name = name; input.autocomplete = autocomplete; input.required = true; input.maxLength = 256;
        label.appendChild(input); form.appendChild(label); return input;
      }
      var password = field('newPassword', 'New temporary password (at least 14 characters)', 'new-password'); password.minLength = 14;
      var confirmation = field('confirmPassword', 'Confirm temporary password', 'new-password');
      var adminPassword = field('adminPassword', 'Your administrator password', 'current-password');
      var forceLabel = document.createElement('label'); var force = document.createElement('input'); force.type = 'checkbox'; force.checked = true;
      forceLabel.appendChild(force); forceLabel.appendChild(document.createTextNode('Require password change at next sign-in')); form.appendChild(forceLabel);
      var submit = document.createElement('button'); submit.type = 'submit'; submit.textContent = 'Reset password'; form.appendChild(submit); panel.appendChild(form);
      form.addEventListener('submit', function (event) {
        event.preventDefault(); if (submit.disabled) return;
        if (password.value !== confirmation.value) { setStatus('New passwords do not match.', true); return; }
        submit.disabled = true;
        requestImpact({ title: 'Reset AD password', description: 'Replace the password for ' + username + '. Share it privately. Their existing MFA proofs will be invalidated; this does not reset passkeys.', confirmLabel: 'Reset password', destructive: true, evidence: 'The authenticated administrator and directory result are audited. Passwords are never recorded.' }).then(function (decision) {
          if (!decision.confirmed || !panel.isConnected) return;
          var body = { newPassword: password.value, confirmPassword: confirmation.value, adminPassword: adminPassword.value, forceChange: force.checked, directoryId: capability.directoryId };
          password.value = ''; confirmation.value = ''; adminPassword.value = '';
          return api('POST', endpoint, body).then(function (result) {
            notice.textContent = result.warning || 'Password changed. Give the temporary password privately to the user. They can open Account security to choose their own password with MFA.';
            setStatus('AD password reset completed.');
          });
        }).catch(function (error) { setStatus(error.message, true); }).finally(function () { submit.disabled = false; adminPassword.value = ''; });
      });
    }).catch(function (error) { notice.textContent = error.message; });
  }

  function renderUserMfa(host, username) {
    var panel = document.createElement('section');
    panel.className = 'panel';
    panel.setAttribute('aria-label', 'Multi-factor authentication');
    host.appendChild(panel);
    var endpoint = '/admin/api/users/' + encodeURIComponent(username) + '/mfa';
    var busy = false;
    function note(text) { var p = document.createElement('p'); p.className = 'notice'; p.textContent = text; panel.appendChild(p); return p; }
    function button(label, callback, disabled) {
      var b = document.createElement('button'); b.type = 'button'; b.textContent = label; b.disabled = !!disabled;
      b.addEventListener('click', callback); return b;
    }
    function mutate(action, factorId) {
      if (busy) return;
      var grant = action === 'grant' || action === 'reset';
      var recovery = {};
      if (action === 'reset') {
        recovery.reason = panel.querySelector('[data-reset-reason]').value;
        recovery.identityVerified = panel.querySelector('[data-reset-identity]').checked;
        factorId = recovery.reason === 'replacement' ? panel.querySelector('[data-reset-factor]').value : undefined;
        if (!recovery.identityVerified) { setStatus('Verify the user identity through a trusted channel first.', true); return; }
      }
      requestImpact({
        title: action === 'reset' ? 'Reset verification methods' : grant ? 'Issue enrollment code' : 'Revoke verification methods',
        description: action === 'reset' ? 'Revoke ' + (factorId ? 'the selected method' : 'all methods') + ' for ' + username + ' and issue a new enrollment code. Existing MFA proofs will stop working.' : grant ? 'Issue a single-use code for ' + username + '. Verify the recipient and share it privately. Any earlier unused code will stop working.' : 'Revoke ' + (factorId ? 'this method' : 'all methods') + ' for ' + username + '? Their MFA sessions will be denied at subsequent checks. They may need a new enrollment code.',
        confirmLabel: action === 'reset' ? 'Reset methods' : grant ? 'Issue code' : 'Revoke', destructive: !grant || action === 'reset',
        evidence: 'This action is recorded in the audit log.'
      }).then(function (decision) {
        if (!decision.confirmed || !panel.isConnected) return;
        busy = true;
        panel.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
        if (action === 'reset') {
          var password = panel.querySelector('[data-reset-password]'); recovery.adminPassword = password.value; password.value = '';
        }
        var payload = Object.assign({ action: action, factorId: factorId }, recovery);
        var pending = api('POST', endpoint, payload); delete payload.adminPassword; delete recovery.adminPassword;
        return pending.then(async function (result) {
          if (action === 'reset') await refresh();
          if (!panel.isConnected) return;
          if (!grant) { setStatus('Verification methods revoked. Issue a new enrollment code if needed.'); return refresh(); }
          var old = panel.querySelector('[data-enrollment-code]'); if (old) old.remove();
          var box = document.createElement('div'); box.setAttribute('data-enrollment-code', ''); box.setAttribute('role', 'status');
          var label = document.createElement('label'); label.textContent = 'One-time enrollment code for ' + username;
          var input = document.createElement('input'); input.readOnly = true; input.value = result.code;
          input.setAttribute('aria-label', 'One-time enrollment code'); input.autocomplete = 'off'; input.spellcheck = false;
          input.addEventListener('click', function () { input.select(); });
          var expiry = document.createElement('p'); expiry.textContent = 'Expires ' + fmtWhen(result.expiresAt) + '. Shown only here; share privately.';
          function clear() { input.value = ''; box.remove(); }
          box.appendChild(label); box.appendChild(input); box.appendChild(expiry); box.appendChild(button('Hide code', clear)); panel.appendChild(box);
          setTimeout(clear, Math.max(0, new Date(result.expiresAt).getTime() - Date.now()));
          input.focus(); input.select();
        }).catch(function (error) { setStatus(error.message, true); }).finally(function () {
          busy = false;
          panel.querySelectorAll('button[data-mfa-action]').forEach(function (b) { b.disabled = b.getAttribute('data-unavailable') === 'true'; });
        });
      }).catch(function (error) { setStatus(error.message, true); });
    }
    function actionButton(label, action, factorId, disabled) {
      var b = button(label, function () { mutate(action, factorId); }, disabled);
      b.setAttribute('data-mfa-action', ''); b.setAttribute('data-unavailable', String(!!disabled)); return b;
    }
    function refresh() {
      return api('GET', endpoint).then(function (data) {
        if (!panel.isConnected) return;
        panel.textContent = '';
        var heading = document.createElement('h3'); heading.textContent = 'Multi-factor authentication'; panel.appendChild(heading);
        note('Manage passkeys and authenticator methods for this directory account.');
        if (data.recoveryRequestedAt) note('Recovery requested ' + fmtWhen(data.recoveryRequestedAt) + '. A different administrator must independently verify the user before using Reset verification methods. A request alone does not authorize recovery.');
        panel.appendChild(actionButton('Issue enrollment code', 'grant', undefined, !data.canEnroll));
        var active = data.factors.filter(function (factor) { return !factor.revokedAt; });
        panel.appendChild(actionButton('Revoke all methods', 'revoke-all', undefined, !data.canRevoke || !active.length));
        var recoveryBox = document.createElement('fieldset'); var legend = document.createElement('legend'); legend.textContent = 'Reset verification methods'; recoveryBox.appendChild(legend);
        function recoveryField(text, input) { var label = document.createElement('label'); label.textContent = text; label.appendChild(input); recoveryBox.appendChild(label); }
        var reason = document.createElement('select'); reason.setAttribute('data-reset-reason', '');
        [['replacement', 'Replace one method'], ['lost-device', 'Lost device — reset all methods'], ['suspected-compromise', 'Suspected compromise — reset all methods']].forEach(function (item) { var option = document.createElement('option'); option.value = item[0]; option.textContent = item[1]; reason.appendChild(option); });
        recoveryField('Reason', reason);
        var selected = document.createElement('select'); selected.setAttribute('data-reset-factor', '');
        active.forEach(function (factor) { var option = document.createElement('option'); option.value = factor.id; option.textContent = (factor.label || factor.kind) + ' (' + factor.kind + ')'; selected.appendChild(option); });
        recoveryField('Method to replace', selected); reason.addEventListener('change', function () { selected.disabled = reason.value !== 'replacement'; });
        var identity = document.createElement('input'); identity.type = 'checkbox'; identity.setAttribute('data-reset-identity', ''); recoveryField('I verified this user through a trusted channel', identity);
        var password = document.createElement('input'); password.type = 'password'; password.autocomplete = 'current-password'; password.setAttribute('data-reset-password', ''); recoveryField('Your administrator password', password);
        recoveryBox.appendChild(actionButton('Reset and issue enrollment code', 'reset', undefined, !data.canReset || !active.length)); recoveryBox.disabled = !data.canReset; panel.appendChild(recoveryBox);
        if (data.self) note('You can revoke your own methods. Keep a working method if you want to sign in again without account recovery.');
        if (!data.canEnroll) note('Enrollment is unavailable while this directory account is disabled, locked or expired.');
        if (!data.factors.length) { note('No verification methods enrolled.'); return; }
        var table = document.createElement('table'); table.className = 'data-table';
        var head = document.createElement('tr');
        ['Method', 'Label', 'Registered', 'Last used', 'Status', 'Action'].forEach(function (value) { var th = document.createElement('th'); th.scope = 'col'; th.textContent = value; head.appendChild(th); });
        var thead = document.createElement('thead'); thead.appendChild(head); table.appendChild(thead);
        var body = document.createElement('tbody');
        data.factors.forEach(function (factor) {
          var row = document.createElement('tr');
          [factor.kind === 'passkey' ? 'Passkey' : factor.kind === 'totp' ? 'Authenticator' : factor.kind, factor.label || '-', fmtWhen(factor.createdAt), factor.lastUsedAt ? fmtWhen(factor.lastUsedAt) : 'Never', factor.revokedAt ? 'Revoked' : 'Active'].forEach(function (value) { var td = document.createElement('td'); td.textContent = value; row.appendChild(td); });
          var action = document.createElement('td'); if (!factor.revokedAt) action.appendChild(actionButton('Revoke', 'revoke', factor.id, !data.canRevoke)); row.appendChild(action); body.appendChild(row);
        });
        table.appendChild(body); panel.appendChild(table);
      }).catch(function (error) { if (panel.isConnected) { panel.textContent = ''; note(error.message); } });
    }
    note('Loading verification methods...'); refresh();
  }

  function renderDetail(payload) {
    var host = el('user-detail');
    host.textContent = '';
    host.hidden = false;
    var user = payload.user;
    host.dataset.username=user.username;host.dataset.displayName=user.displayName||user.username;
    var h = document.createElement('h2');
    h.textContent = user.username + (user.displayName ? ' - ' + user.displayName : '');
    host.appendChild(h);
    var meta = document.createElement('div');
    chipRow(meta, user.disabled ? 'DISABLED' : 'enabled', user.disabled ? 'danger' : 'ok');
    if (user.lockedOut) chipRow(meta, 'LOCKED OUT', 'danger');
    if (user.mail) chipRow(meta, user.mail);
    if (user.groupCount) chipRow(meta, user.groupCount + ' group(s)');
    host.appendChild(meta);

    if (user.groups && user.groups.length) {
      var gh = document.createElement('label');
      gh.textContent = 'Directory groups (' + user.groups.length + ')';
      host.appendChild(gh);
      var groups = document.createElement('div');
      user.groups.forEach(function (g) { chipRow(groups, g); });
      host.appendChild(groups);
    }

    renderUserDirectory(host, user.username);
    renderUserPassword(host, user.username);
    renderUserMfa(host, user.username);

    var sh = document.createElement('label');
    sh.textContent = 'Recent sign-in activity';
    sh.style.marginTop = '.9rem';
    host.appendChild(sh);
    var signIns = payload.signIns || [];
    if (!signIns.length) {
      var none = document.createElement('p');
      none.className = 'notice';
      none.textContent = 'No recorded sign-in events.';
      host.appendChild(none);
      return;
    }
    var table = document.createElement('table');
    table.className = 'data-table';
    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['When', 'Event', 'Outcome', 'IP'].forEach(function (t) {
      var th = document.createElement('th');
      th.scope = 'col';
      th.textContent = t;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var tbody = document.createElement('tbody');
    signIns.forEach(function (row) {
      var tr = document.createElement('tr');
      var when = document.createElement('td');
      when.textContent = fmtWhen(row.createdAt);
      var action = document.createElement('td');
      action.textContent = row.action;
      var outcome = document.createElement('td');
      outcome.textContent = row.outcome || (row.success ? 'success' : 'failure');
      var ip = document.createElement('td');
      ip.className = 'mono';
      ip.textContent = row.ip || 'Not captured';
      if(row.userAgent){var agent=document.createElement('div');agent.className='cell-muted';agent.textContent=row.userAgent;ip.appendChild(agent);}
      tr.appendChild(when); tr.appendChild(action); tr.appendChild(outcome); tr.appendChild(ip);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    host.appendChild(table);
  }

  function loadUser(username) {
    api('GET', '/admin/api/users/' + encodeURIComponent(username))
      .then(renderDetail)
      .catch(function (error) { setStatus(error.message, true); });
  }

  function runSearch() {
    var query = (el('user-query').value || '').trim();
    if (query.length < 2) {
      setStatus('Type at least two characters to search the directory.', true);
      return;
    }
    api('GET', '/admin/api/users?q=' + encodeURIComponent(query))
      .then(function (data) { setStatus('');renderResults(data.users || []); })
      .catch(function (error) { setStatus(error.message, true); });
  }
  el('btn-user-search').addEventListener('click', runSearch);
  el('user-query').addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { event.preventDefault(); runSearch(); }
  });

  function rotateRecovery(account, reload, rotatesCurrentSession) {
    requestImpact({
      title: 'Rotate recovery password',
      description: 'Every current Auth Manager session for ' + account.username + ' will stop on its next request.',
      evidence: 'The credential version and audit trail record this rotation.',
      confirmLabel: 'Rotate password',
      inputLabel: 'New password (at least 16 characters)',
      inputType: 'password',
      inputRequired: true
    }).then(function (result) {
      if (!result.confirmed) return;
      return api('PATCH', '/admin/api/recovery-accounts/' + encodeURIComponent(account.id), {
        action: 'rotate_password', password: result.value
      }).then(function () {
        if (rotatesCurrentSession) { window.location.href = '/admin'; return; }
        setStatus('Recovery password rotated. Existing sessions are invalid.');
        return reload();
      });
    }).catch(function (error) { setStatus(error.message, true); });
  }

  function loadRecoveryAccounts() {
    return api('GET', '/admin/api/recovery-accounts')
      .then(function (data) {
        var host = el('recovery-accounts');
        var form = el('recovery-form');
        host.textContent = '';
        form.hidden = !data.enabled || !data.capabilities.manageRoster;form.dataset.homeLoaded='1';document.dispatchEvent(new Event('home:recovery-ready'));
        var accounts = data.accounts || [];
        if (!accounts.length) {
          var p = document.createElement('p');
          p.className = 'notice';
          p.textContent = data.enabled
            ? 'No Auth Manager recovery accounts exist.'
            : 'Local recovery is disabled by deployment configuration.';
          host.appendChild(p);
          return;
        }
        accounts.forEach(function (account) {
          var row = document.createElement('div');
          row.className = 'block-row';
          var label = document.createElement('div');
          label.className = 'label';
          var title = document.createElement('div');
          title.className = 'title';
          title.textContent = account.username;
          var hint = document.createElement('div');
          hint.className = 'hint';
          hint.textContent = 'password changed ' + fmtWhen(account.passwordChangedAt) +
            (account.lastUsedAt ? ', last used ' + timeAgo(account.lastUsedAt) : ', never used');
          label.appendChild(title); label.appendChild(hint); row.appendChild(label);
          chipRow(row, account.isActive ? 'active' : 'inactive', account.isActive ? 'ok' : 'danger');

          var mayRotate = data.capabilities.manageRoster || data.capabilities.ownAccountId === account.id;
          if (mayRotate) {
            var rotate = document.createElement('button');
            rotate.type = 'button'; rotate.className = 'secondary mini'; rotate.textContent = 'Rotate password';
            rotate.addEventListener('click', function () {
              rotateRecovery(account, loadRecoveryAccounts, data.capabilities.ownAccountId === account.id);
            });
            row.appendChild(rotate);
          }
          if (data.capabilities.manageRoster) {
            var toggle = document.createElement('button');
            toggle.type = 'button'; toggle.className = account.isActive ? 'danger mini' : 'secondary mini';
            toggle.textContent = account.isActive ? 'Disable' : 'Enable';
            toggle.addEventListener('click', function () {
              requestImpact({
                title: (account.isActive ? 'Disable ' : 'Enable ') + account.username,
                description: account.isActive
                  ? 'This account and all of its current Auth Manager sessions will stop working.'
                  : 'This account will be allowed to sign in to Auth Manager.',
                confirmLabel: account.isActive ? 'Disable account' : 'Enable account',
                destructive: account.isActive
              }).then(function (result) {
                if (!result.confirmed) return;
                return api('PATCH', '/admin/api/recovery-accounts/' + encodeURIComponent(account.id), {
                  action: 'set_active', active: !account.isActive
                }).then(function () { setStatus(account.isActive ? 'Recovery account disabled.' : 'Recovery account enabled.'); return loadRecoveryAccounts(); });
              }).catch(function (error) { setStatus(error.message, true); });
            });
            row.appendChild(toggle);
          }
          host.appendChild(row);
        });
      })
      .catch(function (error) { setStatus(error.message, true); });
  }

  el('recovery-form').addEventListener('submit', function (event) {
    event.preventDefault();
    api('POST', '/admin/api/recovery-accounts', {
      username: el('recovery-username').value,
      password: el('recovery-password').value
    }).then(function () {
      el('recovery-password').value = '';
      setStatus('Recovery account created.');
      return loadRecoveryAccounts();
    }).catch(function (error) { setStatus(error.message, true); });
  });
  document.addEventListener('authmgr:show-recovery', function () {
    loadRecoveryAccounts();
  });
})();

/* ---- Applications (client registry + setup guides) ------------------------ */
(function () {
  var ttlBounds = { min: 300, max: 1209600 };
  var issuer = '';
  var canManageAccessPolicy = false;
  function applyTtlBounds(bounds) {
    if (bounds && Number.isFinite(bounds.min) && Number.isFinite(bounds.max) && bounds.max > 0) {
      ttlBounds = { min: bounds.min, max: bounds.max };
      if (typeof bounds.default === 'number') { var defaultOption = el('client-ttl').querySelector('option[value=""]'); if (defaultOption) defaultOption.textContent = 'Runtime default (' + bounds.default + ' seconds)'; }
      var input = el('client-ttl');
      if (input) {
        input.setAttribute('min', String(ttlBounds.min));
        input.setAttribute('max', String(ttlBounds.max));
      }
    }
  }

  function appendGuide(card, clientId, client) {
    var protocol = client.protocol;
    var guide = {title:'Running OIDC registration',steps: protocol ? ['Client authentication: ' + protocol.tokenEndpointAuthMethod, 'PKCE: ' + (protocol.pkceRequired ? 'required' : protocol.exception), 'Grant types: ' + protocol.grantTypes.join(' · '), 'Response types: ' + protocol.responseTypes.join(' · '), 'Scopes: ' + client.scope, 'Effective provider lifetime: ' + protocol.sessionTtlSeconds + ' seconds', 'Back-channel logout URI: ' + (protocol.backchannelLogoutUri || 'none registered'), 'A registered logout URI does not prove delivery or application session termination.'] : ['Protocol evidence is unavailable.']};
    var box = document.createElement('div');
    box.className = 'guide';
    var head = document.createElement('div');
    head.style.display = 'flex';
    head.style.justifyContent = 'space-between';
    head.style.alignItems = 'center';
    var title = document.createElement('b');
    title.textContent = 'Setup guide: ' + guide.title;
    head.appendChild(title);
    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'secondary mini';
    toggle.textContent = 'Show';
    toggle.setAttribute('aria-expanded', 'false');
    head.appendChild(toggle);
    box.appendChild(head);
    var body = document.createElement('div');
    body.hidden = true;
    var ol = document.createElement('ol');
    guide.steps.forEach(function (step) {
      var li = document.createElement('li');
      li.textContent = step;
      ol.appendChild(li);
    });
    body.appendChild(ol);
    var disc = document.createElement('p');
    disc.className = 'notice mono';
    disc.textContent = 'Discovery: ' + issuer + '/.well-known/openid-configuration';
    body.appendChild(disc);
    box.appendChild(body);
    toggle.addEventListener('click', function () {
      body.hidden = !body.hidden;
      toggle.textContent = body.hidden ? 'Show' : 'Hide';
      toggle.setAttribute('aria-expanded', body.hidden ? 'false' : 'true');
    });
    card.appendChild(box);
  }

  var secretTimer = null;
  var secretValue = '';
  var secretHost = null;

  function clearNewSecret() {
    if (secretTimer) { clearTimeout(secretTimer); secretTimer = null; }
    secretValue = '';
    if (secretHost) secretHost.textContent = '';
    secretHost = null;
  }

  document.addEventListener('home:task-close',clearNewSecret);
  function showNewSecret(host, clientId, value, mirrorPending) {
    clearNewSecret();
    secretHost = host;
    secretValue = value;
    var notice = document.createElement('div');
    notice.className = 'guide secret-result';
    var copy = document.createElement('button');
    copy.type = 'button'; copy.className = 'secondary mini'; copy.textContent = 'Copy secret';
    copy.setAttribute('aria-label', 'Copy the new secret for ' + clientId);
    var reveal = document.createElement('button');
    reveal.type = 'button'; reveal.className = 'secondary mini'; reveal.textContent = 'Reveal';
    var valueLine = document.createElement('code');
    valueLine.className = 'secret-value'; valueLine.textContent = '••••••••••••••••';
    var detail = document.createElement('p');
    detail.className = 'notice';
    detail.textContent = 'Update ' + clientId + ' now. This value is shown once and clears in 60 seconds.' +
      (mirrorPending ? ' Provider sync is pending.' : '');
    copy.addEventListener('click', function () {
      if (!secretValue || !navigator.clipboard || !navigator.clipboard.writeText) {
        setStatus('Copy is unavailable. Reveal the secret and copy it manually before it clears.', true);
        return;
      }
      copy.disabled = true;
      navigator.clipboard.writeText(secretValue)
        .then(function () { copy.textContent = 'Copied'; })
        .catch(function () { setStatus('Copy failed. Reveal the secret and copy it manually before it clears.', true); })
        .then(function () { if (secretValue) copy.disabled = false; });
    });
    reveal.addEventListener('click', function () {
      if (!secretValue) return;
      var visible = valueLine.textContent === secretValue;
      valueLine.textContent = visible ? '••••••••••••••••' : secretValue;
      reveal.textContent = visible ? 'Reveal' : 'Hide';
    });
    notice.appendChild(copy); notice.appendChild(reveal); notice.appendChild(valueLine); notice.appendChild(detail);
    host.appendChild(notice);
    secretTimer = setTimeout(function () {
      if (secretHost === host) clearNewSecret();
    }, 60 * 1000);
  }

  function requestSecretRotation(card, client, rotateButton, secretOut) {
    clearNewSecret();
    secretHost = secretOut;
    var prompt = document.createElement('div');
    prompt.className = 'guide secret-rotation';
    var detail = document.createElement('p');
    detail.className = 'notice';
    detail.textContent = 'Rotating this secret immediately invalidates the current credential for ' + client.clientId + '. Update the application before continuing.';
    var confirm = document.createElement('button');
    confirm.type = 'button'; confirm.textContent = 'Rotate secret now';
    var cancel = document.createElement('button');
    cancel.type = 'button'; cancel.className = 'secondary'; cancel.textContent = 'Cancel';
    cancel.addEventListener('click', clearNewSecret);
    confirm.addEventListener('click', function () {
      confirm.disabled = true;
      rotateButton.disabled = true;
      confirm.textContent = 'Rotating…';
      api('PATCH', '/admin/api/registry/' + encodeURIComponent(client.clientId), { rotateSecret: true })
        .then(function (data) {
          if (!data || typeof data.clientSecret !== 'string' || !data.clientSecret) {
            throw new Error('The new secret was not returned. Refresh this application before retrying.');
          }
          showNewSecret(secretOut, client.clientId, data.clientSecret, data.mirrorPending === true);
          setStatus(data.mirrorPending
            ? 'Secret rotated. Copy it and update the application; provider sync is pending.'
            : 'Secret rotated. Copy it and update the application now.', data.mirrorPending === true);
        })
        .catch(function (error) {
          clearNewSecret();
          var failure = document.createElement('p');
          failure.className = 'error';
          failure.textContent = 'Could not confirm secret rotation. Refresh this application before retrying.';
          secretOut.appendChild(failure);
          setStatus(error.message || 'Could not confirm secret rotation.', true);
        })
        .then(function () { rotateButton.disabled = false; });
    });
    prompt.appendChild(detail); prompt.appendChild(confirm); prompt.appendChild(cancel);
    secretOut.appendChild(prompt);
  }

  document.addEventListener('authmgr:view-change', function (event) {
    if (!event.detail || event.detail.name !== 'clients') clearNewSecret();
  });

  function appendProviderPolicy(card, client, policy) {
    var panel = document.createElement('details');
    var summary = document.createElement('summary');
    summary.textContent = 'Sign-in methods · ' + (policy.allowedMethods ? policy.allowedMethods.join(', ') : 'configure');
    panel.appendChild(summary);
    var form = document.createElement('form');
    var help = document.createElement('p');
    help.className = 'notice';
    help.textContent = 'Choose the sign-in methods this application accepts. AD group requirements and claim labels are optional. Provider identities must be verified before access is granted.';
    form.appendChild(help);
    var methodInputs = {};
    ['ad', 'steam', 'discord'].forEach(function (method) {
      var label = document.createElement('label');
      var input = document.createElement('input');
      input.type = 'checkbox'; input.value = method;
      input.checked = (policy.allowedMethods || []).indexOf(method) !== -1;
      input.disabled = !canManageAccessPolicy;
      methodInputs[method] = input;
      label.appendChild(input);
      label.appendChild(document.createTextNode(' ' + (method === 'ad' ? 'Active Directory' : method === 'steam' ? 'Steam' : 'Discord')));
      form.appendChild(label);
    });
    var requiredTitle = document.createElement('p');
    requiredTitle.textContent = 'Required AD groups (every listed DN must match):';
    form.appendChild(requiredTitle);
    var requiredRows = document.createElement('div');
    form.appendChild(requiredRows);
    function addRequired(dn) {
      var row = document.createElement('div'); row.className = 'access-mapping';
      var input = document.createElement('input'); input.type = 'text'; input.maxLength = 2048;
      input.required = true; input.value = dn || ''; input.disabled = !canManageAccessPolicy;
      input.setAttribute('aria-label', 'Required AD group DN'); row.appendChild(input);
      var remove = document.createElement('button'); remove.type = 'button'; remove.className = 'secondary';
      remove.textContent = 'Remove'; remove.disabled = !canManageAccessPolicy;
      remove.addEventListener('click', function () { row.remove(); }); row.appendChild(remove);
      requiredRows.appendChild(row);
    }
    (policy.requiredGroupDns || []).forEach(addRequired);
    var addRequiredButton = document.createElement('button'); addRequiredButton.type = 'button';
    addRequiredButton.className = 'secondary'; addRequiredButton.textContent = 'Add required AD group';
    addRequiredButton.disabled = !canManageAccessPolicy;
    addRequiredButton.addEventListener('click', function () { addRequired(''); }); form.appendChild(addRequiredButton);
    var claimsTitle = document.createElement('p');
    claimsTitle.textContent = 'AD group claims (a matched DN adds its label to the groups claim):';
    form.appendChild(claimsTitle);
    var claimRows = document.createElement('div'); form.appendChild(claimRows);
    function addClaim(mapping) {
      var row = document.createElement('div'); row.className = 'access-mapping';
      var dn = document.createElement('input'); dn.type = 'text'; dn.maxLength = 2048;
      dn.required = true; dn.value = mapping.groupDn || ''; dn.disabled = !canManageAccessPolicy;
      dn.setAttribute('aria-label', 'AD group DN for claim'); row.appendChild(dn);
      var claim = document.createElement('input'); claim.type = 'text'; claim.maxLength = 64;
      claim.required = true; claim.value = mapping.claim || ''; claim.disabled = !canManageAccessPolicy;
      claim.setAttribute('aria-label', 'Claim label'); row.appendChild(claim);
      var remove = document.createElement('button'); remove.type = 'button'; remove.className = 'secondary';
      remove.textContent = 'Remove'; remove.disabled = !canManageAccessPolicy;
      remove.addEventListener('click', function () { row.remove(); }); row.appendChild(remove);
      claimRows.appendChild(row);
    }
    (policy.groupClaims || []).forEach(addClaim);
    var addClaimButton = document.createElement('button'); addClaimButton.type = 'button';
    addClaimButton.className = 'secondary'; addClaimButton.textContent = 'Add AD group claim';
    addClaimButton.disabled = !canManageAccessPolicy;
    addClaimButton.addEventListener('click', function () { addClaim({}); }); form.appendChild(addClaimButton);
    var save = document.createElement('button'); save.type = 'submit';
    save.textContent = 'Save sign-in methods'; save.disabled = !canManageAccessPolicy; form.appendChild(save);
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var allowedMethods = ['ad', 'steam', 'discord'].filter(function (method) { return methodInputs[method].checked; });
      if (!allowedMethods.length) { setStatus('Select at least one sign-in method.', true); return; }
      var requiredGroupDns = Array.prototype.map.call(requiredRows.querySelectorAll('input'), function (input) { return input.value.trim(); });
      var groupClaims = Array.prototype.map.call(claimRows.children, function (row) {
        var inputs = row.querySelectorAll('input');
        return { groupDn: inputs[0].value.trim(), claim: inputs[1].value.trim() };
      });
      save.disabled = true;
      api('PATCH', '/admin/api/registry/' + encodeURIComponent(client.clientId), {
        accessPolicy: { restricted: true, mappings: [], allowedMethods: allowedMethods,
          requiredGroupDns: requiredGroupDns, groupClaims: groupClaims }
      }).then(function () {
        setStatus('Saved sign-in methods for ' + client.name + '.');
        return loadClients();
      }).catch(function (error) { save.disabled = false; setStatus(error.message, true); });
    });
    panel.appendChild(form);
    card.appendChild(panel);
  }

  function appendAccessPolicy(card, client) {
    var policy = client.accessPolicy || { restricted: false, mappings: [] };
    if (policy.allowedMethods) {
      appendProviderPolicy(card, client, policy);
      return;
    }
    var panel = document.createElement('details');
    var summary = document.createElement('summary');
    summary.textContent = 'Application access · ' + (policy.restricted ? 'Restricted' : 'Unrestricted');
    panel.appendChild(summary);
    var form = document.createElement('form');
    var restrictedLabel = document.createElement('label');
    var restricted = document.createElement('input');
    restricted.type = 'checkbox';
    restricted.checked = policy.restricted === true;
    restricted.disabled = !canManageAccessPolicy;
    restrictedLabel.appendChild(restricted);
    restrictedLabel.appendChild(document.createTextNode(' Restricted application'));
    form.appendChild(restrictedLabel);
    var help = document.createElement('p');
    help.className = 'notice';
    help.textContent = 'Restricted applications require every prerequisite group and at least one role mapping. No mappings means no access. Use full distinguished names of directly assigned AD groups. An administrator mapping never bypasses the prerequisites. Permissions are scoped to the selected application.';
    form.appendChild(help);
    if (!canManageAccessPolicy) {
      var recoveryNotice = document.createElement('p');
      recoveryNotice.className = 'notice';
      recoveryNotice.textContent = 'Sign in as an AD administrator to change application access.';
      form.appendChild(recoveryNotice);
    }
    var applicationLabel = document.createElement('label');
    applicationLabel.textContent = 'Application role namespace';
    var application = document.createElement('input');
    application.required = true;
    application.maxLength = 48;
    application.pattern = '[a-z](?:[a-z0-9]|-){0,47}';
    application.disabled = !canManageAccessPolicy;
    application.value = policy.application || (policy.mappings.length ? 'k3s' : 'application');
    applicationLabel.appendChild(application); form.appendChild(applicationLabel);
    var requiredHelp = document.createElement('p');
    requiredHelp.textContent = 'Required AD groups (all must match). With no prerequisites, legacy policies allow any mapped group.';
    form.appendChild(requiredHelp);
    var requiredRows = document.createElement('div');
    form.appendChild(requiredRows);
    function addRequiredGroup(dn) {
      var row = document.createElement('div'); row.className = 'access-mapping';
      var label = document.createElement('label'); label.textContent = 'Required AD group distinguished name';
      var input = document.createElement('input'); input.type = 'text'; input.required = true; input.maxLength = 2048;
      input.value = dn || ''; input.disabled = !canManageAccessPolicy;
      label.appendChild(input); row.appendChild(label);
      var remove = document.createElement('button'); remove.type = 'button'; remove.className = 'secondary';
      remove.textContent = 'Remove prerequisite'; remove.disabled = !canManageAccessPolicy;
      remove.addEventListener('click', function () { row.remove(); }); row.appendChild(remove); requiredRows.appendChild(row);
    }
    (policy.requiredGroupDns || []).forEach(addRequiredGroup);
    var addRequired = document.createElement('button'); addRequired.type = 'button'; addRequired.className = 'secondary';
    addRequired.textContent = 'Add required AD group'; addRequired.disabled = !canManageAccessPolicy;
    addRequired.addEventListener('click', function () { addRequiredGroup(''); }); form.appendChild(addRequired);
    var rows = document.createElement('div');
    form.appendChild(rows);
    function fillRoles(role, selected) {
      role.textContent = '';
      var normalRole = application.value === 'k3s' ? 'viewer' : 'user';
      [[normalRole, normalRole === 'viewer' ? 'Viewer' : 'User'], ['administrator', application.value === 'k3s' ? 'Kubernetes administrator' : 'Application administrator']].forEach(function (choice) {
        var option = document.createElement('option'); option.value = choice[0]; option.textContent = choice[1]; role.appendChild(option);
      });
      role.value = selected === 'administrator' ? 'administrator' : normalRole;
    }
    application.addEventListener('change', function () {
      Array.prototype.forEach.call(rows.querySelectorAll('[data-access-role]'), function (role) { fillRoles(role, role.value); });
    });
    function addMapping(mapping) {
      var row = document.createElement('div');
      row.className = 'access-mapping';
      var groupLabel = document.createElement('label');
      groupLabel.textContent = 'AD group distinguished name';
      var group = document.createElement('input');
      group.type = 'text';
      group.required = true;
      group.maxLength = 2048;
      group.value = mapping.groupDn || '';
      group.placeholder = 'Full distinguished name of the directory group';
      group.disabled = !canManageAccessPolicy;
      group.setAttribute('data-group-dn', 'true');
      groupLabel.appendChild(group);
      row.appendChild(groupLabel);
      var roleLabel = document.createElement('label');
      roleLabel.textContent = 'Access role';
      var role = document.createElement('select');
      role.disabled = !canManageAccessPolicy;
      role.setAttribute('data-access-role', 'true');
      fillRoles(role, mapping.role);
      roleLabel.appendChild(role);
      row.appendChild(roleLabel);
      var remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'secondary';
      remove.textContent = 'Remove mapping';
      remove.disabled = !canManageAccessPolicy;
      remove.addEventListener('click', function () { row.remove(); });
      row.appendChild(remove);
      rows.appendChild(row);
    }
    (policy.mappings || []).forEach(addMapping);
    var add = document.createElement('button');
    add.type = 'button';
    add.className = 'secondary';
    add.textContent = 'Add AD group';
    add.disabled = !canManageAccessPolicy;
    add.addEventListener('click', function () { addMapping({}); });
    form.appendChild(add);
    var save = document.createElement('button');
    save.type = 'submit';
    save.textContent = 'Save access policy';
    save.disabled = !canManageAccessPolicy;
    form.appendChild(save);
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var mappings = Array.prototype.map.call(rows.children, function (row) {
        return { groupDn: row.querySelector('[data-group-dn]').value.trim(), role: row.querySelector('[data-access-role]').value };
      });
      var requiredGroupDns = Array.prototype.map.call(requiredRows.querySelectorAll('input'), function (input) { return input.value.trim(); });
      save.disabled = true;
      api('PATCH', '/admin/api/registry/' + encodeURIComponent(client.clientId), {
        accessPolicy: { restricted: restricted.checked, application: application.value, requiredGroupDns: requiredGroupDns, mappings: mappings }
      }).then(function () {
        setStatus('Saved access policy for ' + client.name + '.');
        return loadClients();
      }).catch(function (error) { save.disabled = false; setStatus(error.message, true); });
    });
    panel.appendChild(form);
    card.appendChild(panel);
  }

  function loadClients() {
    clearNewSecret();
    api('GET', '/admin/api/session')
      .then(function (session) { issuer = session.issuer || ''; return api('GET', '/admin/api/registry'); })
      .then(function (data) {
        applyTtlBounds(data.ttlBounds);
        canManageAccessPolicy = data.canManageAccessPolicy === true;
        var list = el('clients-list');
        list.textContent = '';
        var rows = data.clients || [];
        if (!rows.length) {
          var p = document.createElement('p');
          p.className = 'notice';
          p.textContent = 'No additional applications registered.';
          list.appendChild(p);
          return;
        }
        rows.forEach(function (client) {
          var card = document.createElement('div');
          card.className = 'panel';
          card.setAttribute('data-client', client.clientId);
          card.setAttribute('data-name', client.name);
          card.setAttribute('data-ttl', String(client.sessionTtlSeconds || ''));
          var title = document.createElement('h3');
          title.textContent = client.name;
          if (!client.enabled) {
            var badge = document.createElement('span');
            badge.className = 'badge';
            badge.textContent = 'disabled';
            title.appendChild(document.createTextNode(' '));
            title.appendChild(badge);
          }
          card.appendChild(title);
          var idLine = document.createElement('div');
          idLine.className = 'notice mono';
          idLine.textContent = client.clientId;
          card.appendChild(idLine);
          var uris = document.createElement('div');
          uris.className = 'notice';
          uris.textContent = (client.redirectUris || []).join(' - ');
          card.appendChild(uris);
          var scopes = document.createElement('div');
          scopes.className = 'notice';
          scopes.textContent = 'scopes: ';
          var code = document.createElement('code');
          code.textContent = client.scope;
          scopes.appendChild(code);
          card.appendChild(scopes);
          var ttl = document.createElement('div');
          ttl.className = 'notice';
          ttl.textContent = 'session ttl: ' + (client.sessionTtlSeconds ? client.sessionTtlSeconds + 's' : 'default') + ' - effective max ' + ttlBounds.max + 's';
          card.appendChild(ttl);
          var actions = document.createElement('div');
          actions.style.cssText = 'display:flex;gap:.5rem;margin-top:.5rem;flex-wrap:wrap';
          var mkBtn = function (label, act) {
            var b = document.createElement('button');
            b.type = 'button';
            b.className = 'secondary';
            b.textContent = label;
            b.setAttribute('data-act', act);
            actions.appendChild(b);
            return b;
          };
          mkBtn('Rotate secret', 'rotate');
          var toggleBtn = mkBtn(client.enabled ? 'Disable' : 'Enable', 'toggle');
          mkBtn('Set session TTL', 'ttl');
          mkBtn('Remove', 'delete');
          card.appendChild(actions);
          var secretOut = document.createElement('div');
          secretOut.className = 'notice';
          secretOut.setAttribute('aria-live', 'polite');
          card.appendChild(secretOut);
          appendAccessPolicy(card, client);
          appendGuide(card, client.clientId, client);
          list.appendChild(card);

          card.querySelector('[data-act="rotate"]').addEventListener('click', function () {
            requestSecretRotation(card, client, card.querySelector('[data-act="rotate"]'), secretOut);
          });
          toggleBtn.addEventListener('click', function () {
            var enable = toggleBtn.textContent === 'Enable';
            api('PATCH', '/admin/api/registry/' + encodeURIComponent(client.clientId), { enabled: enable })
              .then(function (data) {
                return loadClients().then(function () { return data; });
              })
              .then(function (data) {
                setStatus((enable ? 'Enabled ' : 'Disabled ') + client.clientId +
                  (data.client && data.client.mirrorPending ? ' Provider sync is pending.' : '.'),
                  Boolean(data.client && data.client.mirrorPending));
              })
              .catch(function (error) { setStatus(error.message, true); });
          });
          card.querySelector('[data-act="ttl"]').addEventListener('click', function () {
            requestImpact({ title: 'Change session lifetime', description: 'Update the maximum provider-session lifetime for ' + client.clientId + '. Existing sessions are not extended.', inputLabel: 'Lifetime in seconds (' + ttlBounds.min + '-' + ttlBounds.max + ', empty uses the default)', defaultValue: card.getAttribute('data-ttl') || '', confirmLabel: 'Save lifetime' }).then(function (decision) {
              if (!decision.confirmed) return;
              var raw = String(decision.value || '');
              var bodyValue = raw.trim() === '' ? null : parseInt(raw.trim(), 10);
              return api('PATCH', '/admin/api/registry/' + encodeURIComponent(client.clientId), { sessionTtlSeconds: bodyValue })
                .then(loadClients)
                .catch(function (error) { setStatus(error.message, true); });
            });
          });
          card.querySelector('[data-act="delete"]').addEventListener('click', function () {
            requestImpact({ title: 'Remove OIDC application', description: 'Remove ' + client.clientId + '. New authorization requests will fail and the client secret cannot be recovered from the UI.', confirmLabel: 'Remove application', destructive: true, evidence: 'Removal is durably audited. Reversal requires registering the client again and distributing a new secret.' }).then(function (decision) {
              if (!decision.confirmed) return;
              return api('DELETE', '/admin/api/registry/' + encodeURIComponent(client.clientId))
                .then(loadClients)
                .then(function () { setStatus('Removed ' + client.clientId + '.'); })
                .catch(function (error) { setStatus(error.message, true); });
            });
          });
        });
      })
      .catch(function (error) { setStatus(error.message, true); });
  }

  el('client-form').addEventListener('submit', function (event) {
    event.preventDefault();
    var uris = el('client-uris').value.split(/[\\n,]+/).map(function (u) { return u.trim(); }).filter(Boolean);
    var postLogoutUris = el('client-post-logout').value.split(/[\\n,]+/).map(function (u) { return u.trim(); }).filter(Boolean);
    var ttlRaw = el('client-ttl').value.trim();
    var selectedScopes = ['openid'];
    Array.prototype.forEach.call(document.querySelectorAll('input[name="client-scope"]:checked'), function (box) {
      if (selectedScopes.indexOf(box.value) < 0) selectedScopes.push(box.value);
    });
    var payload = {
      name: el('client-name').value.trim(), redirectUris: uris,
      postLogoutRedirectUris: postLogoutUris,
      backchannelLogoutUri: el('client-backchannel').value.trim() || null,
      scope: selectedScopes.join(' ')
    };
    if (ttlRaw !== '') {
      payload.sessionTtlSeconds = parseInt(ttlRaw, 10);
      if (!Number.isFinite(payload.sessionTtlSeconds)) {
        setStatus('Session TTL must be a number of seconds.', true);
        return;
      }
    }
    api('POST', '/admin/api/registry', payload)
      .then(function (data) {
        el('client-form').reset();
        setStatus('Registered ' + data.client.clientId +
          (data.mirrorPending ? ' Provider sync is pending.' : '.'), data.mirrorPending === true);
        return loadClients().then(function () {
          var cards = el('clients-list').querySelectorAll('[data-client]');
          Array.prototype.forEach.call(cards, function (card) {
            if (card.getAttribute('data-client') === data.client.clientId) {
              var out = card.querySelector('.notice:last-of-type');
              if (out) out.textContent = 'Secret (copy now): ' + data.clientSecret;
            }
          });
        });
      })
      .catch(function (error) { setStatus(error.message, true); });
  });

  document.addEventListener('authmgr:show-clients', function () {
    loadClients();
  });
})();

/* ---- Public application directory ---------------------------------------- */
(function () {
  var entries = [];

  function resetForm() {
    el('catalog-form').reset();
    el('catalog-id').value = '';
    el('catalog-sort').value = '0';
    el('btn-catalog-cancel').hidden = true;
  }

  function renderCatalog() {
    var host = el('catalog-list'); host.textContent = '';
    if (!entries.length) {
      var empty = document.createElement('p'); empty.className = 'notice'; empty.textContent = 'No directory entries yet.'; host.appendChild(empty); return;
    }
    entries.forEach(function (entry) {
      var row = document.createElement('div'); row.className = 'block-row';
      var label = document.createElement('div'); label.className = 'label';
      var title = document.createElement('div'); title.className = 'title'; title.textContent = entry.name;
      var hint = document.createElement('div'); hint.className = 'hint'; hint.textContent = entry.launchUrl + ' · ' + entry.kind;
      label.appendChild(title); label.appendChild(hint); row.appendChild(label);
      var state = document.createElement('span'); state.className = 'badge ' + (entry.visibility === 'public' ? 'ok' : ''); state.textContent = entry.visibility; row.appendChild(state);
      var edit = document.createElement('button'); edit.type = 'button'; edit.className = 'secondary mini'; edit.textContent = 'Edit';
      var remove = document.createElement('button'); remove.type = 'button'; remove.className = 'secondary mini'; remove.textContent = 'Remove';
      row.appendChild(edit); row.appendChild(remove); host.appendChild(row);
      edit.addEventListener('click', function () {
        el('catalog-id').value = entry.id; el('catalog-name').value = entry.name; el('catalog-slug').value = entry.slug;
        el('catalog-description').value = entry.description || ''; el('catalog-url').value = entry.launchUrl;
        el('catalog-kind').value = entry.kind; el('catalog-client').value = entry.oidcClientId || '';
        el('catalog-visibility').value = entry.visibility; el('catalog-sort').value = String(entry.sortOrder || 0);
        el('btn-catalog-cancel').hidden = false;if(window.HomeAdmin)window.HomeAdmin.openTask(el('catalog-form'),'Edit service');el('catalog-name').focus();
      });
      remove.addEventListener('click', function () {
        requestImpact({ title: 'Remove application directory entry', description: 'Remove the public directory entry for ' + entry.name + '. This does not delete its OIDC registration.', confirmLabel: 'Remove entry', destructive: true, evidence: 'The directory change is audited and can be reversed by creating a new curated entry.' }).then(function (decision) {
          if (!decision.confirmed) return;
          return api('DELETE', '/admin/api/catalog/' + encodeURIComponent(entry.id)).then(loadCatalog).catch(function (error) { setStatus(error.message, true); });
        });
      });
    });
  }

  function loadCatalog() {
    return Promise.all([api('GET', '/admin/api/catalog'), api('GET', '/admin/api/registry')]).then(function (results) {
      entries = results[0].entries || [];
      var select = el('catalog-client'); var current = select.value; select.textContent = '';
      var none = document.createElement('option'); none.value = ''; none.textContent = 'None'; select.appendChild(none);
      (results[1].clients || []).forEach(function (client) { var option = document.createElement('option'); option.value = client.clientId; option.textContent = client.name; select.appendChild(option); });
      select.value = current;
      renderCatalog();
    }).catch(function (error) { setStatus(error.message, true); });
  }

  el('catalog-form').addEventListener('submit', function (event) {
    event.preventDefault();
    var id = el('catalog-id').value;
    var body = {
      name: el('catalog-name').value.trim(), slug: el('catalog-slug').value.trim(),
      description: el('catalog-description').value.trim(), launchUrl: el('catalog-url').value.trim(),
      kind: el('catalog-kind').value, oidcClientId: el('catalog-client').value || null,
      visibility: el('catalog-visibility').value, sortOrder: parseInt(el('catalog-sort').value, 10) || 0
    };
    api(id ? 'PATCH' : 'POST', id ? '/admin/api/catalog/' + encodeURIComponent(id) : '/admin/api/catalog', body)
      .then(function () { resetForm(); setStatus(id ? 'Directory entry updated.' : 'Directory entry created.'); return loadCatalog(); })
      .catch(function (error) { setStatus(error.message, true); });
  });
  el('catalog-kind').addEventListener('change', function () {
    if (el('catalog-kind').value !== 'oidc') el('catalog-client').value = '';
  });
  el('btn-catalog-cancel').addEventListener('click', resetForm);
  document.addEventListener('authmgr:show-directory', loadCatalog);
})();

/* ---- Device activity ------------------------------------------------------ */
(function () {
  var cursor=null,devices=[],generation=0,appliedParams='',snapshot='';
  function text(tag,value,cls){var n=document.createElement(tag);n.textContent=value;if(cls)n.className=cls;return n;}
  function renderHistory(device,host){
    host.textContent='';
    var wrap=document.createElement('div');wrap.className='table-wrap';
    var table=document.createElement('table'),head=document.createElement('thead'),heading=document.createElement('tr');
    ['When / signed in to','Method / source','Assessment'].forEach(function(x){var th=text('th',x);th.setAttribute('scope','col');heading.appendChild(th);});head.appendChild(heading);table.appendChild(head);
    var body=document.createElement('tbody');
    device.history.forEach(function(row){
      var r=document.createElement('tr'),when=document.createElement('td'),source=document.createElement('td'),risk=document.createElement('td');
      when.appendChild(text('strong',row.destination));when.appendChild(text('p',fmtWhen(row.observedAt),'muted'));
      source.appendChild(text('strong',row.authMethod));source.appendChild(text('p',row.ipAddress||'IP not captured','mono'));source.appendChild(text('p',row.agent.label,'muted'));
      risk.appendChild(text('strong',row.score>=55?'Needs review':row.level+' · '+row.score+'/100'));
      var reasons=document.createElement('ul');row.reasons.forEach(function(reason){reasons.appendChild(text('li',reason));});risk.appendChild(reasons);
      var detail=document.createElement('details');detail.appendChild(text('summary','Evidence details'));detail.appendChild(text('p','Request: '+(row.requestId||'Not captured'),'mono'));detail.appendChild(text('p','Evidence expires: '+fmtWhen(row.expiresAt)));risk.appendChild(detail);
      var review=document.createElement('div');review.setAttribute('data-observation-review',row.id);var reviewButton=document.createElement('button');reviewButton.type='button';reviewButton.className='secondary mini';reviewButton.textContent='Record review';reviewButton.setAttribute('aria-label','Review observation at '+fmtWhen(row.observedAt));reviewButton.addEventListener('click',function(){window.AuthVisibility.reviewObservation(row.id,row.username);});review.appendChild(reviewButton);risk.appendChild(review);
      [when,source,risk].forEach(function(x){r.appendChild(x);});body.appendChild(r);
    });table.appendChild(body);wrap.appendChild(table);host.appendChild(wrap);
    if(device.historyCursor){
      var button=text('button','Load older sign-ins','secondary');button.type='button';
      var status=text('p','');status.setAttribute('role','status');
      button.addEventListener('click',function(){
        var token=generation,params=new URLSearchParams(appliedParams);params.set('historyFor',device.id);params.set('snapshot',snapshot);params.set('cursor',device.historyCursor);button.disabled=true;status.textContent='Loading older sign-ins…';
        api('GET','/admin/api/device-risk?'+params.toString()).then(function(data){
          if(token!==generation)return;
          var known=new Set(device.history.map(function(x){return x.id;}));data.history.forEach(function(row){if(!known.has(row.id)){device.history.push(row);known.add(row.id);}});device.historyCursor=data.nextCursor;renderHistory(device,host);
        }).catch(function(){if(token!==generation)return;status.textContent='Older sign-ins could not be loaded. Try again.';button.disabled=false;});
      });host.appendChild(button);host.appendChild(status);
    }
  }
  function renderDevices(){
    var host=el('devices-events');host.textContent='';
    if(!devices.length){host.appendChild(text('p','No devices in this view. Collection begins with a completed sign-in; older evidence is not backfilled.','notice'));return;}
    devices.forEach(function(device){
      var card=document.createElement('article');card.className='device-card';
      var top=document.createElement('div');top.className='device-heading';
      var identity=document.createElement('div');identity.appendChild(text('h3',device.agent.label));identity.appendChild(text('p',device.username,'muted'));top.appendChild(identity);
      var state=document.createElement('div');state.appendChild(text('strong',device.needsReview?'Needs review':device.identified?(device.newBrowser?'Newly observed browser':'Recognized browser'):'Browser evidence missing'));state.appendChild(text('p',device.signIns+' sign-in'+(device.signIns===1?'':'s')+' in this range','muted'));top.appendChild(state);card.appendChild(top);
      card.appendChild(text('p','First activity in range: '+fmtWhen(device.firstSeen)+' · Last activity: '+fmtWhen(device.lastSeen)));
      card.appendChild(text('p','Latest IP: '+(device.lastIp||'Not captured'),'mono'));
      card.appendChild(text('p','Latest risk: '+device.latestLevel+' · '+device.latestScore+'/100 · Highest score in range: '+device.peakScore+'/100','muted'));
      if(!device.identified)card.appendChild(text('p','This observation has no reliable browser identifier. It stays separate from other devices.','notice'));
      var history=document.createElement('details');history.className='device-history';history.appendChild(text('summary','Sign-in history ('+device.signIns+')'));
      var list=document.createElement('div');renderHistory(device,list);history.appendChild(list);card.appendChild(history);host.appendChild(card);
    });
  }
  function load(more){
    var token=++generation,host=el('devices-summary');host.setAttribute('aria-busy','true');el('devices-more').disabled=true;
    if(!more){appliedParams=new URLSearchParams({group:'devices',username:el('devices-username').value.trim(),view:el('devices-view').value,days:el('devices-days').value}).toString();snapshot='';}
    var params=new URLSearchParams(appliedParams);if(more&&cursor){params.set('cursor',cursor);params.set('snapshot',snapshot);}
    api('GET','/admin/api/device-risk?'+params.toString()).then(function(data){
      if(token!==generation)return;
      if(more){var seen=new Set(devices.map(function(x){return x.id;}));data.devices.forEach(function(device){if(!seen.has(device.id)){devices.push(device);seen.add(device.id);}});}else devices=data.devices;
      cursor=data.nextCursor;snapshot=data.snapshot;host.textContent='';
      host.appendChild(text('p',data.mode==='shadow'?'Collection enabled · Observational only':'Collection off · Risk is not being assessed','notice'));
      host.appendChild(text('p','Selected range: '+data.totalDevices+' browser entr'+(data.totalDevices===1?'y':'ies')+' · '+data.matchingSignIns+' sign-ins. Each account’s recognized browser appears once.'));
      host.appendChild(text('p','Last 24 hours: '+data.summary.observations+' completed sign-ins · '+data.summary.newBrowsers+' new-browser events · '+data.summary.review+' sign-ins need review. Counts follow the username filter.'));
      var health=data.collection;
      host.appendChild(text('p','Since '+fmtWhen(health.since)+': '+health.failures+' collection failures · '+health.purgeFailures+' expiry failures. Last collected: '+(health.lastSuccessAt?fmtWhen(health.lastSuccessAt):'Awaiting a completed sign-in')+'.'));
      host.appendChild(text('p','Evidence retained for '+data.retentionDays+' days. Last expiry check: '+(health.lastPurgeAt?fmtWhen(health.lastPurgeAt):'Pending')+(health.backlogRemaining?' · Expiry backlog needs review':'')+'.','muted'));
      renderDevices();el('devices-more').hidden=!cursor;
      var failures=el('devices-failures');failures.textContent='';failures.appendChild(text('p',data.failedAttempts+' failed authentication events in the last 15 minutes.'));
      if(data.failuresTruncated)failures.appendChild(text('p','High event volume: burst analysis covers the latest 2,000 events. Review Audit for the full history.','notice'));
      if(!data.failureBursts.length)failures.appendChild(text('p','No repeated-attempt bursts found in the analyzed events.','notice'));
      data.failureBursts.forEach(function(burst){var box=document.createElement('details');box.appendChild(text('summary',burst.ip+' · '+burst.attempts+' failed attempts · '+fmtWhen(burst.lastAt)));box.appendChild(text('p','Claimed usernames: '+burst.claimedUsernames.join(', ')));box.appendChild(text('p',burst.agent.label));box.appendChild(text('p',burst.reason));failures.appendChild(box);});
    }).catch(function(){if(token!==generation)return;host.textContent='Device activity is unavailable. Refresh or reset the filters. Counts are not shown.';devices=[];cursor=null;el('devices-events').textContent='';el('devices-failures').textContent='';el('devices-more').hidden=true;}).finally(function(){if(token===generation){host.setAttribute('aria-busy','false');el('devices-more').disabled=false;}});
  }
  el('devices-filter').addEventListener('submit',function(event){event.preventDefault();load(false);});
  el('devices-refresh').addEventListener('click',function(){load(false);});
  el('devices-more').addEventListener('click',function(){load(true);});
  document.addEventListener('authmgr:show-devices',function(){load(false);});
})();

/* ---- Evidence coverage ---------------------------------------------------- */
(function () {
  function loadCoverage() {
    var host=el('observability-summary');host.setAttribute('aria-busy','true');
    api('GET','/admin/api/observability').then(function(data){
      host.textContent='';
      function line(title,value){var p=document.createElement('p');p.className='notice';var strong=document.createElement('strong');strong.textContent=title+': ';p.appendChild(strong);p.appendChild(document.createTextNode(value));host.appendChild(p);}
      line('Audit source coverage, last 24 hours',data.audit.total+' events · '+data.audit.missingIp+' missing IP · '+data.audit.missingAgent+' missing browser');
      line('Live sessions',data.sessions.total+' sessions · '+data.sessions.missingLoginSource+' missing original sign-in source · '+data.sessions.observedActivity+' with observed activity');
      line('Application authorizations',data.audit.authorizations+' successful · '+data.audit.failed+' failed security events across all stages');
      line('Device risk collection',data.collection.deviceRisk==='off'?'Off — risk has not been assessed':'Enabled · Observational only · Open Device activity for details');
      line('Collection boundary',data.collection.deviceDescription);
      if(data.runtime)line('Collection errors since '+fmtWhen(data.runtime.since),data.runtime.auditWriteFailures+' audit writes failed · '+data.runtime.authorizationWriteFailures+' authorization records failed');
      line('Updated',fmtWhen(data.generatedAt));
      if(data.audit.missingIp||data.audit.missingAgent||data.sessions.missingLoginSource){var note=document.createElement('p');note.className='notice';note.setAttribute('role','status');note.textContent='Evidence gaps need review. Historical events and older sessions may have no original source. New activity is recorded separately; missing history is never filled with guesses.';host.appendChild(note);}
    }).catch(function(){host.textContent='Observability data is unavailable. Counts are not shown.';}).finally(function(){host.setAttribute('aria-busy','false');});
  }
  el('btn-observability-refresh').addEventListener('click',loadCoverage);
  document.addEventListener('authmgr:show-dashboard',loadCoverage);
})();

/* ---- Audit trail ----------------------------------------------------------- */
(function () {
  var nextCursor = null;
  var cached = [];
  var auditGeneration=0,auditPending=false,appliedFilters=null;
  function localDate(value){var d=new Date(value);return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);}
  el('audit-from').value=localDate(Date.now()-86400000);el('audit-to').value=localDate(Date.now());

  function filters() {
    var values = {
      q: el('audit-query').value.trim(),
      username: el('audit-user').value.trim(),
      action: el('audit-action').value.trim(),
      ip: el('audit-ip').value.trim(),
      outcome: el('audit-outcome').value,
      riskLevel: el('audit-risk').value,
      clientId: el('audit-client').value,
      category: el('audit-category').value,
      evidence: el('audit-evidence').value,
      from: el('audit-from').value ? new Date(el('audit-from').value).toISOString() : '',
      to: el('audit-to').value ? new Date(el('audit-to').value).toISOString() : ''
    };
    return values;
  }

  function queryString(cursor) {
    var params = new URLSearchParams();
    var current = appliedFilters || filters();
    Object.keys(current).forEach(function (key) { if (current[key]) params.set(key, current[key]); });
    params.set('limit', '25');
    if (cursor) params.set('cursor', cursor);
    return params.toString();
  }

  function renderAudit() {
    var host = el('audit-list');
    host.textContent = '';
    if (!cached.length) {
      var p = document.createElement('p');
      p.className = 'notice';
      p.textContent = 'No audit events match these filters.';
      host.appendChild(p);
      el('btn-audit-more').hidden = true;
      return;
    }
    var table = document.createElement('table');
    table.className = 'data-table';
    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['When', 'Event', 'Person', 'Application', 'Result', 'Risk', ''].forEach(function (title) {
      var th = document.createElement('th'); th.scope = 'col'; th.textContent = title; headRow.appendChild(th);
    });
    thead.appendChild(headRow); table.appendChild(thead);
    var tbody = document.createElement('tbody');
    cached.forEach(function (row) {
      var tr = document.createElement('tr');
      if (row.riskLevel === 'high') tr.className = 'audit-risk-high';
      else if (row.riskLevel === 'medium') tr.className = 'audit-risk-medium';
      var when = document.createElement('td'); when.className = 'mono'; when.textContent = fmtWhen(row.createdAt);
      var action = document.createElement('td'); action.textContent = ({ADMIN_LOGIN_SUCCESS:'Admin sign-in',LOGIN_SUCCESS:'Sign-in',ACCOUNT_LOGIN_SUCCESS:'Account sign-in',MFA_VERIFIED:'Identity verified',OIDC_AUTHORIZATION_SUCCESS:'Application access',LOGIN_FAILED:'Sign-in failed',ADMIN_LOGIN_FAILED:'Admin sign-in failed'})[row.action] || row.action.toLowerCase().replace(/_/g,' ');
      var user = document.createElement('td'); user.textContent = row.username || '-';
      if (row.subjectUsername && row.subjectUsername !== row.username) {
        var subject = document.createElement('div'); subject.className = 'cell-muted'; subject.textContent = 'subject: ' + row.subjectUsername; user.appendChild(subject);
      }
      var source = document.createElement('td'); source.textContent = row.clientId ? (window.AuthVisibility ? window.AuthVisibility.appName(row.clientId).split(' · ')[0] : row.clientId) : '${displayName}';
      var outcome = document.createElement('td'); outcome.textContent = row.outcome || (row.success ? 'success' : 'failure');
      var risk = document.createElement('td'); risk.textContent = row.riskLevel || 'Not assessed';
      var actions = document.createElement('td');
      var details = document.createElement('button'); details.type = 'button'; details.className = 'secondary mini'; details.textContent = 'Details'; details.setAttribute('aria-label','Event details for '+row.action+' at '+fmtWhen(row.createdAt));
      actions.appendChild(details);
      [when, action, user, source, outcome, risk, actions].forEach(function (cell) { tr.appendChild(cell); });
      tbody.appendChild(tr);
      var detailRow = document.createElement('tr'); detailRow.hidden = true;
      var detailCell = document.createElement('td'); detailCell.colSpan = 7; detailCell.className = 'audit-detail';
      var facts={riskLevel:row.riskLevel,action:row.action,id:row.id,category:row.category,eventKind:row.eventKind,actorType:row.actorType,targetId:row.targetId,clientId:row.clientId,providerSid:row.providerSid,ipAddress:row.ipAddress,userAgent:row.userAgent};
      var recorded=document.createElement('dl');recorded.className='config-list';
      var labels={riskLevel:'Review risk',action:'Recorded action',id:'Event ID',category:'Category',eventKind:'Event type',actorType:'Actor type',targetId:'Target',clientId:'Application',providerSid:'Application session',ipAddress:'Source IP',userAgent:'Client description'};var unrecorded=[];
      Object.keys(facts).forEach(function(key){if(facts[key]==null||facts[key]===''){unrecorded.push(labels[key]);return;}var line=document.createElement('div');line.className='config-row';var name=document.createElement('dt');name.textContent=labels[key];var value=document.createElement('dd');value.textContent=String(facts[key]);line.appendChild(name);line.appendChild(value);recorded.appendChild(line);});detailCell.appendChild(recorded);
      if(unrecorded.length){var absent=document.createElement('p');absent.className='notice';absent.textContent='Not recorded for this event: '+unrecorded.join(', ')+'.';detailCell.appendChild(absent);}
      var extra=document.createElement('pre');extra.className='audit-detail';
      try {var parsed=row.details?JSON.parse(row.details):{};extra.textContent=JSON.stringify(parsed,null,2);} catch {extra.textContent=row.details || 'No additional details recorded';}
      detailCell.appendChild(extra);
      var gaps=document.createElement('p');gaps.className='notice';gaps.textContent=(row.missingEvidence || []).length?'Evidence missing: '+row.missingEvidence.join(', ')+'. Historical events are preserved; missing evidence cannot be reconstructed.':'Source evidence captured. Other fields depend on the event type.';detailCell.appendChild(gaps);
      details.setAttribute('aria-haspopup','dialog');
      detailRow.appendChild(detailCell); tbody.appendChild(detailRow);
      details.addEventListener('click', function () {
        if(window.HomeAdmin){window.HomeAdmin.openEvent(detailCell);return;}
        detailRow.hidden = !detailRow.hidden;
        details.setAttribute('aria-expanded',String(!detailRow.hidden));
        details.textContent = detailRow.hidden ? 'Details' : 'Hide';
      });
    });
    table.appendChild(tbody); host.appendChild(table);
    el('btn-audit-more').hidden = !nextCursor;
  }

  function loadAudit(append) {
    if(append && auditPending)return;
    var generation=++auditGeneration;
    if(!append){appliedFilters=filters();cached=[];nextCursor=null;}
    var cursor=append?nextCursor:null;auditPending=true;el('btn-audit-more').disabled=true;
    api('GET','/admin/api/audit?'+queryString(cursor)).then(function(data){
      if(generation!==auditGeneration)return;
      var seen=new Set(cached.map(function(x){return x.id;}));cached=cached.concat((data.events||[]).filter(function(x){return !seen.has(x.id);}));nextCursor=data.nextCursor||null;renderAudit();
    }).catch(function(error){if(generation===auditGeneration)setStatus(error.message,true);}).finally(function(){if(generation===auditGeneration){auditPending=false;el('btn-audit-more').disabled=false;}});
  }

  function exportAudit(format) {
    fetch('/admin/api/audit/export', {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: format, filters: appliedFilters || filters() })
    }).then(function (response) {
      if (!response.ok) return response.json().then(function (data) { throw new Error(data.detail || data.error || 'Export failed'); });
      return response.blob().then(function (blob) {
        var url = URL.createObjectURL(blob); var link = document.createElement('a');
        link.href = url; link.download = 'auth-audit.' + (format === 'csv' ? 'csv' : 'ndjson');
        document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
      });
    }).catch(function (error) { setStatus(error.message, true); });
  }

  el('btn-audit-refresh').addEventListener('click', function () { loadAudit(false); });
  el('btn-audit-more').addEventListener('click', function () { if (nextCursor) loadAudit(true); });
  el('btn-audit-csv').addEventListener('click', function () { exportAudit('csv'); });
  el('btn-audit-ndjson').addEventListener('click', function () { exportAudit('ndjson'); });
  document.addEventListener('authmgr:show-audit', function () { loadAudit(false); });
})();

/* ---- Sign-in appearance (branding editor) ---------------------------------- */
(function () {
  var THEME_FIELDS = [
    ['pageBackground', 'Page background', '#ffffff'],
    ['cardBackground', 'Card background', '#ffffff'],
    ['borderColor', 'Borders', '#e4e4e7'],
    ['textColor', 'Text', '#09090b'],
    ['mutedTextColor', 'Muted text', '#71717a'],
    ['accentColor', 'Accent', '#18181b'],
    ['accentText', 'Accent text', '#fafafa']
  ];
  var PALETTE = [
    ['logo', 'Logo'],
    ['heading', 'Heading'],
    ['markdown', 'Text (Markdown)'],
    ['divider', 'Divider'],
    ['footer', 'Footer note']
  ];
  var BLOCK_LABELS = {
    logo: 'Logo', heading: 'Heading', markdown: 'Text (Markdown)',
    loginForm: 'Sign-in Form', divider: 'Divider', footer: 'Footer note'
  };

  var state = { clients: [], profiles: [], current: 'default', doc: null, selected: null };
  var previewTimer = null;
  var CONTRAST_DEFAULTS = {
    light: { cardBackground: '#ffffff', textColor: '#09090b', mutedTextColor: '#71717a', accentColor: '#18181b', accentText: '#fafafa' },
    dark: { cardBackground: '#09090b', textColor: '#fafafa', mutedTextColor: '#a1a1aa', accentColor: '#fafafa', accentText: '#09090b' }
  };

  function expandHex(value) {
    return value.length === 4 ? '#' + value[1] + value[1] + value[2] + value[2] + value[3] + value[3] : value;
  }
  function contrastRatio(foreground, background) {
    var luminance = function (value) {
      var hex = expandHex(value).slice(1);
      var channels = [0, 2, 4].map(function (offset) {
        var channel = parseInt(hex.slice(offset, offset + 2), 16) / 255;
        return channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
    };
    var a = luminance(foreground), b = luminance(background);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  }
  function contrastWarnings() {
    var theme = state.doc.theme || {};
    var warnings = [];
    ['light', 'dark'].forEach(function (mode) {
      var defaults = CONTRAST_DEFAULTS[mode];
      var card = theme.cardBackground || defaults.cardBackground;
      [
        ['Text', theme.textColor || defaults.textColor, card],
        ['Muted text', theme.mutedTextColor || defaults.mutedTextColor, card],
        ['Accent text', theme.accentText || defaults.accentText, theme.accentColor || defaults.accentColor]
      ].forEach(function (pair) {
        var ratio = contrastRatio(pair[1], pair[2]);
        if (ratio < 4.5) warnings.push(pair[0] + ' is ' + ratio.toFixed(2) + ':1 in ' + mode + ' mode. At least 4.5:1 is required.');
      });
    });
    return warnings;
  }
  function renderContrastNotice(host) {
    var existing = host.querySelector('[data-contrast-notice]');
    if (existing) existing.remove();
    var notice = document.createElement('p');
    notice.setAttribute('data-contrast-notice', 'true');
    var warnings = contrastWarnings();
    if (warnings.length) {
      notice.className = 'error'; notice.setAttribute('role', 'alert');
      notice.textContent = 'Cannot publish: ' + warnings.join(' ');
    } else {
      notice.className = 'notice';
      notice.textContent = 'Text and button colors meet 4.5:1 contrast in light and dark modes.';
    }
    host.appendChild(notice);
  }

  function newId(type) {
    var random = '';
    for (var i = 0; i < 10; i++) random += Math.floor(Math.random() * 16).toString(16);
    return 'blk-' + type.slice(0, 4) + '-' + random;
  }

  function makeBlock(type) {
    switch (type) {
      case 'heading': return { id: newId(type), type: type, text: 'New heading' };
      case 'markdown': return { id: newId(type), type: type, markdown: 'New text.' };
      case 'footer': return { id: newId(type), type: type, text: 'Footer note.' };
      case 'logo': return { id: newId(type), type: type, url: '', alt: 'Application logo', heightPx: 48 };
      default: return { id: newId(type), type: 'divider' };
    }
  }

  function ensureLoginForm() {
    var hasForm = state.doc.blocks.some(function (block) { return block.type === 'loginForm'; });
    if (!hasForm) state.doc.blocks.push({ id: newId('login'), type: 'loginForm' });
  }

  function renderProfileSelect() {
    var select = el('profile-select');
    select.textContent = '';
    state.clients.forEach(function (clientId) {
      var option = document.createElement('option');
      option.value = clientId;
      option.textContent = clientId === 'default' ? 'Default (all apps)' : clientId +
        (state.profiles.indexOf(clientId) >= 0 ? '' : ' (not customized)');
      select.appendChild(option);
    });
    select.value = state.current;
  }

  function blockHint(block) {
    switch (block.type) {
      case 'heading': return block.text;
      case 'markdown': return block.markdown.replace(/\\s+/g, ' ').slice(0, 70);
      case 'footer': return block.text;
      case 'logo': return block.alt || '(no alt text)';
      case 'loginForm': return 'Username - password - verification - submit';
      default: return '';
    }
  }

  function renderCanvas() {
    var canvas = el('canvas');
    canvas.textContent = '';
    state.doc.blocks.forEach(function (block, index) {
      var row = document.createElement('div');
      row.className = 'block-row' + (block.id === state.selected ? ' selected' : '');
      row.draggable = true;
      row.setAttribute('data-id', block.id);

      var label = document.createElement('div');
      label.className = 'label';
      var title = document.createElement('div');
      title.className = 'title';
      title.textContent = BLOCK_LABELS[block.type] || block.type;
      var hint = document.createElement('div');
      hint.className = 'hint';
      hint.textContent = blockHint(block);
      label.appendChild(title);
      label.appendChild(hint);

      var remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'remove';
      remove.setAttribute('aria-label', 'Delete ' + title.textContent);
      remove.textContent = '\\u00d7';
      if (block.type === 'loginForm') {
        remove.hidden = true;
        var tag = document.createElement('span');
        tag.className = 'required-tag';
        tag.textContent = 'fixed';
        row.appendChild(label);
        row.appendChild(tag);
      } else {
        row.appendChild(label);
        row.appendChild(remove);
        remove.addEventListener('click', function (event) {
          event.stopPropagation();
          state.doc.blocks.splice(index, 1);
          if (state.selected === block.id) state.selected = null;
          renderAll();
        });
      }

      row.addEventListener('click', function () {
        state.selected = block.id;
        renderAll();
      });
      row.addEventListener('dragstart', function (event) {
        row.classList.add('dragging');
        event.dataTransfer.setData('text/plain', block.id);
        event.dataTransfer.effectAllowed = 'move';
      });
      row.addEventListener('dragend', function () { row.classList.remove('dragging'); });
      row.addEventListener('dragover', function (event) {
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
      });
      row.addEventListener('drop', function (event) {
        event.preventDefault();
        var draggedId = event.dataTransfer.getData('text/plain');
        if (!draggedId || draggedId === block.id) return;
        var fromIndex = state.doc.blocks.findIndex(function (b) { return b.id === draggedId; });
        if (fromIndex < 0) return;
        var moved = state.doc.blocks.splice(fromIndex, 1)[0];
        var targetIndex = state.doc.blocks.findIndex(function (b) { return b.id === block.id; });
        state.doc.blocks.splice(targetIndex + (fromIndex < index ? 1 : 0), 0, moved);
        renderAll();
      });

      canvas.appendChild(row);
    });
    var loginCount = state.doc.blocks.filter(function (b) { return b.type === 'loginForm'; }).length;
    el('form-warning').hidden = loginCount === 1;
  }

  function field(labelText, input) {
    var wrap = document.createElement('div');
    wrap.className = 'field';
    var label = document.createElement('label');
    label.textContent = labelText;
    if (!input.id) input.id = 'property-' + Math.random().toString(36).slice(2); label.htmlFor = input.id;
    wrap.appendChild(label);
    wrap.appendChild(input);
    return wrap;
  }

  function textInput(value, maxLength, onInput) {
    var input = document.createElement('input');
    input.type = 'text';
    input.value = value || '';
    input.maxLength = maxLength;
    input.addEventListener('input', function () { onInput(input.value); });
    return input;
  }

  function renderProps() {
    var host = el('props');
    host.textContent = '';
    var title = el('props-title');
    var block = state.doc.blocks.find(function (b) { return b.id === state.selected; }) || null;

    if (!block) {
      title.textContent = 'Properties';
      host.appendChild(Object.assign(document.createElement('p'), { className: 'notice', textContent: 'Select a block to edit it.' }));
      renderThemeControls(host);
      return;
    }

    title.textContent = BLOCK_LABELS[block.type] || block.type;

    if (block.type === 'loginForm') {
      host.appendChild(Object.assign(document.createElement('p'), {
        className: 'notice',
        textContent: 'The sign-in form is fixed for security. Position it in the layout; its fields cannot be changed.'
      }));
    } else if (block.type === 'divider') {
      host.appendChild(Object.assign(document.createElement('p'), { className: 'notice', textContent: 'A horizontal rule between content.' }));
    } else if (block.type === 'heading') {
      host.appendChild(field('Heading text', textInput(block.text, 120, function (value) { block.text = value.trim(); refreshRow(); })));
    } else if (block.type === 'footer') {
      var footerArea = document.createElement('textarea');
      footerArea.rows = 2;
      footerArea.maxLength = 200;
      footerArea.value = block.text;
      footerArea.addEventListener('input', function () { block.text = footerArea.value.trim(); refreshRow(); });
      host.appendChild(field('Footer note', footerArea));
    } else if (block.type === 'markdown') {
      var area = document.createElement('textarea');
      area.rows = 6;
      area.maxLength = 2000;
      area.value = block.markdown;
      area.addEventListener('input', function () { block.markdown = area.value; refreshRow(); });
      host.appendChild(field('Text (Markdown)', area));
      host.appendChild(Object.assign(document.createElement('p'), {
        className: 'notice',
        textContent: 'Bold, italics, links, and simple lists are supported. Scripts and images are stripped.'
      }));
    } else if (block.type === 'logo') {
      host.appendChild(field('Image URL (https)', textInput(block.url, 2048, function (value) { block.url = value.trim(); refreshRow(); })));
      host.appendChild(field('Alt text', textInput(block.alt, 160, function (value) { block.alt = value; refreshRow(); })));
      var height = document.createElement('input');
      height.type = 'number';
      height.min = '16'; height.max = '128';
      height.value = String(block.heightPx);
      height.addEventListener('input', function () {
        var parsed = parseInt(height.value, 10);
        if (Number.isFinite(parsed)) block.heightPx = Math.min(128, Math.max(16, parsed));
      });
      host.appendChild(field('Height (px, 16\\u2013128)', height));
    }

    function refreshRow() { renderCanvas(); schedulePreview(); }
    renderThemeControls(host);
  }

  function renderThemeControls(host) {
    var theme = state.doc.theme || {};
    var heading = document.createElement('h2');
    heading.textContent = 'Theme colors';
    heading.style.marginTop = '1rem';
    host.appendChild(heading);

    THEME_FIELDS.forEach(function (entry) {
      var key = entry[0], labelText = entry[1], fallback = entry[2];
      var row = document.createElement('div');
      row.className = 'color-row';
      var label = document.createElement('span');
      label.textContent = labelText;
      var picker = document.createElement('input');
      picker.type = 'color';
      var current = theme[key] || fallback;
      picker.value = current.length === 4 ? '#' + current[1] + current[1] + current[2] + current[2] + current[3] + current[3] : current;
      picker.addEventListener('input', function () {
        state.doc.theme = state.doc.theme || {};
        state.doc.theme[key] = picker.value.toLowerCase();
        renderContrastNotice(host);
        schedulePreview();
      });
      var clear = document.createElement('button');
      clear.type = 'button';
      clear.className = 'secondary';
      clear.style.padding = '.25rem .5rem';
      clear.style.fontSize = '.72rem';
      clear.textContent = 'default';
      clear.addEventListener('click', function () {
        if (state.doc.theme) delete state.doc.theme[key];
        picker.value = fallback;
        renderContrastNotice(host);
        schedulePreview();
      });
      row.appendChild(label);
      row.appendChild(picker);
      row.appendChild(clear);
      host.appendChild(row);
    });

    var radiusRow = document.createElement('div');
    radiusRow.className = 'color-row';
    var radiusLabel = document.createElement('span');
    radiusLabel.textContent = 'Corner radius';
    var radiusSelect = document.createElement('select');
    ['none', 'sm', 'md', 'lg'].forEach(function (value) {
      var option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      radiusSelect.appendChild(option);
    });
    radiusSelect.value = theme.radius || 'md';
    radiusSelect.addEventListener('change', function () {
      state.doc.theme = state.doc.theme || {};
      state.doc.theme.radius = radiusSelect.value;
      schedulePreview();
    });
    radiusRow.appendChild(radiusLabel);
    radiusRow.appendChild(radiusSelect);
    host.appendChild(radiusRow);
    renderContrastNotice(host);
  }

  function renderPalette() {
    var host = el('palette');
    host.textContent = '';
    PALETTE.forEach(function (entry) {
      var button = document.createElement('button');
      button.type = 'button';
      button.textContent = '+ ' + entry[1];
      button.addEventListener('click', function () {
        var block = makeBlock(entry[0]);
        var formIndex = state.doc.blocks.findIndex(function (b) { return b.type === 'loginForm'; });
        if (formIndex >= 0) state.doc.blocks.splice(formIndex, 0, block);
        else state.doc.blocks.push(block);
        state.selected = block.id;
        renderAll();
      });
      host.appendChild(button);
    });
  }

  function renderAll() {
    renderPalette();
    renderCanvas();
    renderProps();
    renderProfileSelect();
    el('branding-template').value = state.doc.template || 'split';
    renderStateCopy();
    schedulePreview();
  }

  function selectedStateCopy() {
    state.doc.stateCopy = state.doc.stateCopy || {};
    var kind = el('preview-kind').value || 'login';
    if (['login','change-password','error'].indexOf(kind) < 0) return {};
    state.doc.stateCopy[kind] = state.doc.stateCopy[kind] || {};
    return state.doc.stateCopy[kind];
  }

  function renderStateCopy() {
    var editable = ['login','change-password','error'].indexOf(el('preview-kind').value) >= 0;
    el('state-copy-heading').disabled = !editable; el('state-copy-body').disabled = !editable;
    var copy = selectedStateCopy();
    el('state-copy-heading').value = copy.heading || '';
    el('state-copy-body').value = copy.body || '';
  }

  function loadRevisions() {
    var revisionClient=state.current,revisionGeneration=profileGeneration;
    return api('GET', '/admin/api/profile/' + encodeURIComponent(revisionClient) + '/revisions').then(function (data) {
      if(revisionGeneration!==profileGeneration||revisionClient!==state.current)return;
      var host = el('branding-revisions'); host.textContent = '';
      var rows = data.revisions || [];
      if (!rows.length) { var empty = document.createElement('p'); empty.className = 'notice'; empty.textContent = 'No published revisions yet.'; host.appendChild(empty); return; }
      rows.forEach(function (revision, index) {
        var row = document.createElement('div'); row.className = 'block-row';
        var label = document.createElement('div'); label.className = 'label';
        var title = document.createElement('div'); title.className = 'title'; title.textContent = 'Revision ' + revision.revision;
        var hint = document.createElement('div'); hint.className = 'hint'; hint.textContent = fmtWhen(revision.publishedAt || revision.createdAt) + ' · ' + revision.createdBy;
        label.appendChild(title); label.appendChild(hint); row.appendChild(label);
        var stateTag = document.createElement('span'); stateTag.className = 'badge ' + (revision.status === 'published' ? 'ok' : ''); stateTag.textContent = revision.status; row.appendChild(stateTag);
        if (index > 0) {
          var restore = document.createElement('button'); restore.type = 'button'; restore.className = 'secondary mini'; restore.textContent = 'Restore'; row.appendChild(restore);
          restore.addEventListener('click', function () {
            requestImpact({ title: 'Republish sign-in appearance', description: 'Publish revision ' + revision.revision + ' again for the selected application. This replaces the currently published appearance.', confirmLabel: 'Republish revision', evidence: 'The previous revision remains in immutable history and this publication is audited.' }).then(function (decision) {
              if (!decision.confirmed) return;
              if(revisionGeneration!==profileGeneration||revisionClient!==state.current)throw new Error('The selected page changed. Reopen its history before restoring.');
              return api('POST', '/admin/api/profile/' + encodeURIComponent(revisionClient) + '/revisions/' + revision.revision + '/restore', {})
                .then(function () { setStatus('Revision restored.'); return Promise.all([loadProfile(state.current), loadRevisions()]); })
                .catch(function (error) { setStatus(error.message, true); });
            });
          });
        }
        host.appendChild(row);
      });
    }).catch(function (error) { setStatus(error.message, true); });
  }

  /* Preview: the draft is rendered server-side and served from a dedicated
     framed route (srcdoc cannot work under the console CSP). */
  var previewGeneration=0;
  function renderPreview() {
    if (!state.doc) return;
    var previewRequest=++previewGeneration,previewClient=state.current;
    var loginCount = state.doc.blocks.filter(function (b) { return b.type === 'loginForm'; }).length;
    if (loginCount !== 1) return;
    api('POST', '/admin/api/render', { doc: state.doc, kind: el('preview-kind').value, username: el('preview-username').value })
      .then(function (data) {
        if(previewRequest!==previewGeneration||previewClient!==state.current)return;
        if (data && data.url) el('preview').setAttribute('src', data.url);
        window.AuthCompletion.previewEvidence(data);
      })
      .catch(function () { if(previewRequest!==previewGeneration||previewClient!==state.current)return; el('preview').removeAttribute('src'); el('preview-evidence').textContent = 'Preview evidence unavailable. Check the username and directory, then refresh. No policy, session or recovery state was changed.'; });
  }
  function schedulePreview() {
    if (previewTimer) clearTimeout(previewTimer);
    previewTimer = setTimeout(renderPreview, 700);
  }

  var profileGeneration=0,loadedClient=null,cleanDocument='';var profileSelectionGeneration=0,discardPending=null;
  function profileStatus(message,bad){var label=el('branding-load-status');if(!label){label=document.createElement('p');label.id='branding-load-status';label.setAttribute('role','status');el('view-branding').querySelector('.view-head').after(label);}label.textContent=message;label.className=bad?'error':'filter-note';}
  function draftDirty(){return !!loadedClient && JSON.stringify(state.doc)!==cleanDocument;}
  function installProfile(clientId,doc,fresh){
    state.current=clientId;state.doc=doc||{version:1,titleSuffix:'${displayName}',template:'split',theme:{},blocks:[]};
    el('branding-template').value=state.doc.template||'split';ensureLoginForm();state.selected=null;renderAll();loadRevisions();
    loadedClient=clientId;cleanDocument=JSON.stringify(state.doc);el('btn-publish').disabled=false;el('btn-reset').disabled=false;
    profileStatus(fresh?'No custom page is saved yet. This new draft uses ${displayName} defaults until you publish.':'Page loaded. Changes are a draft until published.');
  }
// Local draft decisions use the same ${displayName} dialog as other Admin tasks.
function allowDiscard() {
  if (!draftDirty()) return Promise.resolve(true);
  if (discardPending) return discardPending;
  var option=Array.from(el('profile-select').options||[]).find(function(row){return row.value===state.current;});
  discardPending=requestImpact({title:'Discard draft changes',description:'The unsaved changes to '+(option?.textContent||'this page')+' will be discarded.',confirmLabel:'Discard changes',evidence:'The published page stays as it is.'})
    .then(function(decision){return decision.confirmed;})
    .finally(function(){discardPending=null;});
  return discardPending;
}
function loadProfile(clientId) {
  var selection=++profileSelectionGeneration;
  return allowDiscard().then(function(confirmed){
    if(selection!==profileSelectionGeneration)return;
    if(!confirmed){el('profile-select').value=state.current;return;}
    var generation=++profileGeneration;loadedClient=null;el('btn-publish').disabled=true;el('btn-reset').disabled=true;profileStatus('Loading sign-in page…');
    return api('GET','/admin/api/profile/'+encodeURIComponent(clientId)).then(function(data){
      if(generation!==profileGeneration||selection!==profileSelectionGeneration)return;
      if(data&&data.degraded)throw new Error('Stored page could not be validated. Publication is disabled.');
      installProfile(clientId,data&&data.doc,false);
    }).catch(function(error){
      if(generation!==profileGeneration||selection!==profileSelectionGeneration)return;
      if(error.status===404){installProfile(clientId,null,true);return;}
      loadedClient=null;el('btn-publish').disabled=true;el('btn-reset').disabled=true;profileStatus('Page could not be loaded. '+error.message,true);
    });
  });
}

  window.addEventListener('beforeunload',function(event){if(draftDirty()){event.preventDefault();event.returnValue='';}});
  el('profile-select').addEventListener('change',function(event){loadProfile(event.target.value);});
  el('branding-template').addEventListener('change', function () { state.doc.template = el('branding-template').value; schedulePreview(); });
  el('preview-kind').addEventListener('change', function () { renderStateCopy(); renderPreview(); });
  el('state-copy-heading').addEventListener('input', function () {
    var copy = selectedStateCopy();
    if (el('state-copy-heading').value) copy.heading = el('state-copy-heading').value; else delete copy.heading;
    schedulePreview();
  });
  el('state-copy-body').addEventListener('input', function () {
    var copy = selectedStateCopy();
    if (el('state-copy-body').value) copy.body = el('state-copy-body').value; else delete copy.body;
    schedulePreview();
  });

  el('btn-preview').addEventListener('click', function () {
    renderPreview();
    setStatus('Preview refreshed.');
  });

  el('btn-publish').addEventListener('click', function () {
    if(!loadedClient || loadedClient!==state.current){setStatus('Load this page successfully before publishing.',true);return;}
    var publishClient=loadedClient,publishDoc=JSON.parse(JSON.stringify(state.doc)),publishGeneration=profileGeneration;
    var loginCount = state.doc.blocks.filter(function (b) { return b.type === 'loginForm'; }).length;
    if (loginCount !== 1) {
      setStatus('The layout needs exactly one Sign-in Form block.', true);
      return;
    }
    api('PUT', '/admin/api/profile/' + encodeURIComponent(publishClient), { doc: publishDoc })
      .then(function () {
        if(publishGeneration!==profileGeneration || publishClient!==loadedClient)return;cleanDocument=JSON.stringify(publishDoc);
        setStatus('Published for "' + state.current + '". Live within ~30 seconds.');
        return Promise.all([api('GET', '/admin/api/clients').then(refreshProfileLists).catch(function () {}), loadRevisions()]);
      })
      .catch(function (error) { setStatus(error.message, true); });
  });

  el('btn-reset').addEventListener('click', function () {
    if(!loadedClient){setStatus('Load this page before resetting its draft.',true);return;}
    var selection=++profileSelectionGeneration;
    return allowDiscard().then(function(confirmed){
      if(!confirmed||selection!==profileSelectionGeneration)return;
      state.doc={version:1,titleSuffix:'${displayName}',template:'split',theme:{},blocks:[]};
      ensureLoginForm();state.selected=null;renderAll();setStatus('Draft reset to the ${displayName} default. Publish when ready.');
    });
  });

  function refreshProfileLists(data) {
    state.clients = data.clients || [];
    state.profiles = data.profiles || [];
    renderProfileSelect();
  }

  var brandingLoaded=false;
  function initializeBranding(){if(brandingLoaded)return;brandingLoaded=true;
  api('GET', '/admin/api/session')
    .then(function (session) {
      el('whoami').textContent = 'Signed in as ' + session.username;
      return api('GET', '/admin/api/clients');
    })
    .then(function (data) {
      refreshProfileLists(data);
      var preferred = state.profiles.indexOf('default') >= 0 ? 'default' : state.clients[0] || 'default';
      loadProfile(preferred);
    })
    .catch(function (error) { setStatus(error.message, true); });

  }
  document.addEventListener('authmgr:show-branding', function () {
    initializeBranding();schedulePreview();
  });
})();
`;

const accountLinksUi = require('./application-account-links-ui.cjs');
if (exports.ADMIN_EDITOR_HTML.split('<button id="btn-view-clients"').length !== 2 || exports.ADMIN_EDITOR_HTML.split('<section id="view-clients"').length !== 2) throw new Error('Account links UI anchor changed');
exports.ADMIN_EDITOR_HTML = exports.ADMIN_EDITOR_HTML.replace('<button id="btn-view-clients"', accountLinksUi.navigation + '<button id="btn-view-clients"').replace('<section id="view-clients"', accountLinksUi.view + '<section id="view-clients"');
const accountLinksViewAnchor = "    clients: { section: 'view-clients'";
if (exports.ADMIN_JS.split(accountLinksViewAnchor).length !== 2) throw new Error('Account links view anchor changed');
exports.ADMIN_JS = exports.ADMIN_JS.replace(accountLinksViewAnchor, "    'account-links': { section: 'view-account-links', button: 'btn-view-account-links', event: 'authmgr:show-account-links' },\n" + accountLinksViewAnchor) + accountLinksUi.javascript;

const visibilityUi = require('./admin-visibility-ui.cjs');
exports.ADMIN_CSS += visibilityUi.css;
exports.ADMIN_EDITOR_HTML = exports.ADMIN_EDITOR_HTML.replace('<button id="btn-view-identity"', visibilityUi.navigation + '<button id="btn-view-identity"').replace('<section id="view-identity"', visibilityUi.view + '<section id="view-identity"').replace('<div id="dash-editor" hidden></div>', '<div id="dash-editor" hidden></div><div id="live-security-summary"></div>').replace('<div id="sessions-list"></div>', '<div id="sessions-list"></div><div id="live-session-evidence"></div>').replace('<div id="admin-policy" class="policy-stack" aria-busy="true"></div>', '<div id="admin-policy" class="policy-stack" aria-busy="true"></div><div id="live-mfa-policy"></div>').replace('<label>IP address <input id="audit-ip"', '<select id="audit-client" aria-label="Filter application"><option value="">All applications</option></select><select id="audit-category" aria-label="Filter category"><option value="">All categories</option><option value="authentication">Authentication</option></select><label>IP address <input id="audit-ip"');
exports.ADMIN_JS = exports.ADMIN_JS.replace("    identity: { section: 'view-identity'", "    system: { section: 'view-system', button: 'btn-view-system', event: 'authmgr:show-system' },\n    identity: { section: 'view-identity'") + visibilityUi.javascript;

const completionUi = require('./admin-completion-ui.cjs');
exports.ADMIN_CSS += completionUi.css;
exports.ADMIN_EDITOR_HTML = exports.ADMIN_EDITOR_HTML.replace('<div id="sessions-list"></div>', completionUi.sessionsHtml + '<div id="sessions-list"></div>').replace('<option value="error">Error</option></select>', '<option value="error">Error</option>' + completionUi.previewOptions + '</select>').replace('<h2>Copy for selected preview state</h2>', completionUi.previewHtml + '<h2>Copy for selected preview state</h2>');
exports.ADMIN_JS += completionUi.javascript;

const experience=require('./admin-experience.cjs');exports.ADMIN_CSS+=experience.css;exports.ADMIN_EDITOR_HTML=experience.html(exports.ADMIN_EDITOR_HTML);exports.ADMIN_JS+=experience.javascript;

const operationalUi=require('./admin-operations-ui.cjs');
exports.ADMIN_EDITOR_HTML=exports.ADMIN_EDITOR_HTML.replace('</main>',operationalUi.html+'</main>')
 .replace('<div class="home-toolbar">','<div class="home-toolbar"><button id="btn-view-history" class="secondary" type="button">History</button><button id="btn-view-alerts" class="secondary" type="button">Alerts</button>')
 .replace('Operations</h2><div class="home-setting-list home-task-list">','Operations</h2><div class="home-setting-list home-task-list"><button class="home-task-link" type="button" data-home-route="history"><span><strong>History</strong><small>Recorded sign-ins and sampled sessions</small></span><span aria-hidden="true">→</span></button><button class="home-task-link" type="button" data-home-route="alerts"><span><strong>Alerts</strong><small>Conditions, incidents and notification rules</small></span><span aria-hidden="true">→</span></button>');
exports.ADMIN_CSS+=operationalUi.css;
exports.ADMIN_JS+=operationalUi.javascript;

const usability=require('./admin-usability-ui.cjs');
exports.ADMIN_EDITOR_HTML=usability.html(exports.ADMIN_EDITOR_HTML);
exports.ADMIN_CSS+=usability.css;
exports.ADMIN_JS=usability.script(exports.ADMIN_JS);

const peopleApps=require('./admin-people-apps-ui.cjs');
exports.ADMIN_EDITOR_HTML=peopleApps.html(exports.ADMIN_EDITOR_HTML);
exports.ADMIN_CSS+=peopleApps.css;
exports.ADMIN_JS=peopleApps.script(exports.ADMIN_JS);

const sessionUi=require('./session-controls-ui.cjs');
exports.ADMIN_CSS+=sessionUi.style;
exports.ADMIN_EDITOR_HTML=exports.ADMIN_EDITOR_HTML.replace('Manage</h2><div class="home-setting-list home-task-list">','Manage</h2><div class="home-setting-list home-task-list"><button type="button" class="home-task-link" data-open-session-settings><span><strong>Sign-in &amp; sessions</strong><small>Verification intervals, remembered sign-ins and application requirements</small></span><span aria-hidden="true">→</span></button>').replace('Manage applications, appearance and monitoring. Service-wide configuration is available to view.','Manage sign-in, sessions, applications, appearance and monitoring. Infrastructure configuration is available to view.').replace('</main>',sessionUi.adminMarkup()+'</main>');
exports.ADMIN_JS+='\n('+sessionUi.adminScript.toString()+')(api,requestImpact);';
