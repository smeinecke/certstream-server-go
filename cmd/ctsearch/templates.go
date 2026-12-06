package main

import "html/template"

const pageClose = `</main></div></body></html>`

var headTpl = template.Must(template.New("head").Funcs(template.FuncMap{"cssver": cssVerShort}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ctsearch</title>
<script>
(function(){
var root=document.documentElement,key='ctsearch-theme';
function stored(){try{var v=localStorage.getItem(key);return v==='dark'||v==='light'?v:null}catch(e){return null}}
function preferred(){return window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'}
function current(){return stored()||preferred()}
function paintLabels(t){
var labels=document.querySelectorAll('[data-theme-label]');
for(var i=0;i<labels.length;i++)labels[i].textContent=t==='dark'?'Dark':'Light';
var buttons=document.querySelectorAll('[data-theme-toggle]');
for(var j=0;j<buttons.length;j++)buttons[j].setAttribute('aria-pressed',t==='dark'?'true':'false');
var sun=document.querySelectorAll('[data-icon-sun]'),moon=document.querySelectorAll('[data-icon-moon]');
for(var k=0;k<sun.length;k++)sun[k].classList.toggle('hidden',t!=='dark');
for(var l=0;l<moon.length;l++)moon[l].classList.toggle('hidden',t==='dark');
}
function apply(t){root.classList.toggle('dark',t==='dark');root.style.colorScheme=t;paintLabels(t)}
apply(current());
window.toggleCtTheme=function(){
var next=root.classList.contains('dark')?'light':'dark';
apply(next);
try{localStorage.setItem(key,next)}catch(e){}
};
document.addEventListener('DOMContentLoaded',function(){paintLabels(current())});
if(window.matchMedia){
var mq=window.matchMedia('(prefers-color-scheme: dark)');
var changed=function(){if(!stored())apply(current())};
if(mq.addEventListener)mq.addEventListener('change',changed);
else if(mq.addListener)mq.addListener(changed);
}
})();
</script>
<script>
// generic client-side table sorting: any th[data-sort] becomes click-sortable.
// cells provide exact numeric values via td[data-v] (display text is often
// humanized); falling back to cell text otherwise. sort state persists per
// table+column in localStorage so it survives the logs page meta refresh.
(function(){
function cellVal(td){
if(!td)return{v:'',n:false,missing:true};
var dv=td.getAttribute('data-v');
if(dv!==null&&dv!==''){var f=parseFloat(dv);if(!isNaN(f))return{v:f,n:true,missing:false}}
return{v:td.textContent.trim(),n:false,missing:false};
}
function applySort(tbl,col,dir){
var tbody=tbl.tBodies[0];if(!tbody)return;
var rows=[].slice.call(tbody.rows);
var mul=dir==='desc'?-1:1;
rows.sort(function(a,b){
var ca=cellVal(a.cells[col]),cb=cellVal(b.cells[col]);
if(ca.missing&&cb.missing)return 0;
if(ca.missing)return 1;
if(cb.missing)return -1;
if(ca.n&&cb.n)return(ca.v-cb.v)*mul;
var x=String(ca.v),y=String(cb.v);
return x<y?-mul:x>y?mul:0;
});
rows.forEach(function(r){tbody.appendChild(r)});
var ths=tbl.querySelectorAll('th[data-sort]');
ths.forEach(function(th,i){
var base=th.getAttribute('data-label')||th.textContent.replace(/[\u25B2\u25BC\s]+$/,'');
if(!th.getAttribute('data-label'))th.setAttribute('data-label',base);
th.textContent=base+(i===col?(dir==='desc'?' \u25BC':' \u25B2'):'');
th.setAttribute('aria-sort',i===col?(dir==='desc'?'descending':'ascending'):'none');
});
}
function key(tbl,col){var id=tbl.id||tbl.closest('section')?.getAttribute('aria-labelledby')||'t';return'sort:'+location.pathname+':'+id+':'+col}
function arm(){
document.querySelectorAll('th[data-sort]').forEach(function(th){
var tbl=th.closest('table');if(!tbl)return;
var col=th.cellIndex;
th.style.cursor='pointer';
th.setAttribute('role','button');
th.setAttribute('tabindex','0');
function activate(){
var aria=th.getAttribute('aria-sort');
var next;
if(aria==='descending')next='asc';
else if(aria==='ascending')next='desc';
else next=th.getAttribute('data-sort')==='desc'?'desc':'asc';
applySort(tbl,col,next);
try{localStorage.setItem(key(tbl,col),next)}catch(e){}
}
if(!th.getAttribute('data-armed')){
th.setAttribute('data-armed','1');
th.addEventListener('click',activate);
th.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();activate()}});
// restore persisted sort on load
try{
var stored=localStorage.getItem(key(tbl,col));
if(stored)applySort(tbl,col,stored);
else if(th.hasAttribute('data-default'))applySort(tbl,col,th.getAttribute('data-sort')||'asc');
}catch(e){}
}
});
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',arm);
else arm();
})();
</script>
<base href="{{.Base}}"><link rel="stylesheet" href="app.css?v={{cssver}}"></head>
<body class="bg-slate-100 font-sans text-base text-slate-900 antialiased dark:bg-slate-950 dark:text-slate-100">
<a href="#content" class="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-3 focus:z-50 focus:rounded-xl focus:bg-blue-600 focus:px-4 focus:py-2 focus:font-bold focus:text-white">Skip to content</a>
<div class="min-h-screen">
<header class="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur dark:border-slate-800 dark:bg-slate-900/90">
<div class="mx-auto flex min-h-16 max-w-7xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2">
<a href="" class="flex items-center gap-3 text-slate-950 no-underline dark:text-white" aria-label="ctsearch home">
<span class="grid h-9 w-9 place-items-center rounded-xl bg-blue-600 font-black text-white">ct</span>
<span class="text-lg font-black tracking-tight">ctsearch</span>
</a>
<nav class="order-3 flex w-full items-center gap-1 overflow-x-auto pb-1 text-sm font-semibold md:order-none md:w-auto md:pb-0" aria-label="Primary">
<a class="{{if eq .Active "search"}}rounded-lg bg-blue-50 px-3 py-2 text-blue-700 no-underline dark:bg-blue-950 dark:text-blue-200{{else}}rounded-lg px-3 py-2 text-slate-600 no-underline hover:bg-slate-100 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white{{end}}"{{if eq .Active "search"}} aria-current="page"{{end}} href="">Search</a>
<a class="{{if eq .Active "stats"}}rounded-lg bg-blue-50 px-3 py-2 text-blue-700 no-underline dark:bg-blue-950 dark:text-blue-200{{else}}rounded-lg px-3 py-2 text-slate-600 no-underline hover:bg-slate-100 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white{{end}}"{{if eq .Active "stats"}} aria-current="page"{{end}} href="stats">Stats</a>
<a class="{{if eq .Active "logs"}}rounded-lg bg-blue-50 px-3 py-2 text-blue-700 no-underline dark:bg-blue-950 dark:text-blue-200{{else}}rounded-lg px-3 py-2 text-slate-600 no-underline hover:bg-slate-100 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white{{end}}"{{if eq .Active "logs"}} aria-current="page"{{end}} href="logs">Logs</a>
<a class="{{if eq .Active "ca"}}rounded-lg bg-blue-50 px-3 py-2 text-blue-700 no-underline dark:bg-blue-950 dark:text-blue-200{{else}}rounded-lg px-3 py-2 text-slate-600 no-underline hover:bg-slate-100 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white{{end}}"{{if eq .Active "ca"}} aria-current="page"{{end}} href="ca">CA issuers</a>
<a class="rounded-lg px-3 py-2 text-slate-600 no-underline hover:bg-slate-100 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white" href="openapi.yaml">API</a>
</nav>
<div class="ml-auto flex items-center gap-3">
{{if .Compact}}<form method="get" action="search" class="hidden items-center gap-2 md:flex" role="search">
<label class="sr-only" for="nav-q">Certificate search query</label>
<input id="nav-q" type="text" name="q" value="{{.Query}}" autocomplete="off" spellcheck="false" placeholder="search certificates" class="box-border h-9 w-52 rounded-xl border border-slate-200/80 bg-white px-3 font-mono text-sm text-slate-950 shadow-none outline-none transition placeholder:text-slate-400 focus:border-blue-400/70 focus:ring-2 focus:ring-blue-500/15 dark:border-slate-700/70 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-blue-400/70 dark:focus:ring-blue-400/20">
</form>{{end}}
<button type="button" data-theme-toggle onclick="toggleCtTheme()" class="flex items-center justify-center rounded-full border-none bg-white/85 p-2.5 text-sm font-semibold text-slate-700 shadow-sm ring-1 ring-slate-950/5 transition hover:bg-blue-50/80 hover:ring-blue-600/15 focus:outline-none focus:ring-4 focus:ring-blue-500/15 dark:bg-slate-800/75 dark:text-slate-200 dark:shadow-black/20 dark:ring-white/10 dark:hover:bg-slate-700/80 dark:hover:ring-blue-400/25 dark:focus:ring-blue-400/20"aria-label="toggle color theme"><svg data-icon-sun class="hidden h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg><svg data-icon-moon class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg><span data-theme-label class="sr-only">Auto</span></button>
</div>
</div>
</header>
<main id="content" class="mx-auto max-w-7xl space-y-6 px-4 py-6">
`))

var searchPanelTpl = template.Must(template.New("searchpanel").Parse(`<section class="ui-card overflow-hidden" aria-labelledby="search-title">
<div class="border-b border-slate-200 bg-gradient-to-r from-blue-50 via-white to-cyan-50 px-6 py-6 dark:border-slate-800 dark:from-blue-950/50 dark:via-slate-900 dark:to-cyan-950/30">
<div class="flex flex-wrap items-start justify-between gap-4">
<div>
<div class="text-sm font-extrabold uppercase tracking-[0.14em] text-blue-700 dark:text-blue-300">Certificate transparency search</div>
<h1 id="search-title" class="mt-2 text-3xl font-black tracking-tight text-slate-950 dark:text-white">Search certificate transparency data</h1>
<p class="mt-2 max-w-2xl text-base leading-7 text-slate-600 dark:text-slate-300">Domain, issuer, key identifier, validity window, hostname inventory, and live watch queries.</p>
</div>
<button type="button" data-help-open class="ui-btn">Query syntax</button>
</div>
</div>
<form method="get" action="search" class="space-y-4 px-6 py-5" role="search">
<div class="flex flex-col gap-3 lg:flex-row">
<label class="relative min-w-0 flex-1">
<span class="sr-only">search query</span>
<span aria-hidden="true" class="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 font-mono text-slate-400">/</span>
<input type="text" name="q" value="{{.Query}}" autofocus autocomplete="off" spellcheck="false" placeholder="example.com | %.example.com | issuer: | eku: | aki: | exp&lt;30d ..." class="ui-input pl-10">
</label>
<button type="submit" class="ui-btn-primary h-12 shrink-0 px-7 text-base">Search</button>
</div>
<div class="flex flex-wrap items-center gap-2">
<label class="ui-chip" title="row searches: collapse precert/leaf pairs&#10;names: fold to registrable domains"><input type="checkbox" name="dedup" value="1"{{if .Dedup}} checked{{end}} class="h-4 w-4 rounded border border-slate-300 accent-blue-600 dark:border-slate-600"> dedup</label>
<label class="ui-chip" title="keep the stream open and append new matches as they are ingested (SSE only)"><input type="checkbox" name="watch" value="1"{{if .Watch}} checked{{end}} class="h-4 w-4 rounded border border-slate-300 accent-blue-600 dark:border-slate-600"> watch</label>
<label class="ui-chip" title="hide expired certificates"><input type="checkbox" name="noexp" value="1"{{if .Noexp}} checked{{end}} class="h-4 w-4 rounded border border-slate-300 accent-blue-600 dark:border-slate-600"> hide expired</label>
<span class="mx-2 hidden h-5 w-px bg-slate-200 dark:bg-slate-700 sm:block" aria-hidden="true"></span>
<span class="text-sm font-medium text-slate-500 dark:text-slate-400">press <kbd class="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-sm dark:border-slate-700 dark:bg-slate-800">/</kbd> to focus search</span>
</div>
</form>
<div class="border-t border-slate-200 px-6 py-4 text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">
combine terms with spaces: <code class="font-mono text-slate-700 dark:text-slate-200">example.com issuer:encrypt eku:serverAuth exp&lt;30d</code>
<div class="mt-2 flex flex-wrap gap-x-3 gap-y-1">try:
<a class="ui-link" href="search?q=example.com">example.com</a>
<a class="ui-link" href="search?q=%25.example.com">%.example.com</a>
<a class="ui-link" href="search?q=hosts%3Aexample.com">hosts:example.com</a>
<a class="ui-link" href="search?q=issuer%3Aencrypt+exp%3C30d">issuer:encrypt exp&lt;30d</a>
<a class="ui-link" href="search?q=wildcard%3A">wildcard:</a>
</div>
</div>
<div id="help" class="fixed inset-0 z-50 hidden overflow-y-auto bg-slate-950/50 p-4 backdrop-blur-sm" role="dialog" aria-modal="true" aria-labelledby="help-title">
<div class="mx-auto my-[4vh] max-w-5xl rounded-3xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-700 dark:bg-slate-900">
<div class="flex items-start justify-between gap-4">
<div><h2 id="help-title" class="text-xl font-black tracking-tight">Query syntax</h2><p class="mt-1 text-sm ui-muted">Space-separated terms are ANDed. Values with spaces can be quoted.</p></div>
<button type="button" data-help-close class="ui-btn px-3" aria-label="close query syntax">&times;</button>
</div>
<div class="tw mt-5 rounded-2xl border border-slate-200 dark:border-slate-800"><table class="ui-table">
<tbody>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">example.com</td><td class="ui-td">name + all subdomains</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">%.example.com</td><td class="ui-td">subdomains only (any depth)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">% / *</td><td class="ui-td">wildcards anywhere: <code>foo%</code>, <code>%brand%</code>, <code>*.foo.*</code></td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">a.com b.com</td><td class="ui-td">AND terms - certs covering both names; quote values with spaces: <code>issuer:"Let's Encrypt"</code></td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">names:&lt;filter&gt;</td><td class="ui-td">distinct names matching a domain filter</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">hosts:&lt;domain&gt;</td><td class="ui-td">per-hostname inventory: certs, first/last seen, last expiry (no dedup/noexp)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">domain:&lt;d&gt;</td><td class="ui-td">match the root_domain field (eTLD+1)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">issuer:&lt;ca&gt;</td><td class="ui-td">issuer DN substring (case-insensitive)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">aki: / ski:&lt;hex&gt;</td><td class="ui-td">authority / subject key id, any hex form</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">eku:&lt;purpose&gt;</td><td class="ui-td">extended key usage: serverAuth, clientAuth, codeSigning, ...</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">fp:&lt;sha256&gt;</td><td class="ui-td">fingerprint exact</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">serial:&lt;n&gt;</td><td class="ui-td">serial number</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">cn:&lt;name&gt;</td><td class="ui-td">subject CN exact</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">idx:&lt;n&gt; / &lt;n&gt;</td><td class="ui-td">cert_index</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">c: / o: / ou: / st: / l:</td><td class="ui-td">subject DN fields (c exact, rest substring)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">ca:</td><td class="ui-td">CA certs only (<code>ca:0</code> = leaf only)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">selfsigned:</td><td class="ui-td">issuer = subject</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">wildcard:</td><td class="ui-td">SAN is itself a wildcard name (<code>*.x</code>) - filter, not a scope; combine <code>example.com wildcard:</code></td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">valid:</td><td class="ui-td">not_before &le; now &le; not_after</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">exp&lt;30d / exp&gt;90d</td><td class="ui-td">expiry window (d/h/w or epoch)</td></tr>
<tr class="ui-row"><td class="ui-td px-5 font-mono font-semibold">nb&lt;7d / nb&gt;30d</td><td class="ui-td">not_before window, same units</td></tr>
</tbody></table></div>
<p class="mt-4 text-sm ui-muted"><b class="text-slate-700 dark:text-slate-200">dedup</b> folds precert/leaf pairs (and names: to eTLD+1); <b class="text-slate-700 dark:text-slate-200">hide expired</b> drops not_after &lt; now.<br>
params: <code>output=json</code> NDJSON &middot; <code>limit=n</code> &middot; <code>after=/afterd=</code> cursors &middot; <code>dedup=1</code> &middot; <code>noexp=1</code></p>
</div></div>
</section>
<script>
// cursor stack for prev-page navigation - cursors are forward-only, so
// each page's entry cursor is stashed under its page number, keyed by
// path + query.
(function(){
var u=new URL(location),q=u.searchParams.get('q');if(!q)return;
var p=parseInt(u.searchParams.get('page'))||1;
var k='ctcur:'+location.pathname+'|'+q+'|'+(u.searchParams.get('dedup')||'')+'|'+(u.searchParams.get('wc')||'')+'|'+(u.searchParams.get('noexp')||''),st=[];
try{st=JSON.parse(sessionStorage.getItem(k)||'[]')}catch(e){}
st[p]={a:u.searchParams.get('after')||'0',d:u.searchParams.get('afterd')||''};
st.length=p+1;
try{sessionStorage.setItem(k,JSON.stringify(st))}catch(e){}
})();
function goPrev(){
var u=new URL(location),q=u.searchParams.get('q'),p=parseInt(u.searchParams.get('page'))||1;
if(p<=1)return false;
var x='{{if .Dedup}}&dedup={{.Dedup}}{{end}}{{if .Noexp}}&noexp=1{{end}}{{if .Wc}}&wc={{.Wc}}{{end}}';
var v='search?q='+encodeURIComponent(q)+x+'&page='+(p-1);
if(p>2){
var c=null;
try{c=JSON.parse(sessionStorage.getItem('ctcur:'+location.pathname+'|'+q+'|'+(u.searchParams.get('dedup')||'')+'|'+(u.searchParams.get('wc')||'')+'|'+(u.searchParams.get('noexp')||''))||'[]')[p-1]}catch(e){}
if(c&&(+c.a>0||c.d)){v+='&after='+c.a;if(c.d)v+='&afterd='+encodeURIComponent(c.d)}
else{history.back();return false}
}
location.href=v;
return false}
(function(){
var modal=document.getElementById('help');
if(!modal)return;
var trigger=null;
function openHelp(btn){trigger=btn||null;modal.classList.remove('hidden');document.body.classList.add('overflow-hidden');var close=modal.querySelector('[data-help-close]');if(close)close.focus()}
function closeHelp(){if(modal.classList.contains('hidden'))return;modal.classList.add('hidden');document.body.classList.remove('overflow-hidden');if(trigger){trigger.focus();trigger=null}}
document.addEventListener('click',function(e){
var open=e.target.closest('[data-help-open]');
if(open){e.preventDefault();openHelp(open);return}
if(e.target.closest('[data-help-close]')||e.target===modal){e.preventDefault();closeHelp()}
});
document.addEventListener('keydown',function(e){if(e.key==='Escape')closeHelp()});
if(location.hash==='#help')openHelp(null);
})();
document.addEventListener('keydown',function(e){
if(e.key=='/'&&!/input|textarea/i.test(document.activeElement.tagName)){
e.preventDefault();var q=document.querySelector('input[type=text]');if(q)q.focus()}});
</script>`))

func resultTableHeader(pq parsed) string {
	if pq.names {
		return `<thead><tr><th class="ui-th px-5">name</th><th class="ui-th">latest cert_index</th><th class="ui-th text-right">rows</th><th class="ui-th">first seen</th></tr></thead>`
	}
	if pq.hosts {
		return `<thead><tr><th class="ui-th px-5">name</th><th class="ui-th">latest cert_index</th><th class="ui-th text-right">certs</th><th class="ui-th">first seen</th><th class="ui-th">last seen</th><th class="ui-th">last expiry</th></tr></thead>`
	}
	return `<thead><tr><th class="ui-th px-5">cert_index</th><th class="ui-th">seen</th><th class="ui-th">not_before</th><th class="ui-th">not_after</th><th class="ui-th">cn</th><th class="ui-th">names</th><th class="ui-th">serial</th><th class="ui-th">subject O</th><th class="ui-th">issuer</th></tr></thead>`
}

var rowTpl = template.Must(template.New("row").Funcs(
	template.FuncMap{"ts": tsFormat, "hl": hlText, "issuerCN": issuerCN, "fphex": fphex}).Parse(`<tr class="ui-row">
<td class="ui-td idx px-5"><a class="ui-link font-mono" href="cert/{{.Index}}{{if .Fingerprint}}/{{fphex .Fingerprint}}{{end}}">{{.Index}}</a></td>
<td class="ui-td whitespace-nowrap font-mono">{{.Seen.Format "2006-01-02"}}</td>
<td class="ui-td whitespace-nowrap font-mono">{{ts .NotBefore}}</td>
<td class="ui-td whitespace-nowrap font-mono">{{ts .NotAfter}}</td>
<td class="ui-td break-all font-mono">{{hl .CN .Hl}}</td>
<td class="ui-td break-all font-mono">{{hl .Hostnames .Hl}}</td>
<td class="ui-td break-all font-mono">{{.Serial}}</td>
<td class="ui-td break-all">{{.O}}</td>
<td class="ui-td ui-muted">{{issuerCN .Issuer}}</td>
</tr>
`))

var nameRowTpl = template.Must(template.New("nrow").Funcs(
	template.FuncMap{"hl": hlText, "ts": tsFormat, "fphex": fphex}).Parse(`<tr class="ui-row">
<td class="ui-td px-5 font-mono"><a class="ui-link font-mono" href="search?q={{.Domain}}">{{hl .Domain .Hl}}</a>{{if .Example}} <span class="ui-muted">(e.g. {{hl .Example .Hl}})</span>{{end}}</td>
<td class="ui-td idx"><a class="ui-link font-mono" href="cert/{{.Index}}{{if .Fingerprint}}/{{fphex .Fingerprint}}{{end}}">{{.Index}}</a></td>
<td class="ui-td text-right font-mono">{{.Count}}</td>
<td class="ui-td whitespace-nowrap font-mono ui-muted">{{.FirstSeen.Format "2006-01-02"}}</td>
{{if .Hosts}}<td class="ui-td whitespace-nowrap font-mono ui-muted">{{.LastSeen.Format "2006-01-02"}}</td>
<td class="ui-td whitespace-nowrap font-mono ui-muted">{{ts .LastNotAfter}}</td>
{{end}}</tr>`))

// footTpl interpolates query/cursor values raw: html/template applies
// exactly one contextual URL escaping in query-parameter position.
var footTpl = template.Must(template.New("foot").Parse(`<div class="ui-card mt-4 flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
<div>
<span class="font-semibold text-slate-700 dark:text-slate-200">{{.Kind}}: {{.Count}} row(s){{if .HaveNext}}{{if .Names}} (display cap - more exist){{else}}+ (page limit){{end}}{{end}}</span>
<span class="ui-muted"> in {{.Elapsed}} &middot; page {{.Page}}</span>
{{if .Wc}}<div class="mt-1 text-sm font-semibold text-amber-800 dark:text-amber-200">wildcard fallback: no exact matches - rows show coverage by <b>{{.Wc}}</b> (stored-name match, not proof of validity)</div>{{end}}
</div>
<div class="flex gap-2">
{{if .PrevOK}}<a class="ui-btn" href="#" onclick="return goPrev()">&larr; prev</a>{{end}}
{{if and .HaveNext (not .Names)}}<a class="ui-btn-primary" href="search?q={{.Query}}{{if .NextAfter}}&amp;after={{.NextAfter}}{{end}}{{if .NextDom}}&amp;afterd={{.NextDom}}{{end}}&amp;page={{.NextPage}}{{if .Dedup}}&amp;dedup={{.Dedup}}{{end}}{{if .Noexp}}&amp;noexp=1{{end}}{{if .Wc}}&amp;wc={{.Wc}}{{end}}">next page &rarr;</a>{{end}}
</div>
</div>`))

var certTpl = template.Must(template.New("cert").Funcs(
	template.FuncMap{"ts": tsFormat, "qhref": qhref, "fphex": fphex}).Parse(`<div class="mb-4 flex flex-wrap items-center justify-between gap-3">
<a href="" class="ui-btn">&larr; search</a>
<span class="text-sm font-semibold ui-muted">certificate detail</span>
</div>
{{if .Err}}<section class="ui-card p-6"><h1 class="text-2xl font-black tracking-tight">Certificate lookup</h1><p class="err mt-3">{{.Err}}</p></section>{{else}}{{if .Candidates}}
<section class="ui-card overflow-hidden">
<div class="border-b border-slate-200 px-5 py-4 dark:border-slate-800"><h1 class="text-xl font-black tracking-tight">ambiguous cert_index {{.Index}}</h1>
<p class="mt-2 max-w-3xl text-sm leading-6 ui-muted">cert_index is the per-log entry number, not a global id - this index is shared by {{len .Candidates}} different certificates from different logs. Pick the intended one; fingerprinted links are unambiguous.</p></div>
<div class="tw"><table class="ui-table">
<thead><tr><th class="ui-th px-5">fingerprint</th><th class="ui-th">subject CN</th><th class="ui-th">names</th></tr></thead>
<tbody>{{range .Candidates}}<tr class="ui-row"><td class="ui-td px-5 font-mono break-all"><a class="ui-link font-mono" href="cert/{{$.Index}}/{{fphex .Fp}}">{{.Fp}}</a></td><td class="ui-td break-all font-mono">{{.CN}}</td><td class="ui-td break-all font-mono">{{.Domains}}</td></tr>{{end}}</tbody>
</table></div></section>
{{else}}
<section class="ui-card overflow-hidden">
<div class="border-b border-slate-200 px-5 py-4 dark:border-slate-800"><div class="text-sm font-extrabold uppercase tracking-[0.14em] text-blue-700 dark:text-blue-300">certificate</div><h1 class="mt-1 text-2xl font-black tracking-tight font-mono">{{.Index}}</h1></div>
<div class="tw"><table class="ui-table"><tbody>
<tr class="ui-row"><th scope="row" class="ui-th w-64 px-5">cert_index</th><td class="ui-td px-5 font-mono">{{.Index}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">seen (inserted)</th><td class="ui-td px-5 font-mono">{{.Seen}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">not_before</th><td class="ui-td px-5 font-mono">{{ts .NotBefore}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">not_after</th><td class="ui-td px-5 font-mono">{{ts .NotAfter}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">subject CN</th><td class="ui-td px-5 font-mono break-all">{{if .CN}}<a class="ui-link font-mono" href="search?q={{qhref "cn:" .CN}}">{{.CN}}</a>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">subject O / L / ST / C / OU</th><td class="ui-td px-5 break-all">{{if .O}}<a class="ui-link" href="search?q={{qhref "o:" .O}}">{{.O}}</a>{{end}} / {{if .L}}<a class="ui-link" href="search?q={{qhref "l:" .L}}">{{.L}}</a>{{end}} / {{if .ST}}<a class="ui-link" href="search?q={{qhref "st:" .ST}}">{{.ST}}</a>{{end}} / {{if .C}}<a class="ui-link" href="search?q={{qhref "c:" .C}}">{{.C}}</a>{{end}} / {{if .OU}}<a class="ui-link" href="search?q={{qhref "ou:" .OU}}">{{.OU}}</a>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">email_address</th><td class="ui-td px-5 break-all font-mono">{{.Email}}</td></tr>
{{if .Names}}<tr class="ui-row"><th scope="row" class="ui-th px-5">names (hostnames)</th><td class="ui-td px-5 break-all font-mono">{{range .Names}}<a class="ui-link mr-2 inline-block font-mono" href="search?q={{qhref "" .}}">{{.}}</a>{{end}}</td></tr>{{else}}<tr class="ui-row"><th scope="row" class="ui-th px-5">names (hostnames)</th><td class="ui-td px-5"><pre class="m-0 whitespace-pre-wrap break-all font-mono text-sm">{{.NamesPretty}}</pre></td></tr>{{end}}
<tr class="ui-row"><th scope="row" class="ui-th px-5">subject_alt_name (raw)</th><td class="ui-td px-5"><pre class="m-0 whitespace-pre-wrap break-all font-mono text-sm">{{.SAN}}</pre></td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">serial_number</th><td class="ui-td px-5 break-all font-mono">{{if .Serial}}<a class="ui-link font-mono" href="search?q={{qhref "serial:" .Serial}}">{{.Serial}}</a>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">fingerprint (sha256)</th><td class="ui-td px-5 break-all font-mono">{{.Fingerprint}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">signature_algorithm</th><td class="ui-td px-5 font-mono">{{.SigAlg}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">authority_key_identifier</th><td class="ui-td px-5 break-all font-mono">{{if .AKI}}<a class="ui-link font-mono" href="search?q={{qhref "aki:" .AKI}}">{{.AKI}}</a> <span class="ui-muted">(certs from this CA key)</span>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">subject_key_identifier</th><td class="ui-td px-5 break-all font-mono">{{if .SKI}}<a class="ui-link font-mono" href="search?q={{qhref "ski:" .SKI}}">{{.SKI}}</a> <span class="ui-muted">(reissues on this key)</span>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">authority_info_access</th><td class="ui-td px-5"><pre class="m-0 whitespace-pre-wrap break-all font-mono text-sm">{{.AIA}}</pre></td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">key_usage</th><td class="ui-td px-5 font-mono">{{.KU}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">extended_key_usage</th><td class="ui-td px-5 font-mono">{{.EKU}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">basic_constraints</th><td class="ui-td px-5 font-mono">{{.BC}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">certificate_policies</th><td class="ui-td px-5 font-mono">{{.CP}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">scts</th><td class="ui-td px-5"><pre class="m-0 whitespace-pre-wrap break-all font-mono text-sm">{{.SCT}}</pre></td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">tld / root_domain</th><td class="ui-td px-5 font-mono">{{.TLD}} / {{if .RootDomain}}<a class="ui-link font-mono" href="search?q={{qhref "" .RootDomain}}">{{.RootDomain}}</a>{{end}}</td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">cert_link</th><td class="ui-td px-5 break-all font-mono"><a class="ui-link font-mono" href="{{.CertLink}}">{{.CertLink}}</a></td></tr>
<tr class="ui-row"><th scope="row" class="ui-th px-5">issuer</th><td class="ui-td px-5 break-all">{{if .Issuer}}<a class="ui-link" href="search?q={{qhref "issuer:" .Issuer}}">{{.Issuer}}</a>{{else}}<span class="ui-muted">not recorded (pre-column row)</span>{{end}}</td></tr>
</tbody></table></div></section>
{{end}}
<section id="enrich" class="ui-card mt-6 p-5" aria-live="polite"><p class="ui-hint"><span class="spin"></span>fetching full certificate from the log&hellip;</p></section>
<script>
(function(){
var u=new URL(location),m=u.pathname.match(/\/cert\/(\d+)(?:\/([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}))?/);
if(!m)return;
fetch('certentry?idx='+m[1]+(m[2]?'&fp='+m[2]:'')).then(function(r){return r.json()}).then(function(d){
var e=document.getElementById('enrich');
if(d.error){e.innerHTML='<p class="ui-hint">log enrichment unavailable: '+esc(d.error)+'</p>';return}
function tbl(rows){var t='<div class="tw mt-3 overflow-x-auto rounded-2xl border border-slate-200 dark:border-slate-800"><table class="ui-table"><tbody>';rows.forEach(function(r){
t+='<tr class="ui-row"><th class="ui-th w-64 px-5">'+esc(r.k)+'</th><td class="ui-td px-5 break-all font-mono">'+esc(r.v)+'</td></tr>'});return t+'</tbody></table></div>'}
var h='<h2 class="text-lg font-black tracking-tight">from log entry'+(d.precert?' (precertificate)':'')+'</h2>';
if(d.leaf)h+=tbl(d.leaf);
if(d.chain&&d.chain.length){
h+='<h3 class="mt-5 text-base font-black">chain ('+d.chain_length+' certificate'+(d.chain_length==1?'':'s')+')</h3>';
d.chain.forEach(function(c,i){h+='<p class="ui-hint mt-4">chain certificate '+(i+2)+'</p>'+tbl(c)})}
e.innerHTML=h;
}).catch(function(){var e=document.getElementById('enrich');if(e)e.innerHTML=''});
function esc(s){var d=document.createElement('div');d.textContent=s;return d.innerHTML}
})();
</script>
{{end}}`))

var caTpl = template.Must(template.New("ca").Funcs(
	template.FuncMap{"qhref": qhref, "issuerCN": issuerCN, "trunc": trunc, "human": compactUint}).Parse(`<section class="ui-card overflow-hidden">
<div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
<div><h1 class="text-xl font-black tracking-tight">CA issuers</h1><p class="mt-1 text-sm ui-muted">Issuer DNs seen on leaf certificates, enriched with AKI and AIA where issuer certificates were fetched.</p></div>
</div>
<div class="tw"><table class="ui-table min-w-[72rem]">
<thead><tr><th class="ui-th px-5" data-sort="asc">issuer</th><th class="ui-th text-right" data-sort="desc" data-default>leafs</th><th class="ui-th" data-sort="asc">first seen</th><th class="ui-th" data-sort="desc">last seen</th><th class="ui-th">aki</th><th class="ui-th">aia url</th></tr></thead>
<tbody>{{range .Rows}}<tr class="ui-row">
<td class="ui-td px-5 break-all">{{if .Name}}<a class="ui-link" href="search?q={{qhref "issuer:" (issuerCN .Name)}}">{{.Name}}</a>{{else}}<span class="ui-muted">(empty issuer DN)</span>{{end}}</td>
<td class="ui-td text-right font-mono" data-v="{{.Leafs}}"><span title="{{.Leafs}}">{{human .Leafs}}</span></td>
<td class="ui-td whitespace-nowrap font-mono" data-v="{{.FirstSeen.Unix}}">{{.FirstSeen.Format "2006-01-02"}}</td>
<td class="ui-td whitespace-nowrap font-mono" data-v="{{.LastSeen.Unix}}">{{.LastSeen.Format "2006-01-02"}}</td>
<td class="ui-td break-all font-mono">{{if .AKI}}<a class="ui-link font-mono" href="search?q={{qhref "aki:" .AKI}}">{{trunc .AKI 30}}&hellip;</a>{{end}}</td>
<td class="ui-td break-all font-mono">{{if .URL}}<a class="ui-link font-mono" href="{{.URL}}">{{.URL}}</a>{{end}}</td>
</tr>{{end}}</tbody></table></div>
</section>`))
